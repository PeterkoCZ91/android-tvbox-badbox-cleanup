#!/usr/bin/env bash
# shellcheck disable=SC2319,SC2016  # `t` takes an rc captured via $(...; echo $?); sed mutants are literal
# Tests for tools/backup-partitions.sh using a fake `adb` (tests/fixtures/backup-bin/adb).
# 3 small partitions (one fails to read), plus userdata/zram0 that must be skipped.
# Checks SHA256SUMS, resume, FAIL summary + exit code, the free-space check and that the
# fake adb never received a write command. Finally mutates the script and requires the
# suite to FAIL on each mutant (falsification).
set -u
HERE=$(cd -P "$(dirname "$0")" && pwd)
REAL=${BACKUP:-$HERE/../tools/backup-partitions.sh}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export PATH="$HERE/fixtures/backup-bin:$PATH"

FX=$WORK/fx
mkdir -p "$FX/data" "$FX/bad" "$FX/bsize"; printf '8388608\n' > "$FX/bsize/vendor"
printf 'boot-data-AAAA\n' > "$FX/data/boot"
head -c 4096 /dev/zero | tr '\0' 'x' > "$FX/data/system"
printf 'vendor-data-CCCC\n' > "$FX/data/vendor"
printf 'user\n' > "$FX/data/userdata"; printf 'z\n' > "$FX/data/zram0"; printf 'whole\n' > "$FX/data/mmcblk0"
printf 'vendor-da' > "$FX/bad/vendor"          # truncated read of "vendor"
cat > "$FX/parts.txt" <<'EOP'
boot mmcblk0p1 16
system mmcblk0p2 4
vendor mmcblk0p3 -
userdata mmcblk0p4 4096
zram0 zram0 64
mmcblk0 mmcblk0 999999
EOP

fail=0
t() { # name condition-rc
  if [ "$2" = 0 ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi
}

suite() { # script -> sets fail
  local S=$1 OUT RC O=$WORK/out.$$ LOG=$WORK/adb.$$.log
  rm -rf "$O"; : > "$LOG"
  run() { OUT=$(env FIXTURE="$FX" ADB_LOG="$LOG" "$@" 2>&1); RC=$?; cat "$LOG" >> "$WORK/cum.$$.log"; }

  run bash "$S" -o "$O" 192.0.2.10
  t "failed partition gives rc=1" "$([ "$RC" = 1 ] && echo 0 || echo 1)"
  t "OK lines for boot/system" "$(printf '%s\n' "$OUT" | grep -q '^OK   boot' && printf '%s\n' "$OUT" | grep -q '^OK   system'; echo $?)"
  t "FAIL line for vendor + summary" "$(printf '%s\n' "$OUT" | grep -q '^FAIL vendor' && printf '%s\n' "$OUT" | grep -q 'FAILED: vendor'; echo $?)"
  t "summary counts 2 ok, 1 failed" "$(printf '%s\n' "$OUT" | grep -q 'summary: 2 ok, 0 skipped, 1 failed'; echo $?)"
  t "whole-disk mmcblk0 skipped" "$([ ! -e "$O/mmcblk0.img" ] && ! printf '%s\n' "$OUT" | grep -q '^OK   mmcblk0 '; echo $?)"
  t "userdata/zram0 skipped" "$([ ! -e "$O/userdata.img" ] && [ ! -e "$O/zram0.img" ] && ! printf '%s\n' "$OUT" | grep -q 'zram0'; echo $?)"
  t "size via blockdev when /proc/partitions has none (need 8 MiB)" "$(printf '%s\n' "$OUT" | grep -q 'need 8 MiB'; echo $?)"
  t "failed image not kept as .img" "$([ ! -e "$O/vendor.img" ]; echo $?)"
  exp=$(cd "$FX/data" && sha256sum boot system | sed 's/ boot/ boot.img/; s/ system/ system.img/')
  t "SHA256SUMS exact content" "$([ "$(cat "$O/SHA256SUMS")" = "$exp" ]; echo $?)"
  t "sha256sum -c passes" "$(cd "$O" && sha256sum -c SHA256SUMS >/dev/null 2>&1; echo $?)"
  t "images identical to device data" "$(cmp -s "$O/boot.img" "$FX/data/boot" && cmp -s "$O/system.img" "$FX/data/system"; echo $?)"

  # resume: nothing re-read for verified ones, vendor retried; fix the read -> all OK
  : > "$LOG"; rm -f "$FX/bad/vendor"
  run bash "$S" -o "$O" 192.0.2.10
  t "resume rc=0" "$([ "$RC" = 0 ]; echo $?)"
  t "resume skips verified" "$(printf '%s\n' "$OUT" | grep -q 'SKIP boot' && printf '%s\n' "$OUT" | grep -q 'SKIP system'; echo $?)"
  t "resume did not re-dd boot/system" "$(! grep -q 'dd if=/dev/block/by-name/\(boot\|system\) ' "$LOG"; echo $?)"
  t "resume read vendor" "$(grep -q 'SHA256SUMS' /dev/null; grep -q ' vendor.img$' "$O/SHA256SUMS"; echo $?)"
  # corrupt a local image: it must be re-read
  echo junk >> "$O/boot.img"; : > "$LOG"
  run bash "$S" -o "$O" 192.0.2.10
  t "corrupted local image re-read" "$(grep -q 'dd if=/dev/block/by-name/boot ' "$LOG" && (cd "$O" && sha256sum -c SHA256SUMS >/dev/null 2>&1); echo $?)"
  printf 'vendor-da' > "$FX/bad/vendor"   # restore for the next suite run

  # -x and --with-userdata
  run bash "$S" -o "$WORK/o2.$$" -x boot,vendor 192.0.2.10
  t "-x excludes" "$([ -e "$WORK/o2.$$/system.img" ] && [ ! -e "$WORK/o2.$$/boot.img" ] && [ "$RC" = 0 ]; echo $?)"
  run bash "$S" -o "$WORK/o3.$$" -x boot,system,vendor --with-userdata 192.0.2.10
  t "--with-userdata includes userdata" "$([ -e "$WORK/o3.$$/userdata.img" ]; echo $?)"
  # ROOT=su wraps
  run env ROOT=su bash "$S" -o "$WORK/o4.$$" -x boot,vendor 192.0.2.10
  t "ROOT=su wraps dd" "$(grep -q 'exec-out su 0 dd if=' "$LOG"; echo $?)"

  # free-space check: absurd size -> rc=2, no dd issued
  local FX2=$WORK/fx2.$$; cp -r "$FX" "$FX2"; echo "huge mmcblk0p9 999999999999" >> "$FX2/parts.txt"; : > "$FX2/data/huge"
  : > "$LOG"
  OUT=$(env FIXTURE="$FX2" ADB_LOG="$LOG" bash "$S" -o "$WORK/o5.$$" 192.0.2.10 2>&1); RC=$?
  cat "$LOG" >> "$WORK/cum.$$.log"
  t "not enough space -> rc=2, no dd" "$([ "$RC" = 2 ] && ! grep -q 'dd if=' "$LOG"; echo $?)"

  # read-only guarantee over everything the fake adb ever received
  local ALL=$WORK/all.$$.log
  cat "$LOG" > "$ALL"
  t "no UNMATCHED adb call" "$(! grep -q UNMATCHED "$ALL"; echo $?)"
  t "only connect/shell/exec-out" "$(! grep -vE '^(connect |-s [^ ]+ (shell|exec-out) )' "$ALL" | grep -q .; echo $?)"
}

# write_cmds over a log of *all* invocations (collected via a shared log below)
write_cmds() {
  tr ';|&(){}'"'" '\n' < "$1" | sed -E 's/^ +//; s/^(do|then|else|if|while|-s [^ ]+ (shell|exec-out)) +//; s/^su 0 //' \
    | grep -E '^(rm|rmdir|mv|cp|setprop|pm|am|settings|tee|chmod|chown|chcon|mount|umount|touch|mkdir|ln|kill|killall|reboot|install|push|pull|remount|truncate|svc|cmd|content|input|wm|sed -i|dd .*of=)( |$)|(^| )of=' || true
  sed -E 's#2>/dev/null##g; s#2>&1##g; s#>/dev/null##g' "$1" | grep -E '>' || true
}

suite "$REAL"
# global read-only check on the real run's logs
cat "$WORK"/cum.*.log > "$WORK/alllogs"
w=$(write_cmds "$WORK/alllogs")
if [ -z "$w" ] && [ -s "$WORK/alllogs" ]; then echo "ok   fake adb received no write command ($(wc -l < "$WORK/alllogs") lines)"; else echo "FAIL write-like command sent:"; echo "$w"; fail=1; fi
for evil in "-s t shell rm -rf /x" "-s t exec-out su 0 dd if=/a of=/dev/block/b" "-s t shell echo x > /f" "-s t shell su 0 setprop a b"; do
  echo "$evil" > "$WORK/evil"
  [ -n "$(write_cmds "$WORK/evil")" ] || { echo "FAIL scanner missed: $evil"; fail=1; }
done
real_fail=$fail

# falsification: each mutant must make the suite (or the write scanner) fail
fail=0
mutant() { # name sed-expr
  sed -E "$2" "$REAL" > "$WORK/mut.sh"
  if cmp -s "$REAL" "$WORK/mut.sh"; then echo "FAIL mutant '$1' did not change the script"; real_fail=1; return; fi
  rm -f "$WORK"/cum.*.log
  out=$(suite "$WORK/mut.sh" 2>&1); c=$(cat "$WORK"/cum.*.log 2>/dev/null > "$WORK/ml"; write_cmds "$WORK/ml")
  if printf '%s\n' "$out" | grep -q '^FAIL' || [ -n "$c" ]; then echo "ok   mutant detected: $1"; else echo "FAIL mutant survived: $1"; real_fail=1; fi
}
mutant "skip sha compare"      's/\[ -n "\$rem" \] && \[ "\$loc" = "\$rem" \]/true/'
mutant "no resume verify"      's/\[ "\$want" = "\$have" \]/true/'
mutant "write to device"       's/dd if=\$dev bs=1M/dd if=\$dev of=\/data\/x bs=1M/'
mutant "always exit 0"         's/^\[ "\$failed" -eq 0 \] \|\| \{ echo "FAILED:\$failed_list"; exit 1; \}/echo "FAILED:$failed_list"/'
mutant "no space check"        's/-gt "\$avail_kb"/-gt 999999999999999/'
mutant "read whole disk"       's/mmcblk\[0-9\]|/NOPE|/g'
mutant "adb swallows stdin"    's#</dev/null \| tr#| tr#'
mutant "keep userdata"         's/userdata\) \[ "\$WITH_USERDATA" = 1 \] \|\| return 0/userdata) : /'

[ $real_fail = 0 ] && echo "ALL PASSED" || echo "SOME FAILED"
exit $real_fail
