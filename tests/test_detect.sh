#!/usr/bin/env bash
# Tests for tools/detect.sh using a fake `adb` (tests/fixtures/bin/adb) -- no device needed.
# Simulates the verdicts ACTIVE, NEUTRALISED, LOADER PRESENT, NOT DETECTED, UNKNOWN and
# asserts that detect.sh never sends a write command.
set -u
HERE=$(cd -P "$(dirname "$0")" && pwd)
DETECT=${DETECT:-$HERE/../tools/detect.sh}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export PATH="$HERE/fixtures/bin:$PATH"

INF1=fc60d539907e0e41bcb0ec9ddd3b09e93357f0807c61405d3ff17c0d7d2bd259
NEUT=b452176e4d8bb42398d5538c7c65ea5fee959e956bd6030e5f838ecdbff1d83d
UNK=0000000000000000000000000000000000000000000000000000000000000001
fail=0

# mkfx <name> <dex-count-per-proc> <lib-sha> <bindmount 0|1> <artefacts 0|1>
mkfx() {
  local d=$WORK/$1 dex=$2 sha=$3 bm=$4 art=$5
  mkdir -p "$d"
  printf 'Model-X\n11\nbuild.1\nrk3566\nverifiedbootstate=orange flash.locked=0 slot=_a\n0\n' > "$d/device.txt"
  printf 'zygote pid=500 dex_data=%s\nzygote64 pid=501 dex_data=%s\nsystem_server pid=900 dex_data=%s\nprocesses_with_dex_data=%s of 150\n' \
    "$dex" "$dex" "$dex" "$([ "$dex" -gt 0 ] && echo 3 || echo 0)" > "$d/dex.txt"
  { echo "$sha  /system/lib64/libandroid_runtime.so"; echo "-rwxr-xr-x 1 root root u:object_r:system_lib_file:s0 /system/lib64/libandroid_runtime.so"
    if [ "$bm" = 1 ]; then echo "/dev/block/dm-1 /system/lib64/libandroid_runtime.so ext4 ro 0 0"; else echo "no bind mount over libandroid_runtime.so"; fi; } > "$d/lib.txt"
  if [ "$art" = 1 ]; then
    printf 'indicator /data/local/tmp/.uuid present mode=600 size=36\nindicator /data/system/Corejava present mode=700 size=4096\nindicator /data/system/shared_prefs/open_preference.xml present mode=660 size=200\n' > "$d/indicators.txt"
  else
    printf 'indicator /data/local/tmp/.uuid absent\nindicator /data/system/Corejava absent\nindicator /data/system/shared_prefs/open_preference.xml absent\n' > "$d/indicators.txt"
  fi
  echo "ls: nothing" > "$d/corejava.txt"
  printf 'ro.debuggable=1\nro.boot.flash.locked=0\nro.boot.verifiedbootstate=orange\nro.adb.secure=0\n' > "$d/props.txt"
  printf ' 00 00 00 03\n' > "$d/vbmeta.txt"
  echo Permissive > "$d/selinux.txt"
  printf '0.0.0.0:5555\n:::8080\n' > "$d/ports.txt"
  echo "no factoryreset service in vendor init" > "$d/vendor.txt"
  echo "no /mnt/vendor/tee" > "$d/tee.txt"
}

# run <fixture> [ENV=val ...] -> sets OUT, RC
run() {
  local fx=$1; shift
  : > "$WORK/adb.log"
  OUT=$(env FIXTURE="$WORK/$fx" ADB_LOG="$WORK/adb.log" "$@" bash "$DETECT" 192.0.2.10 2>&1); RC=$?
  cp "$WORK/adb.log" "$WORK/adb.$fx.$$.log"
}

check() { # name expected-rc expected-verdict-prefix
  local line; line=$(printf '%s\n' "$OUT" | grep '^VERDICT: ' | tail -n 1)
  if [ "$RC" = "$2" ] && [ "${line#VERDICT: "$3" --}" != "$line" ] && [ "$(printf '%s\n' "$OUT" | tail -n 1)" = "$line" ]; then
    echo "ok   $1 (rc=$RC)"
  else
    echo "FAIL $1: rc=$RC (want $2), line='$line' (want '$3')"; fail=1
  fi
}

mkfx active      2 "$INF1" 0 1
mkfx neutralised 0 "$NEUT" 1 1
mkfx loader      0 "$INF1" 0 0
mkfx clean       0 "$UNK"  0 0
mkfx unknown     0 "$UNK"  0 0
touch "$WORK/unknown/offline"
printf 'error: no devices/emulators found\n' > "$WORK/unknown/device.txt"
: > "$WORK/unknown/dex.txt"

run active;      check ACTIVE 12 "ACTIVE"
run neutralised; check NEUTRALISED 10 "NEUTRALISED"
run loader;      check LOADER 11 "LOADER PRESENT, NOT ACTIVE"
run clean;       check CLEAN 0 "NOT DETECTED"
run unknown;     check UNKNOWN 3 "UNKNOWN"

# sha table is printed and the hashes are recognised
run neutralised
if printf '%s\n' "$OUT" | grep -q "on box: $NEUT -> NEUTRALISED"; then echo "ok   sha table label"; else echo "FAIL sha table label"; fail=1; fi
run loader
if printf '%s\n' "$OUT" | grep -q "on box: $INF1 -> INFECTED"; then echo "ok   sha infected label"; else echo "FAIL sha infected label"; fail=1; fi
# new indicators appear in the output
if printf '%s\n' "$OUT" | grep -q 'ro.adb.secure=0' && printf '%s\n' "$OUT" | grep -q 'vbmeta_a flags=0x00000003' \
  && printf '%s\n' "$OUT" | grep -q 'mode=Permissive' && printf '%s\n' "$OUT" | grep -q ':::8080'; then echo "ok   extra indicators printed"; else echo "FAIL extra indicators printed"; fail=1; fi

# ROOT=su still works (wrapped command reaches the fake adb)
run active ROOT=su; check ROOT=su 12 "ACTIVE"
if grep -q "su 0 sh -c" "$WORK/adb.log"; then echo "ok   ROOT=su wraps commands"; else echo "FAIL ROOT=su wrap"; fail=1; fi

# read-only guarantee: scan every command the fake adb ever received.
# write_cmds <file>: prints lines that start (after a ; | & ( ) { } quote or do/then/else)
# with a write verb, use `of=`, or redirect output to a file.
write_cmds() {
  tr ';|&(){}'"'" '\n' < "$1" | sed -E 's/^ +//; s/^(do|then|else|if|while|-s [^ ]+ shell) +//' \
    | grep -E '^(rm|rmdir|mv|cp|setprop|pm|am|settings|tee|chmod|chown|chcon|mount|umount|touch|mkdir|ln|kill|killall|reboot|install|push|pull|remount|truncate|svc|cmd|content|input|wm|sed -i|dd .*of=)( |$)|(^| )of=' || true
  sed -E 's#2>/dev/null##g; s#2>&1##g; s#>/dev/null##g; s#NR>1##g; s#<--##g; s#->##g' "$1" | grep -E '>' || true
}

cat "$WORK"/adb.*.log > "$WORK/all.log"
bad=0
if grep -q UNMATCHED "$WORK/all.log"; then echo "FAIL unmatched adb command:"; grep UNMATCHED "$WORK/all.log"; bad=1; fi
# only `connect` and `-s <t> shell` subcommands are allowed
if grep -vE '^(connect |-s [^ ]+ shell )' "$WORK/all.log" | grep -q .; then echo "FAIL non-shell adb subcommand"; bad=1; fi
w=$(write_cmds "$WORK/all.log")
if [ -n "$w" ]; then echo "FAIL write-like command sent to adb:"; echo "$w"; bad=1; fi
# the scanner itself must catch writes (otherwise the assertion above proves nothing)
for evil in "-s t:5555 shell rm -rf /data/x" "-s t:5555 shell su 0 sh -c 'dd if=/a of=/dev/block/b'" \
            "-s t:5555 shell id; setprop a b" "-s t:5555 shell echo x > /data/f" "-s t:5555 shell ls && pm uninstall x"; do
  echo "$evil" > "$WORK/evil.log"
  if [ -z "$(write_cmds "$WORK/evil.log")" ]; then echo "FAIL scanner missed: $evil"; bad=1; fi
done
if [ $bad = 0 ]; then echo "ok   fake adb received only read commands ($(wc -l < "$WORK/all.log") lines checked, scanner self-tested)"; else fail=1; fi

[ $fail = 0 ] && echo "ALL PASSED" || echo "SOME FAILED"
exit $fail
