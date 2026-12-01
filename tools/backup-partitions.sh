#!/usr/bin/env bash
# backup-partitions.sh -- READ-ONLY backup of the partitions of an Android TV box over ADB.
#
# WARNING: the images can contain sensitive data (Wi-Fi passwords, account tokens,
# device identifiers, the BADBOX payload itself). Never share them and never commit
# them to git. Suggested .gitignore lines for the output directory:
#     partition-backup/
#     *.img
#
# Nothing is written to the box: the only device-side commands are `ls`, `cat`,
# `dd if=...` (to stdout) and `sha256sum`. Images are streamed to the host with
# `adb exec-out`, then the sha256 of the local file is compared with the sha256
# computed on the device. Run it before you change anything on the box
# (README section 7.7).
#
# Usage:
#   tools/backup-partitions.sh [-o OUTDIR] [-x PART1,PART2] [--with-userdata] <box-ip>[:5555]
#   ROOT=su tools/backup-partitions.sh ... <box-ip>   # adbd is not root, use `su 0`
#
# Options:
#   -o OUTDIR         output directory (default: ./partition-backup)
#   -x LIST           comma-separated partition names to skip
#   --with-userdata   also read `userdata` (huge; skipped by default)
#
# The partition list comes from /dev/block/by-name on the box. userdata and
# tmp/ram/zram/loop devices and whole-disk nodes (mmcblk0, sda, ...) are always skipped (userdata unless --with-userdata).
# Re-running resumes: partitions already in SHA256SUMS whose local file still
# matches are skipped. A failed partition does not stop the run.
#
# Exit codes: 0 all OK, 1 at least one partition failed, 2 usage/connection/space error.
set -u

OUTDIR=partition-backup
EXCLUDE=
WITH_USERDATA=0
while [ $# -gt 0 ]; do
  case $1 in
    -o) OUTDIR=${2:?-o needs a directory}; shift 2 ;;
    -x) EXCLUDE=${2:?-x needs a list}; shift 2 ;;
    --with-userdata) WITH_USERDATA=1; shift ;;
    -h|--help) sed -n '2,/^set -u/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
TARGET=${1:-}
[ -n "$TARGET" ] || { echo "usage: $0 [-o OUTDIR] [-x PART1,PART2] [--with-userdata] <box-ip>[:5555]" >&2; exit 2; }
case $TARGET in *:*) ;; *) TARGET="$TARGET:5555" ;; esac
ROOT=${ROOT:-adbd}
PFX=
[ "$ROOT" = su ] && PFX='su 0 '

adb connect "$TARGET" >/dev/null 2>&1 || true

# read-only shell command on the box
rsh() { adb -s "$TARGET" shell "$PFX$1" </dev/null | tr -d '\r'; }   # </dev/null: adb would swallow the caller's stdin (loop input)

LISTING=$(rsh 'ls -l /dev/block/by-name' 2>/dev/null)
PROCP=$(rsh 'cat /proc/partitions' 2>/dev/null)
if ! printf '%s\n' "$LISTING" | grep -q -- '->'; then
  echo "cannot read /dev/block/by-name on $TARGET (no adb, no root, or no by-name dir)" >&2
  exit 2
fi

skip_name() { # name target-basename
  case $1 in userdata) [ "$WITH_USERDATA" = 1 ] || return 0 ;; esac
  case $1 in tmp*|ram[0-9]*|zram[0-9]*|loop[0-9]*) return 0 ;; esac
  # whole-disk nodes (by-name usually also lists `mmcblk0`): reading them would dump the entire
  # flash including userdata, so they are always skipped
  case $1 in mmcblk[0-9]|mmcblk[0-9][0-9]|sd[a-z]|nvme[0-9]n[0-9]) return 0 ;; esac
  case $2 in ram[0-9]*|zram[0-9]*|loop[0-9]*) return 0 ;; esac
  case $2 in mmcblk[0-9]|mmcblk[0-9][0-9]|sd[a-z]|nvme[0-9]n[0-9]) return 0 ;; esac
  case ",$EXCLUDE," in *",$1,"*) return 0 ;; esac
  return 1
}

NAMES=()
declare -A SIZE_KB
total_kb=0
while read -r name tgt; do
  [ -n "$name" ] || continue
  base=${tgt##*/}
  skip_name "$name" "$base" && continue
  kb=$(printf '%s\n' "$PROCP" | awk -v b="$base" '$4==b {print $3}' | head -n 1)
  case $kb in ''|*[!0-9]*) kb=0 ;; esac
  if [ "$kb" = 0 ]; then   # by-name targets are often not listed in /proc/partitions: ask the block device
    bytes=$(rsh "blockdev --getsize64 /dev/block/by-name/$name" 2>/dev/null | head -n 1)
    case $bytes in ''|*[!0-9]*) ;; *) kb=$((bytes / 1024)) ;; esac
  fi
  NAMES+=("$name"); SIZE_KB[$name]=$kb
done < <(printf '%s\n' "$LISTING" | awk '{for(i=1;i<=NF;i++) if($i=="->"){print $(i-1), $(i+1)}}')

[ "${#NAMES[@]}" -gt 0 ] || { echo "no partitions to back up" >&2; exit 2; }

mkdir -p "$OUTDIR" || exit 2
cd "$OUTDIR" || exit 2
touch SHA256SUMS

is_done() { # name -> 0 when listed in SHA256SUMS and local file matches
  local want have
  [ -s "$1.img" ] || return 1
  want=$(grep " $1.img\$" SHA256SUMS | tail -n 1 | cut -d' ' -f1)
  [ -n "$want" ] || return 1
  have=$(sha256sum "$1.img" | cut -d' ' -f1)
  [ "$want" = "$have" ]
}

todo=()
for p in "${NAMES[@]}"; do
  if is_done "$p"; then continue; fi
  todo+=("$p"); total_kb=$((total_kb + SIZE_KB[$p]))
done

avail_kb=$(df -Pk . | awk 'NR==2 {print $4}')
echo "partitions: ${#NAMES[@]} found, ${#todo[@]} to read, need $((total_kb / 1024)) MiB, free $((avail_kb / 1024)) MiB"
if [ "$total_kb" -gt "$avail_kb" ]; then
  echo "ERROR: not enough free space in $OUTDIR" >&2
  exit 2
fi

ok=0 skipped=0 failed=0 failed_list=
for p in "${NAMES[@]}"; do
  if is_done "$p"; then echo "SKIP $p (already verified)"; skipped=$((skipped + 1)); continue; fi
  dev=/dev/block/by-name/$p
  adb -s "$TARGET" exec-out "${PFX}dd if=$dev bs=1M 2>/dev/null" > "$p.img.part"
  loc=$(sha256sum "$p.img.part" | cut -d' ' -f1)
  rem=$(rsh "sha256sum $dev" 2>/dev/null | cut -d' ' -f1)
  if [ -n "$rem" ] && [ "$loc" = "$rem" ]; then
    mv "$p.img.part" "$p.img"
    grep -v " $p.img\$" SHA256SUMS > SHA256SUMS.tmp; mv SHA256SUMS.tmp SHA256SUMS
    echo "$loc  $p.img" >> SHA256SUMS
    echo "OK   $p $(stat -c%s "$p.img") bytes"; ok=$((ok + 1))
  else
    echo "FAIL $p local=$loc device=${rem:-none}"; failed=$((failed + 1)); failed_list="$failed_list $p"
  fi
done

echo "== summary: $ok ok, $skipped skipped, $failed failed"
[ "$failed" -eq 0 ] || { echo "FAILED:$failed_list"; exit 1; }
echo "images in $(pwd) -- sensitive, do not share or commit"
exit 0
