#!/usr/bin/env bash
# audit-init-hooks.sh -- READ-ONLY audit of persistence hooks and boot verification on an
# Android TV box, over network ADB (README section 8).
#
# It writes nothing to the device. It reports:
#   1. every init `service` whose binary is missing or lives on a writable partition
#      (/mnt, /data, /cache): the vendor-hook class that §7.5 uses and §7.10 warns about;
#   2. init lines that execute something from /mnt/vendor or /data;
#   3. what is on the `tee` partition (a stock box holds only OP-TEE storage);
#   4. the AVB flags in vbmeta (flags=2 means verification is disabled even if the
#      bootloader reports `locked` / `green`), whether any dm-verity mount exists, SELinux
#      mode, ro.debuggable and whether adbd is reachable without authentication.
#
# Only run it against a box you own. No warranty.
#
# Usage:
#   tools/audit-init-hooks.sh <box-ip>[:5555]            # adbd is root
#   ROOT=su tools/audit-init-hooks.sh <box-ip>[:5555]    # use `su 0 sh -s`
set -u
target=${1:?usage: $0 <box-ip>[:5555]}
case "$target" in *:*) ;; *) target="$target:5555" ;; esac
shell_cmd="sh -s"
[ "${ROOT:-}" = su ] && shell_cmd="su 0 sh -s"

adb connect "$target" >/dev/null 2>&1

# shellcheck disable=SC2016  # the snippet is meant to expand on the device
adb -s "$target" shell "$shell_cmd" <<'REMOTE'
echo "== 1. init services with a missing binary or a writable path"
for f in /system/etc/init/*.rc /system/etc/init/hw/*.rc /vendor/etc/init/*.rc \
         /vendor/etc/init/hw/*.rc /product/etc/init/*.rc /odm/etc/init/*.rc; do
  [ -f "$f" ] || continue
  grep -E '^service ' "$f" | while read -r _ name path _; do
    case "$path" in /mnt/*|/data/*|/cache/*|/sdcard/*|/storage/*) w=1 ;; *) w= ;; esac
    if [ -n "$w" ]; then echo "WRITABLE-PATH  $f: $name -> $path"
    elif [ ! -e "$path" ]; then echo "missing        $f: $name -> $path"; fi
  done
done
echo "(adbd -> /system/bin/adbd is normal on Android 11: adbd ships in an APEX.)"
echo
echo "== 2. init lines that reach into /mnt/vendor or /data"
grep -nE 'exec .*(/mnt/vendor|/data/)|/mnt/vendor/[a-z]+/[A-Za-z0-9_.-]+\.(sh|so)' \
  /vendor/etc/init/hw/*.rc /vendor/etc/init/*.rc /system/etc/init/*.rc 2>/dev/null
echo
echo "== 3. contents of the tee partition (stock: dirf.db, lost+found only)"
ls -la /mnt/vendor/tee 2>&1
grep -E ' /system/lib(64)?/[^ ]+\.so ' /proc/1/mountinfo | grep -E 'block/(tee|param)'
echo
echo "== 4. boot verification"
echo "flash.locked=$(getprop ro.boot.flash.locked) verifiedbootstate=$(getprop ro.boot.verifiedbootstate)"
for p in vbmeta_a vbmeta_system_a vbmeta; do
  d=/dev/block/by-name/$p
  [ -e "$d" ] || continue
  # AVB vbmeta header: flags are the big-endian uint32 at offset 120 (bit 1 = verification disabled)
  echo "$p flags(offset 120): $(dd if="$d" bs=1 skip=120 count=4 2>/dev/null | od -An -tx1)"
done
echo "dm-verity mounts: $(grep -c verity /proc/mounts)"
echo "cmdline: $(tr ' ' '\n' < /proc/cmdline | grep -iE 'selinux|verifiedbootstate' | tr '\n' ' ')"
echo "ro.debuggable=$(getprop ro.debuggable) ro.secure=$(getprop ro.secure) ro.adb.secure=$(getprop ro.adb.secure)"
echo "service.adb.tcp.port=$(getprop service.adb.tcp.port) adb_enabled=$(settings get global adb_enabled)"
REMOTE
