#!/usr/bin/env bash
# shellcheck disable=SC2016  # remote snippets are meant to expand on the device
# detect.sh -- READ-ONLY BADBOX check of an Android TV box over network ADB.
#
# Only run this against a box you own, ideally while it sits in a quarantine segment
# (README section 3). It writes nothing to the device: every command only reads.
# No warranty. Before you change anything on the box, back up its partitions first
# (README section 7.7).
#
# Usage:
#   tools/detect.sh <box-ip>[:5555]                # adbd runs as root (ro.debuggable=1 builds)
#   ROOT=su tools/detect.sh <box-ip>[:5555]        # adbd is not root, use `su 0 sh -c`
#
# What it prints:
#   * zygote / system_server PIDs and how many `[anon:dalvik-DEX data]` mappings each
#     has (2 per process = the in-memory BADBOX DEX on the verified builds; 0 = clean
#     or neutralised). Normal processes have none.
#   * total number of processes carrying such mappings
#   * /data/system/Corejava and /data/system/shared_prefs/open_preference.xml
#     (only the key NAMES of the prefs file are printed, never the values: the file
#     holds a per-device uuid)
#   * sha256 of /system/lib/libandroid_runtime.so (+ whether something is bind-mounted
#     over it) -- compare with the table in README section 7.8
#   * vendor init `service factoryreset` hook and the state of /mnt/vendor/tee
set -u

TARGET=${1:?usage: $0 <box-ip>[:port]}
case $TARGET in *:*) ;; *) TARGET="$TARGET:5555" ;; esac
ROOT=${ROOT:-adbd}

adb connect "$TARGET" >/dev/null 2>&1 || true

# run a shell snippet on the box as root, read-only
rsh() {
  if [ "$ROOT" = su ]; then
    adb -s "$TARGET" shell "su 0 sh -c '$1'"
  else
    adb -s "$TARGET" shell "$1"
  fi
}

echo "== device"
rsh 'getprop ro.product.model; getprop ro.build.version.release; getprop ro.build.display.id; getprop ro.board.platform; echo "verifiedbootstate=$(getprop ro.boot.verifiedbootstate) flash.locked=$(getprop ro.boot.flash.locked) slot=$(getprop ro.boot.slot_suffix)"; id -u'

echo "== in-memory DEX payload (dalvik-DEX data mappings)"
rsh 'for n in zygote zygote64 system_server; do for p in $(pidof $n); do echo "$n pid=$p dex_data=$(grep -c "dalvik-DEX data" /proc/$p/maps)"; done; done; t=0; c=0; for m in /proc/[0-9]*/maps; do t=$((t+1)); grep -q "dalvik-DEX data" $m 2>/dev/null && c=$((c+1)); done; echo "processes_with_dex_data=$c of $t"'

echo "== Corejava / open_preference.xml"
rsh 'ls -ld /data/system/Corejava 2>&1; ls -la /data/system/Corejava/ 2>/dev/null | head -20; f=/data/system/shared_prefs/open_preference.xml; if [ -e $f ]; then ls -l $f; echo "keys:"; grep -o "name=\"[^\"]*\"" $f | sort -u; else echo "$f: absent"; fi'

echo "== libandroid_runtime.so"
rsh 'for l in /system/lib/libandroid_runtime.so /system/lib64/libandroid_runtime.so; do [ -e $l ] && { sha256sum $l; ls -lZ $l; }; done; grep libandroid_runtime /proc/mounts || echo "no bind mount over libandroid_runtime.so"'

echo "== vendor init hook (service factoryreset) and /mnt/vendor/tee"
rsh 'grep -n -A3 "service factoryreset" /vendor/etc/init/hw/*.rc /vendor/etc/init/*.rc 2>/dev/null || echo "no factoryreset service in vendor init"; grep " /mnt/vendor/tee " /proc/mounts || echo "/mnt/vendor/tee not mounted"; ls -la /mnt/vendor/tee 2>&1'

echo "== /mnt/vendor/tee audit (persistence that survives a factory reset)"
# On stock boxes the tee partition normally holds only OP-TEE storage (dirf.db, lost+found).
# README section 7.10: the vendor `factoryreset` hook runs /mnt/vendor/tee/factoryreset.sh as
# root after every boot, so ANY script there is persistence -- ours or an attacker's.
rsh 'cd /mnt/vendor/tee 2>/dev/null || { echo "no /mnt/vendor/tee"; exit 0; }; for f in * .[!.]*; do [ -e "$f" ] || continue; case "$f" in dirf.db|lost+found) echo "stock     $f";; factoryreset.sh|lar.so|patch.log|attempt|lar.so.disabled) echo "fix-file  $f";; *) echo "UNKNOWN   $f   <-- investigate";; esac; done; if [ -e factoryreset.sh ]; then echo "-- factoryreset.sh sha256: $(sha256sum factoryreset.sh | cut -d" " -f1)"; if grep -q "BADBOX" factoryreset.sh && grep -q "ctl.restart zygote" factoryreset.sh; then echo "-- looks like the neutralisation script from this guide; still read it:"; else echo "-- WARNING: factoryreset.sh is NOT the script from this guide -- read it before trusting the box:"; fi; head -40 factoryreset.sh; fi'

echo "== done (nothing was changed on the device)"
