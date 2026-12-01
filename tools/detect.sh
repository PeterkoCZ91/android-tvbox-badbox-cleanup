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
#   * extra indicators: /data/local/tmp/.uuid, Corejava mode/size, boot-security props
#     (ro.debuggable, ro.boot.flash.locked, ro.boot.verifiedbootstate, ro.adb.secure),
#     vbmeta flags (4 bytes read from /dev/block/vbmeta_a), SELinux mode and the names
#     of listening ports
#   * a table of known libandroid_runtime.so sha256 values (infected / neutralised)
#   * a one-line verdict (last line) and a matching exit code:
#       NOT DETECTED               0
#       NEUTRALISED                10   bind mount of the neutralised lib, 0 DEX mappings
#       LOADER PRESENT, NOT ACTIVE 11   infected lib or BADBOX artefacts, 0 DEX mappings
#       ACTIVE                     12   DEX mappings in zygote / system_server
#       UNKNOWN                    3    could not read the box (no adb, no root, no zygote)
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

# known sha256 of libandroid_runtime.so (see README section 7.8)
SHA_INFECTED_1=fc60d539907e0e41bcb0ec9ddd3b09e93357f0807c61405d3ff17c0d7d2bd259
SHA_INFECTED_2=bb52d2278dcee4cb5a0ffc096ea5bdb6290a0c427b9760f402ba61c873ed6e21
SHA_NEUTRALISED=b452176e4d8bb42398d5538c7c65ea5fee959e956bd6030e5f838ecdbff1d83d
# neutralised variant of build 1 (fc60d539..., injected call @0x67ed4)
SHA_NEUTRALISED_1=ef0839ec57b2e0fb87bbc7268b7f22157f67fa40c3a067205cbd736d3b9b1d44

sha_label() {
  case $1 in
    "$SHA_INFECTED_1") echo "INFECTED (known build 1)" ;;
    "$SHA_INFECTED_2") echo "INFECTED (known build 2)" ;;
    "$SHA_NEUTRALISED") echo "NEUTRALISED (patched lib from this guide)" ;;
    "$SHA_NEUTRALISED_1") echo "NEUTRALISED (patched lib, build 1)" ;;
    *) echo "unknown (not in table)" ;;
  esac
}

echo "== device"
out_dev=$(rsh 'getprop ro.product.model; getprop ro.build.version.release; getprop ro.build.display.id; getprop ro.board.platform; echo "verifiedbootstate=$(getprop ro.boot.verifiedbootstate) flash.locked=$(getprop ro.boot.flash.locked) slot=$(getprop ro.boot.slot_suffix)"; id -u' 2>&1)
echo "$out_dev"
uid=$(printf '%s\n' "$out_dev" | tail -n 1 | tr -d '\r')

echo "== in-memory DEX payload (dalvik-DEX data mappings)"
out_dex=$(rsh 'for n in zygote zygote64 system_server; do for p in $(pidof $n); do echo "$n pid=$p dex_data=$(grep -c "dalvik-DEX data" /proc/$p/maps)"; done; done; t=0; c=0; for m in /proc/[0-9]*/maps; do t=$((t+1)); grep -q "dalvik-DEX data" $m 2>/dev/null && c=$((c+1)); done; echo "processes_with_dex_data=$c of $t"' 2>&1)
echo "$out_dex"

echo "== Corejava / open_preference.xml"
rsh 'ls -ld /data/system/Corejava 2>&1; ls -la /data/system/Corejava/ 2>/dev/null | head -20; f=/data/system/shared_prefs/open_preference.xml; if [ -e $f ]; then ls -l $f; echo "keys:"; grep -o "name=\"[^\"]*\"" $f | sort -u; else echo "$f: absent"; fi'

echo "== extra indicators (.uuid, Corejava mode/size, open_preference.xml)"
out_ind=$(rsh 'for f in /data/local/tmp/.uuid /data/system/Corejava /data/system/shared_prefs/open_preference.xml; do if [ -e $f ]; then echo "indicator $f present mode=$(stat -c %a $f 2>/dev/null) size=$(stat -c %s $f 2>/dev/null)"; else echo "indicator $f absent"; fi; done' 2>&1)
echo "$out_ind"

echo "== libandroid_runtime.so"
out_lib=$(rsh 'for l in /system/lib/libandroid_runtime.so /system/lib64/libandroid_runtime.so; do [ -e $l ] && { sha256sum $l; ls -lZ $l; }; done; grep libandroid_runtime /proc/mounts || echo "no bind mount over libandroid_runtime.so"' 2>&1)
echo "$out_lib"

echo "== known libandroid_runtime.so sha256 table"
echo "  infected    $SHA_INFECTED_1"
echo "  infected    $SHA_INFECTED_2"
echo "  neutralised $SHA_NEUTRALISED"
echo "  neutralised $SHA_NEUTRALISED_1"
lib_hashes=$(printf '%s\n' "$out_lib" | grep -oE '^[0-9a-f]{64}' | sort -u)
for h in $lib_hashes; do echo "  on box: $h -> $(sha_label "$h")"; done
[ -n "$lib_hashes" ] || echo "  on box: no sha256 read"

echo "== boot security props"
out_props=$(rsh 'for k in ro.debuggable ro.boot.flash.locked ro.boot.verifiedbootstate ro.adb.secure; do echo "$k=$(getprop $k)"; done' 2>&1)
echo "$out_props"

echo "== vbmeta flags (4 bytes at offset 120, read only)"
# AVB header: flags is a big-endian uint32 at offset 120 (bit0 = verity off, bit1 = verification off)
out_vb=$(rsh 'dd if=/dev/block/vbmeta_a bs=1 skip=120 count=4 2>/dev/null | od -An -tx1' 2>&1)
vb_hex=$(printf '%s' "$out_vb" | tr -d ' \r\n')
if printf '%s' "$vb_hex" | grep -qE '^[0-9a-f]{8}$'; then
  echo "vbmeta_a flags=0x$vb_hex"
else
  echo "vbmeta_a flags: not readable"
fi

echo "== SELinux"
echo "mode=$(rsh 'getenforce' 2>&1 | tr -d '\r')"

echo "== listening ports (local address only)"
rsh '(ss -lntu 2>/dev/null || netstat -lntu 2>/dev/null) | awk "NR>1{print \$5}" | sort -u; awk "\$4==\"0A\"{print \$2}" /proc/net/tcp /proc/net/tcp6 2>/dev/null | sort -u' 2>&1

echo "== vendor init hook (service factoryreset) and /mnt/vendor/tee"
rsh 'grep -n -A3 "service factoryreset" /vendor/etc/init/hw/*.rc /vendor/etc/init/*.rc 2>/dev/null || echo "no factoryreset service in vendor init"; grep " /mnt/vendor/tee " /proc/mounts || echo "/mnt/vendor/tee not mounted"; ls -la /mnt/vendor/tee 2>&1'

echo "== /mnt/vendor/tee audit (persistence that survives a factory reset)"
# On stock boxes the tee partition normally holds only OP-TEE storage (dirf.db, lost+found).
# README section 7.10: the vendor `factoryreset` hook runs /mnt/vendor/tee/factoryreset.sh as
# root after every boot, so ANY script there is persistence -- ours or an attacker's.
rsh 'cd /mnt/vendor/tee 2>/dev/null || { echo "no /mnt/vendor/tee"; exit 0; }; for f in * .[!.]*; do [ -e "$f" ] || continue; case "$f" in dirf.db|lost+found) echo "stock     $f";; factoryreset.sh|lar.so|patch.log|attempt|lar.so.disabled) echo "fix-file  $f";; *) echo "UNKNOWN   $f   <-- investigate";; esac; done; if [ -e factoryreset.sh ]; then echo "-- factoryreset.sh sha256: $(sha256sum factoryreset.sh | cut -d" " -f1)"; if grep -q "BADBOX" factoryreset.sh && grep -q "ctl.restart zygote" factoryreset.sh; then echo "-- looks like the neutralisation script from this guide; still read it:"; else echo "-- WARNING: factoryreset.sh is NOT the script from this guide -- read it before trusting the box:"; fi; head -40 factoryreset.sh; fi'

echo "== done (nothing was changed on the device)"

# ---- verdict -------------------------------------------------------------------------
dex_total=$(printf '%s\n' "$out_dex" | grep -oE ' dex_data=[0-9]+' | cut -d= -f2 | awk '{s+=$1} END{print s+0}')
dex_procs=$(printf '%s\n' "$out_dex" | sed -n 's/^processes_with_dex_data=\([0-9]*\) of .*/\1/p' | tail -n 1)
n_pids=$(printf '%s\n' "$out_dex" | grep -c ' pid=[0-9]')
bind_mount=0
printf '%s\n' "$out_lib" | grep -qE ' /system/lib(64)?/libandroid_runtime\.so ' && bind_mount=1
has_infected=0; has_neut=0
for h in $lib_hashes; do
  case $h in
    "$SHA_INFECTED_1" | "$SHA_INFECTED_2") has_infected=1 ;;
    "$SHA_NEUTRALISED" | "$SHA_NEUTRALISED_1") has_neut=1 ;;
  esac
done
artefacts=$(printf '%s\n' "$out_ind" | grep -c '^indicator .* present')

verdict=; reason=; rc=3
if ! printf '%s' "$uid" | grep -qE '^[0-9]+$'; then
  verdict=UNKNOWN; reason="cannot talk to the box over adb"
elif [ "$uid" != 0 ]; then
  verdict=UNKNOWN; reason="no root (uid=$uid), set ROOT=su"
elif [ -z "$dex_procs" ] || [ "$n_pids" -eq 0 ]; then
  verdict=UNKNOWN; reason="no zygote/system_server PID or no maps readable"
elif [ "$dex_total" -gt 0 ] || [ "$dex_procs" -gt 0 ]; then
  verdict=ACTIVE; rc=12
  reason="dalvik-DEX data mappings: zygote/system_server=$dex_total, processes=$dex_procs"
elif [ "$bind_mount" = 1 ] && [ "$has_neut" = 1 ] && [ "$has_infected" = 0 ]; then
  verdict=NEUTRALISED; rc=10
  reason="neutralised libandroid_runtime.so is bind-mounted, 0 DEX mappings"
elif [ "$bind_mount" = 1 ]; then
  verdict=UNKNOWN; reason="bind mount over libandroid_runtime.so with a sha256 not in the table"
elif [ "$has_infected" = 1 ]; then
  verdict="LOADER PRESENT, NOT ACTIVE"; rc=11
  reason="infected libandroid_runtime.so on disk, 0 DEX mappings"
elif [ "$artefacts" -gt 0 ]; then
  verdict="LOADER PRESENT, NOT ACTIVE"; rc=11
  reason="$artefacts BADBOX artefact file(s) present, 0 DEX mappings"
else
  verdict="NOT DETECTED"; rc=0
  reason="0 DEX mappings, no known artefacts, lib sha256 not infected"
fi
echo "VERDICT: $verdict -- $reason"
exit "$rc"
