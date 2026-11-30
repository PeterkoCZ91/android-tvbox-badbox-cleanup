#!/system/bin/sh
# test_patch_watchdog.sh -- one-shot, NON-persistent test of a patched
# libandroid_runtime.so, with a watchdog that reboots the box if the framework
# does not come back.
#
# ONLY for your own device. NO WARRANTY. Back up all partitions (except userdata)
# and verify the copies by sha256 before running this (README section 7.7).
#
# Nothing is written to /system: the patched copy is bind-mounted over the original
# and zygote is restarted. Any reboot (including the watchdog's own) brings back the
# original library, so a bad patch cannot boot-loop the box.
#
# Usage (as root on the box; run it detached so it survives the adbd restart that the
# framework restart may cause):
#   adb -s <box-ip>:5555 push lar.so /data/local/tmp/lar.so
#   adb -s <box-ip>:5555 shell chcon u:object_r:system_lib_file:s0 /data/local/tmp/lar.so
#   adb -s <box-ip>:5555 push tools/test_patch_watchdog.sh /data/local/tmp/
#   adb -s <box-ip>:5555 shell 'GW=<gateway-ip> nohup sh /data/local/tmp/test_patch_watchdog.sh >/dev/null 2>&1 &'
#   # ~1-3 min later:
#   adb -s <box-ip>:5555 shell cat /data/local/tmp/t/watch.log
# (prefix the box-side commands with `su 0 sh -c '...'` if adbd is not root)
#
# Set GW to an address the box should be able to ping when healthy (your router /
# the quarantine gateway). Leave it empty to skip the network check.
#
# IMPORTANT: the script wakes the box first (KEYCODE_WAKEUP). The first test on a
# real box was run while it was in standby and without a watchdog; the framework
# never came back to the network and the box needed a power cycle.

PATCHED=${PATCHED:-/data/local/tmp/lar.so}
LIB=/system/lib/libandroid_runtime.so
GW=${GW:-}
D=/data/local/tmp/t
mkdir -p $D
L=$D/watch.log
echo "start $(date)" > $L

logcat -v time -b main,system,crash > $D/logcat.txt 2>&1 &
LC=$!

input keyevent KEYCODE_WAKEUP
sleep 2

sha256sum "$PATCHED" >> $L
if ! mount -o bind "$PATCHED" $LIB; then
  echo "bind mount failed, nothing changed" >> $L
  kill $LC; exit 1
fi
echo "bind ok" >> $L
sha256sum $LIB >> $L
OLD=$(pidof system_server)
echo "restart zygote $(date) (old system_server=$OLD)" >> $L
setprop ctl.restart zygote

OK=0
i=0
while [ $i -lt 30 ]; do
  i=$((i + 1))
  sleep 5
  SS=$(pidof system_server)
  NET=1
  if [ -n "$GW" ]; then ping -c1 -W2 "$GW" >/dev/null 2>&1 || NET=0; fi
  if [ -n "$SS" ] && [ "$SS" != "$OLD" ] && [ $NET = 1 ] && service check activity | grep -q found; then
    sleep 20                                   # stable for 20 s?
    if [ "$(pidof system_server)" = "$SS" ]; then OK=1; break; fi
  fi
  echo "t=$((i * 5)) system_server=$SS zygote=$(pidof zygote) net=$NET" >> $L
done

echo "result OK=$OK $(date)" >> $L
if [ $OK = 1 ]; then
  echo "dex_zygote=$(grep -c 'dalvik-DEX data' /proc/"$(pidof zygote)"/maps) dex_system_server=$(grep -c 'dalvik-DEX data' /proc/"$(pidof system_server)"/maps)" >> $L
  kill $LC
  exit 0
fi
kill $LC
echo "REBOOT" >> $L
sync
reboot
