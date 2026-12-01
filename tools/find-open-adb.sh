#!/usr/bin/env bash
# find-open-adb.sh -- READ-ONLY LAN scan for hosts listening on TCP 5555 (network ADB).
#
# Usage: find-open-adb.sh [-t SECONDS] [--no-nmap] CIDR     (e.g. 192.168.0.0/24)
#
# For each open port it prints the IP and, only if adb connects, ro.product.model and
# ro.debuggable via `adb shell getprop`. Nothing is written to the device.
#
# WARNING: a box with open ADB may be compromised (README section 2). Isolate it (own
# VLAN / no WAN, quarantine) BEFORE you connect to it with adb; connecting from a normal
# LAN host exposes your adb key and the box may react. Scan only networks you own.
# Only private/loopback ranges, /16 or smaller, are accepted.
set -u

TIMEOUT=1
USE_NMAP=1
CIDR=""
while [ $# -gt 0 ]; do
  case "$1" in
    -t) TIMEOUT="${2:-}"; shift 2 || { echo "-t needs a value" >&2; exit 2; } ;;
    --no-nmap) USE_NMAP=0; shift ;;
    -h|--help) sed -n '2,13p' "$0"; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) CIDR="$1"; shift ;;
  esac
done
[ -n "$CIDR" ] || { echo "usage: $0 [-t SECONDS] [--no-nmap] CIDR" >&2; exit 2; }
case "$TIMEOUT" in ''|*[!0-9]*) echo "timeout must be an integer" >&2; exit 2 ;; esac

ip2int() { local a b c d; IFS=. read -r a b c d <<<"$1"; echo $(( (a<<24) + (b<<16) + (c<<8) + d )); }
int2ip() { echo "$(( ($1>>24)&255 )).$(( ($1>>16)&255 )).$(( ($1>>8)&255 )).$(( $1&255 ))"; }

[[ "$CIDR" =~ ^([0-9]{1,3}(\.[0-9]{1,3}){3})/([0-9]{1,2})$ ]] || { echo "bad CIDR: $CIDR" >&2; exit 2; }
BASE="${BASH_REMATCH[1]}"; LEN="${BASH_REMATCH[3]}"
for o in ${BASE//./ }; do [ "$o" -le 255 ] || { echo "bad address: $BASE" >&2; exit 2; }; done
[ "$LEN" -ge 16 ] && [ "$LEN" -le 32 ] || { echo "prefix must be /16../32" >&2; exit 2; }

B=$(ip2int "$BASE")
MASK=$(( (0xFFFFFFFF << (32-LEN)) & 0xFFFFFFFF ))
START=$(( B & MASK )); END=$(( START | (~MASK & 0xFFFFFFFF) ))
case "$(int2ip "$START")" in
  10.*|127.*|192.168.*) ;;
  172.1[6-9].*|172.2[0-9].*|172.3[01].*) ;;
  *) echo "refusing non-private range: $CIDR" >&2; exit 2 ;;
esac

echo "WARNING: isolate any device found here before touching it with adb (see header)." >&2

FOUND=()
if [ "$USE_NMAP" = 1 ] && command -v nmap >/dev/null 2>&1; then
  while read -r ip; do FOUND+=("$ip"); done < <(
    nmap -n -Pn -p 5555 --open --max-retries 1 --host-timeout 30s -oG - "$CIDR" 2>/dev/null |
      awk '/\/open\//{print $2}')
else
  first=$START; last=$END
  if [ "$LEN" -le 30 ]; then first=$((START+1)); last=$((END-1)); fi
  tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
  for (( i=first; i<=last; i++ )); do
    ip=$(int2ip "$i")
    ( timeout "$TIMEOUT" bash -c "exec 3<>/dev/tcp/$ip/5555" 2>/dev/null && echo "$ip" ) &
    # throttle to 64 parallel probes
    while [ "$(jobs -rp | wc -l)" -ge 64 ]; do sleep 0.05; done
  done > "$tmp"
  wait
  while read -r ip; do FOUND+=("$ip"); done < <(sort -V "$tmp")
fi

if [ "${#FOUND[@]}" -eq 0 ]; then echo "no open TCP 5555 in $CIDR"; exit 0; fi

for ip in "${FOUND[@]}"; do
  echo "OPEN 5555: $ip"
  command -v adb >/dev/null 2>&1 || continue
  timeout 10 adb connect "$ip:5555" >/dev/null 2>&1
  model=$(timeout 10 adb -s "$ip:5555" shell getprop ro.product.model 2>/dev/null | tr -d '\r')
  if [ -n "$model" ]; then
    dbg=$(timeout 10 adb -s "$ip:5555" shell getprop ro.debuggable 2>/dev/null | tr -d '\r')
    echo "  adb answered: model=$model ro.debuggable=${dbg:-?}"
  else
    echo "  adb did not answer (port open but not ADB, or authorization required)"
  fi
  adb disconnect "$ip:5555" >/dev/null 2>&1
done
