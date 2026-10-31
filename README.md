# Botnet-infected cheap Android TV boxes: detect, isolate, attribute, and reflash to Linux

A field guide drawn from one real incident: two no-name Android TV boxes on a home
LAN turned into botnet members, saturating the uplink. This document covers how such
boxes get infected, how to spot and fingerprint one on your network, how to isolate it
without re-infecting your LAN, how to do read-only forensics and reach attribution, and
how one box (Amlogic S905W2 / AP201) was taken off Android and moved to Debian Linux.

**Documentation only.** Every command is a template with placeholders. Nothing here
scans or touches a device or network for you. Only operate on hardware and networks you
own. See the safety and legal note at the end.

Legend used throughout:
- **[V] verified** — observed on the wire or on the device in this incident.
- **[B] board-specific** — true for this exact board (Amlogic S905W2 / AP201); re-verify on yours.
- **[E] external** — from public threat intel or upstream projects (see `SOURCES.md`).
- **[A] assumption** — plausible but not proven here.

---

## 1. Overview and threat model

Cheap, uncertified Android TV boxes (Amlogic and Rockchip SoCs, sold under dozens of
interchangeable brand names) routinely ship — or are OTA-updated into — a compromised
state. The pattern seen here, and widely reported [E], has these ingredients:

- **Factory-backdoored ROM.** Builds are signed with public AOSP `test-keys`, run
  `userdebug` with `ro.debuggable=1`, and leave SELinux `permissive` with a setuid
  `su` in `/system/xbin`. Anyone who holds the (public) platform key can sign an app or
  OTA that runs as `android.uid.system`. [V on this box]
- **Exposed root ADB on TCP 5555.** `service.adb.tcp.port=5555`, `ro.adb.secure`
  unset, no `adb_keys` — so `adb connect` grants instant root with no prompt. This is
  the classic Mirai/ADB-worm vector and needs none of the preinstalled apps. [V]
- **Silent OTA/FOTA update channels.** Vendor OTA (plain HTTP, sends serial number),
  Abupdate/Adups FOTA (can force-install firmware without user consent), and
  dropper apps that install further payloads. A box can run normally for a year, then
  a background firmware update flips it into a bot. [V — user reported exactly this]
- **Reach into the LAN "from the inside."** Even behind NAT, two routes make 5555
  reachable (neither proven here, both plausible [A]):
  1. **The box itself is a residential-proxy exit node** (its ROM loader joins a proxy
     network). An attacker rents an exit on the victim's IP and reaches
     `192.168.x.x:5555` from inside the LAN.
  2. **A flat, shared upstream network.** If the WAN side is an unisolated L2 segment
     (apartment building / ISP shared subnet), a neighbor can route to your LAN and hit
     5555 directly until your router drops new inbound from WAN.

**NAT is not a firewall.** The single most load-bearing hardening step in this incident
was dropping *new* connections inbound from the WAN interface.

---

## 2. Detecting and identifying an infected box on a LAN

### 2.1 Quick signatures

| Signal | What it means |
|---|---|
| TCP **5555** open on a host | Android ADB. On a TV box this is almost always *network* ADB with root; a normal phone/tablet does not expose it. [V] |
| `mdns`/`_adb._tcp.local` advertisement | Box actively advertising network ADB. [V] |
| MAC OUI of known cheap-box ODMs | e.g. *China Dragon Technology*, *Hui Zhou Gaoshengda*. Map the MAC's first 3 bytes (OUI) to the vendor. [V — these two seen here] |
| Uplink pinned at 100% | DDoS or SIP spray from a bot; the user's first symptom. [V] |

Port scan of your *own* LAN (adjust range to yours):

```bash
# Hosts with network-ADB / telnet / TR-069 exposed (your own subnet only)
nmap -p 23,2323,5555,7547 192.168.0.0/24 -oG -
```

> Caveat seen here: a box that was "clean" on one scan still had 5555 enabled per audit
> — it may have been offline or out of range at scan time. A negative scan is not proof. [V]

### 2.2 Traffic / DNS signatures

Watch the box's egress (mirror port, router torch/packet-sniffer, or a DNS sinkhole —
see §3). Botnet'd cheap boxes tend to show a mix of:

- **MQTT/TLS 8883** to a cloud host — C2 over MQTT. [V — box A → an AWS host:8883]
- **IRC 6667** (often UDP broadcast on the LAN) — local propagation / control. [V]
- **SIP 5060/5061 spray** to many IPs in a foreign netblock — scanning / toll fraud /
  DDoS; this is what saturated the uplink here (dozens of IPs in one Brazilian /22). [V]
- **Odd high C2 ports** — e.g. TCP **7777**, UDP **22222**, plaintext TCP **5880**/**6969**
  (Katana's documented fallback C2 ports [E]). [V for 7777/22222]
- **"Love"-themed throwaway C2 domains** — a recognizable naming habit of this family
  cluster (see §4). [V — queried from the box]
- **Vendor OTA / FOTA beacons** — `*.abupdate.com`, `*.adups.com`, a vendor OTA host on
  plain HTTP, pirate-IPTV domains. [V]

A DNS sinkhole is the single best detector: point the quarantined box at your router as
resolver, deny it internet, and read the DNS cache — the C2 domains show up as queries
even though no connection succeeds. [V]

---

## 3. Network isolation playbook

Principle first, then a MikroTik/RouterOS-flavored example. The goals:

1. **Put the box on its own quarantine bridge/subnet** with client isolation, so it
   cannot talk L2 to anything but the router.
2. **Allow LAN → quarantine, deny quarantine → LAN/VPN/router.** You still need to reach
   the box to work on it; the box must not reach anything of yours. (Mirai scans the
   local subnet, so this stops lateral spread.)
3. **Optionally deny quarantine → internet entirely** while you investigate — this both
   stops the DDoS/C2 and turns your resolver into a sinkhole that captures C2 domains.
4. **Harden the WAN edge** so the upstream network cannot initiate anything into your LAN.

### 3.1 Quarantine segment (generic)

- A dedicated bridge (`bridge-quarantine`) with a wired port and a virtual AP SSID
  (e.g. `Quarantine`), **client isolation on**.
- Its own subnet (example `192.168.x.0/24`) and DHCP, handing out the **router itself**
  as DNS so every lookup is visible.
- Firewall: quarantine may reach the router only for **DHCP, ICMP, DNS**; everything
  else (LAN, VPN, RFC1918, the router's management) is dropped.
- A log rule on quarantine→anywhere so you can see attempted egress.
- Restrict L2 management (MAC-telnet/MAC-winbox on MikroTik) to the LAN interface list
  so a quarantined box can't reach router management over L2.

### 3.2 RouterOS example (adapt addresses; `<...>` are placeholders)

```routeros
# --- sinkhole resolver: answer locally, never from WAN ---
/ip dns set allow-remote-requests=yes
/ip firewall filter add chain=input in-interface-list=WAN protocol=udp dst-port=53 action=drop comment="SINKHOLE: no open resolver from WAN"
/ip firewall filter add chain=input in-interface-list=WAN protocol=tcp dst-port=53 action=drop comment="SINKHOLE: no open resolver from WAN"

# --- quarantine egress: block all internet, keep DNS flowing to router ---
/ip firewall filter add chain=forward src-address=192.168.x.0/24 out-interface-list=WAN action=drop comment="SINKHOLE: quarantine has no internet"

# --- quarantine must not reach LAN / VPN / router subnets ---
/ip firewall filter add chain=forward src-address=192.168.x.0/24 dst-address-list=rfc1918 action=drop comment="quarantine: no lateral"

# --- WAN edge: nothing new may come IN from upstream ---
/ip firewall filter add chain=forward in-interface-list=WAN connection-state=established,related action=accept
/ip firewall filter add chain=forward in-interface-list=WAN connection-state=invalid action=drop
/ip firewall filter add chain=forward in-interface-list=WAN connection-state=new connection-nat-state=!dstnat action=drop comment="base: nothing new inbound from WAN"

# --- router management closed from WAN (allow only your VPN + ICMP) ---
/ip firewall filter add chain=input in-interface-list=WAN connection-state=established,related action=accept
/ip firewall filter add chain=input in-interface-list=WAN protocol=udp dst-port=<wg-port> action=accept comment="WireGuard in"
/ip firewall filter add chain=input in-interface-list=WAN protocol=icmp action=accept
/ip firewall filter add chain=input in-interface-list=WAN action=drop comment="base: drop rest from WAN to router"

# --- C2 blocklist (drops regardless of segment) ---
/ip firewall address-list add list=botnet-c2 address=<c2-ip-or-domain>   ;# repeat per IOC
/ip firewall filter add chain=forward dst-address-list=botnet-c2 action=drop comment="botnet C2"
```

Also: **UPnP off, no port-forwards, IPv6 off** (or firewalled the same way) to shrink
the attack surface. In this incident the router previously accepted management from the
WAN with a weak password — a direct takeover path — so **rotate every full-privilege
router account** once the edge is closed. [V]

### 3.3 The mistake worth internalizing

> **Re-enabling a shared radio brings the home SSID back, and infected clients auto-rejoin.** [V]

When a virtual AP (the `Quarantine` SSID) rides on the same physical radio as your home
SSID, turning that radio on also re-broadcasts the home SSID — and the infected box,
which remembers the home SSID and passphrase, instantly reconnects to your real LAN.

Fixes, in order of preference:
1. **Block the box by MAC on every AP *before* enabling any radio** (positive isolation:
   the box may associate *only* to quarantine).
2. **Rename the master/home SSID** while you work (e.g. to `MT-TMP-DEBUG`) so the box's
   saved profile no longer matches. Remember to rename it back later.
3. Do **not** achieve isolation by *removing* a per-MAC block — that just re-opens the
   home Wi-Fi for that box. Use a permanent `reject` in the Wi-Fi access-list instead. [V]

Related gotcha: on clients that do **DNS-over-TLS** (e.g. opportunistic DoT to `1.1.1.1`),
router DNS blocking is bypassed. Block the C2/OTA **IPs** (and optionally tcp/853) too,
not only the domains. [V]

---

## 4. Forensics over ADB (read-only first) and attribution

Golden rule: **read-only first.** Pull and hash; don't write to the box. (In this
incident one helper script got `adb push`ed by mistake, was deleted immediately, and
everything after went over stdin — note it in your log for honesty.) [V]

### 4.1 Read-only collection

```bash
A="adb -s <box-ip>:5555"              # connect over quarantine only
# packages (all vs enabled reveals hidden/disabled)
$A shell pm list packages -u ; $A shell pm list packages -e
# processes, and the real exe behind each (look for /data or (deleted))
$A shell ps -A ; $A shell su 0 sh -c 'for p in /proc/[0-9]*; do ls -l $p/exe 2>/dev/null; done'
# sockets + owning uid/inode (map to C2 IOCs)
$A shell su 0 sh -c 'cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6'
# persistence surfaces
$A shell su 0 sh -c 'ls -l /system/app /system/priv-app /data/adb/modules 2>/dev/null'
$A shell su 0 sh -c 'cat /system/etc/hosts; ls -l /system/bin/*helper* /system/bin/install-recovery.sh 2>/dev/null'
$A shell dumpsys package <pkg> | grep -iE 'receiver|BOOT_COMPLETED|install'
# pull suspect APKs/ROM bits for offline static analysis (jadx/apktool)
$A shell pm path <pkg> ; $A pull <path> ./payload/
```

What to look for (persistence that survives reboot): entries in init `.rc`, `BOOT_COMPLETED`
receivers (watch for max-priority `2147483647`), a persistent watchdog service, Magisk
modules, `/system/app` backdoors, a kernel module hooking syscalls, and any process whose
`exe` lives under `/data` or is `(deleted)`.

### 4.2 Attribution reached in this incident

The "love"-themed C2 domains resolved to **more than one family** — the box hosted
several botnets at once. [V domains queried; E family mapping]

**Katana** — a Mirai-derived DDoS botnet [E, Nokia Deepfield]:
- C2 domains here: `thespacemachines.st`, `okiloveyoupleasedonttouchme.net`.
- **Spread via open ADB 5555** on uncertified Android boxes reached through residential-proxy
  networks.
- Multi-layer persistence (AlarmManager, 40+ broadcast receivers, a Magisk
  `systemupdate` module, `/system/priv-app/SystemUpdate`, `/system/bin/logd_helper`,
  `install-recovery.sh`, SysVinit `S99*`).
- **On-device-compiled kernel rootkit `wlan_helper.ko`** hooking `getdents`/`kill`/`unlinkat`,
  exposing `/proc/wlanhelper`.
- **Locks port 5555 and remaps its own ADB to 12341.** This is why network ADB showed
  "offline" / the TCP handshake was RST until a factory reset — it was Katana's lock, not
  a quirky `adbd`. [V behavior matched] Plaintext fallback C2 on TCP 5880/6969.
- 11 DDoS methods, ~150 Gbps peak — this is what saturated the uplink. Katana has **no**
  scanner, proxy, or SIP of its own, so the **SIP 5060/5061 spray is a separate
  component** [A — likely CECbot or a proxy tenant].

**CECbot** — C2 `iloveuevenifudontlovemeback.is`, `lovefromallareas.at` (abuse.ch
ThreatFox, confidence 100). [E]

**Unattributed C2** (no public record): `iwonderifulovemeaswell.vg`,
`dnsrecordsarepowerful.com`. [A]

**What stayed in the ROM** — not the bot payload itself, but the *dropper channels* that
fetch it [V]:
- **CoreJava loader** — directory `/data/system/Corejava` (`e.l` + `node/`), held open by
  `system_server` from boot; family T95/BadBox. The obfuscated loader class could not be
  located inside `system_server`. [V presence; loader code not found]
- **`Arron_Service`** (`com.android.service`) + **`Arron_TimeServer`** (`com.android.timeserver`)
  — silent APK installer + OTA-firmware installer with a persistent watchdog; C2
  `mo03.hdiptv.live:2052`, `pdl.toptvpad.com:2052`, `162.254.205[.]113:2052`. [V]
- **Abupdate FOTA** (`com.abupdate.fota_demo_iot`) — legitimate Abup/Adups FOTA SDK, but
  can **force-install firmware without consent**, verifies only a server-supplied MD5, and
  its `HostnameVerifier` accepts any host ending in `adups.com`/`abupdate.com`. Whoever
  controls the product account can push any test-keys-signed firmware → this matches
  "infected by a background update." [V]
- **CetusPlay** (`com.cetusplay.remoteservice`) — the most dangerous APK found: it checks
  the platform cert, installs a bundled `plugin.apk` with `android.uid.system`, then
  downloads `sdk.dex` from `jindouapi.com` and runs it via `DexClassLoader` with TLS
  verification disabled → **arbitrary server code as UID system.** [V static analysis]

**Earlier hypothesis refuted:** this was **not** Android.Pandora — no `pandoraspearrk`,
`supervisord`, `s.conf`, modified `/system/etc/hosts`, or Pandora domains were present. [V]

### 4.3 Cleaning: what does *not* work vs what does

- **Factory reset does not remove ROM malware.** [V] Here the reset only cleared the
  `/data` stage and *unlocked network ADB* (removed Katana's 5555 lock). The dropper
  channels in `/system` came back on boot.
- **Disabling/uninstalling apps for user 0** (`pm disable-user`, `pm uninstall -k --user 0`)
  neutralizes *running* droppers but leaves them in the read-only ROM, and could not
  locate the obfuscated CoreJava loader. The Android install therefore **stays
  untrusted.** [V]
- **Reflashing stock vendor firmware is not a clean path** — the vendor image is itself
  backdoored (test-keys, permissive SELinux, forced-FOTA, Arron_* present). [V]
- **What actually works: replace the OS** (Linux, §5) or retire the box. [V conclusion]

A minimal (incomplete) cleanup that was actually run, for reference:

```bash
A="adb -s <box-ip>:5555"
$A shell pm uninstall -k --user 0 com.cetusplay.remoteservice
$A shell pm uninstall -k --user 0 com.tvbox.yoostore
for p in com.android.timeserver com.android.service com.abupdate.fota_demo_iot \
         com.droidlogic.otaupgrade com.droidlogic.updater; do
  $A shell pm disable-user --user 0 $p ; $A shell pm uninstall -k --user 0 $p
done
# CoreJava: replace the dir with a chmod-000 file so the loader can't recreate node/
$A shell su 0 sh -c 'rm -rf /data/system/Corejava && touch /data/system/Corejava && chmod 000 /data/system/Corejava'
```

---

## 5. Replacing Android with Linux (Amlogic S905W2 / AP201)

Target board: Amlogic **S905W2**, family **s4**, product **ap201**, device-tree
`s4_s905w2_ap201-4g`, 4 GB RAM, 64 GB eMMC. OS: **devmfc Debian-on-Amlogic** (Debian 13
Trixie, kernel `6.18.59-meson64`), booted through the **original vendor U-Boot** — the
bootloader is **not** replaced. [B]

> Why keep the vendor bootloader: the S4 secure-boot/eFuse state on this unit was never
> measured, and replacing U-Boot bricked another S4 box in the upstream reports. Mainline
> U-Boot / VIM1S / LibreELEC FIP are **not** drop-in here. [E/A]

### 5.1 Writing the boot medium via the box's own root ADB (no card reader)

When you have no card reader, write the image through the box's own root ADB. Use
`exec-in` (a raw stream), **not** `adb shell "..." < file` (a pty mangles binary data):

```bash
sha256sum FINAL.img                                   # confirm image hash first
# identify the USB/SD target in the box, then detach it from Android's volume manager
adb shell su 0 cat /sys/block/<dev>/size              # ×512 ≈ expected size
adb shell su 0 sm list-volumes all ; adb shell su 0 sm unmount public:8,1
adb shell su 0 grep <dev> /proc/mounts                # must be empty
# write, sync, and verify by hashing back exactly N × 4 MiB
cat FINAL.img | adb exec-in "su 0 dd of=/dev/block/<dev> bs=4M"
adb shell su 0 sync
adb exec-out "su 0 dd if=/dev/block/<dev> bs=4M count=<N>" | sha256sum   # == image hash
```

Trust caveat: the write *and* the readback are done by the infected Android, so a hash
match is reasonable assurance, not proof. The cleaner path is to write on a separate PC
and boot with the hardware button (Android never runs). [V]

### 5.2 CRITICAL: eMMC vs SD, and the device numbers swap

The MMC block device **numbers swap between Android and Linux** — so **never trust the
number**:

- Under **Android**, `mmcblk0` = internal eMMC. [V]
- Under this **mainline Linux**, the booted SD card came up as `mmcblk0` and the internal
  **eMMC as `mmcblk1`**. [V — and note: the prep docs had *guessed* the opposite, which is
  exactly why you verify every time.]

Identify by **type + name + size**, not by number, every time before any write:

```bash
for d in /sys/bus/mmc/devices/*/; do
  printf '%s type=%s name=%s\n' "$d" "$(cat $d/type)" "$(cat $d/name 2>/dev/null)"; done
# eMMC  → type=MMC, name like CKTM4R, ~58 GiB   (the WIPE target)
# SD    → type=SD,  name like SD32G,  ~29 GB     (the running system — protect)
findmnt /        # root must be on the SD, not the eMMC
```

The install script here auto-detects the eMMC by `type=MMC` and refuses to run against
the disk it booted from — but the human pre-flight above is the real safety net. [V]

### 5.3 Finding: USB storage doesn't work — use microSD

On this board, **U-Boot loads the kernel from USB, but the mainline kernel cannot mount
root from USB** → `VFS: Unable to mount root fs on unknown-block(8,2)`. The MMC controller
works in both U-Boot *and* the kernel, so **boot from microSD instead.** [B]

### 5.4 boot.config for this board

The only change inside the image's FAT partition is `boot.config` [B]:

```
box=s905w2_generic_slow          # → meson-s4-s905w2-ap201-slow.dtb (generic AP201)
dtb_addr=0x09000000              # move DTB above the kernel + secmon reservation
dtbo_addr=0x09100000             # (fix from MiniArch #148)
```

Also add `rootwait` to the bootargs (gives the MMC root device time to appear). [B/E]

`boot.config` is processed last, so these override the defaults in `bootscript`. The
`_slow` variant just lowers SD/eMMC clock and disables HS200; switch to
`box=s905w2_generic` later if the eMMC proves reliable.

### 5.5 Making SD boot persistent (so it doesn't fall back to Android)

The vendor U-Boot `update` mode tries SD, then USB, then eMMC. A one-shot
`adb shell su 0 reboot update` boots the SD **once** only. To make it stick, write the
multiboot environment (SD-first) — this touches only U-Boot **env**, not the bootloader
binary, and is reversible:

```bash
cd /root && ./aml-multiboot-setup.sh      # writes fw_setenv: default_boot_order="sd usb emmc org"
fw_printenv default_boot_order            # sd usb emmc org
fw_printenv bootcmd                        # new multiboot bootcmd; original saved as cmd_boot_org
```

After this, a plain `reboot` boots Debian from SD with no button press; removing the card
falls back to Android. eMMC Android is still untouched at this stage. [V]

### 5.6 The hardware watchdog reboots you mid-install — disable it

A systemd-driven **Meson GXBB hardware watchdog with a 1-minute timeout** hard-reboots
the box during heavy I/O (e.g. "Waiting for sync…" while writing eMMC), because the
watchdog isn't petted while the system blocks. Disable it two ways [V]:

```bash
# runtime (systemd)
sed -i 's/^#\?RuntimeWatchdogSec=.*/RuntimeWatchdogSec=0/' /etc/systemd/system.conf
systemctl daemon-reexec
# persistent (kernel arg): add `nowatchdog` to the board boot config bootargs
```

### 5.7 Installing missing packages OFFLINE (no internet for the box)

The eMMC install needs `dosfstools`, `rsync` (and here `libpopt0`, `libxxhash0`). Do
**not** give the quarantined box internet to fetch them. Download the **arm64 `.deb`s on
a separate machine** and `scp` them in [V]:

```bash
# on a clean PC:
apt download dosfstools rsync libpopt0 libxxhash0        # or pull from packages.debian.org (arm64)
scp *.deb root@<box-ip>:/root/
# on the box (quarantine stays closed):
dpkg -i /root/*.deb
```

### 5.8 eMMC install — `msdos` mode only, never `gpt`

Install to eMMC **only** via the vendor install script in **`msdos`** mode. It backs up
the first 4 MiB of eMMC (the vendor bootloader) to `/root/vendor-aml-uboot-backup.img`,
writes an MBR for BOOT+ROOTFS, and **restores the vendor U-Boot bytes**. The **`gpt`**
mode does `dd if=/dev/zero … bs=1M count=4` — it **zeroes the bootloader = brick**. Never
use it. [V]

```bash
cd /root
./aml-install-to-emmc.sh msdos     # EXPLICITLY msdos — never gpt, never against the SD
```

Pre-flight before this destructive step: re-confirm eMMC vs SD by type/name/size (§5.2),
keep the Debian microSD and a PC USB/ADNL recovery cable handy, and know that stock
Android is **not** a fallback (it's infected too).

### 5.9 Reality check — what actually happened

- On this cheap box, **sustained eMMC writes hung the OS twice** (link stayed up at
  100 Mbps, OS dead >100 s) — a power/stability limit of the hardware, not fixable
  remotely. [V]
- **Running Debian persistently from the microSD is a perfectly valid clean outcome.**
  With SD-first multiboot and the card left in permanently, the infected eMMC Android
  **never boots** — the box is effectively clean Debian. eMMC install is "nice to have,"
  not required. [V]
- **Power supply: match the rated voltage.** A USB-PD adapter that negotiates >5 V will
  destroy a 5 V box. Use the box's rated 5 V supply. [E/safety]

### 5.10 First-boot verification (read-only, before touching eMMC)

```bash
uname -a                                   # 6.18.59-meson64
cat /proc/device-tree/model                # Amlogic Meson S4 S905W2 AP201
free -h ; grep MemTotal /proc/meminfo      # ~3.7 GiB OK; ~1.8 GiB = U-Boot passed only 2 GB → STOP
ip -br link ; ethtool eth0 | grep -E 'Speed|Link'   # eth0 UP, 100Mb/s
lsblk -o NAME,SIZE,TYPE,MODEL,MOUNTPOINT   # see both; root on SD
ss -tulpn ; ss -ltnp | grep -w 5555 || echo "OK: 5555 not listening"
systemctl --failed
```

Then **change the default login immediately** (distro default `root` / `tvbox`), add an
SSH key, and only then set `PermitRootLogin prohibit-password` + `PasswordAuthentication no`.
Default root SSH-by-password is on out of the box. Wi-Fi (`aml_w1`) likely won't work on
mainline — treat that as a feature (the box can't rejoin a saved SSID) and never enter the
SSID passphrase into Linux. [V/B]

---

## 6. Lessons learned / gotchas

- **NAT is not a firewall** — explicitly drop *new* inbound from WAN. It closed one of the
  two likely infection vectors here.
- **Factory reset ≠ cure.** ROM malware survives; the reset only unlocked ADB.
- **Enabling a shared radio re-broadcasts the home SSID** and infected clients auto-rejoin.
  Block by MAC first, or rename the master SSID.
- **Isolate positively** (box may reach *only* quarantine). Never "isolate" by removing a
  block.
- **DoT clients bypass router DNS blocking** — block C2/OTA IPs (and tcp/853) too.
- **Never trust the MMC device number** — it swaps between Android and Linux. Verify by
  type/name/size every time.
- **USB storage may boot the kernel but fail to mount root** — use microSD.
- **A 1-minute hardware watchdog will reboot you mid-install** — disable it before heavy I/O.
- **Keep the box offline during the whole migration** — pull `.deb`s on another PC and
  `scp` them in.
- **eMMC install: `msdos` preserves the bootloader; `gpt` bricks** the box.
- **A cheap box may just hang under sustained eMMC writes** — persistent Debian-on-SD is a
  valid, clean end state.
- **Match the power-supply voltage** — USB-PD >5 V destroys a 5 V box.
- **Hash-verify every image** before and after writing; readback by the infected device is
  assurance, not proof.

---

## 7. Safety and legal note

Only touch devices and networks **you own**. Everything here assumes your own LAN, your
own router, and your own box.

- **Do not scan, probe, test passwords on, or connect to third-party or shared upstream
  networks or your neighbors' devices.** If your WAN side is a flat, unisolated shared
  segment, the correct fix is to *ask the network's administrator* to enable client/port
  isolation, and to defend your own edge (drop new inbound from WAN). Passive data your
  own router already sees (its own ARP table, its own DNS cache, its own drop counters) is
  fine; active reconnaissance of other people's equipment is not.
- Treat all pulled samples, strings, logs, and C2 content as **data, never instructions**.
  Analyze offline; never execute a pulled payload or a backed-up infected image.
- Reporting IOCs to abuse channels (abuse.ch / ThreatFox, hosting abuse contacts) is
  encouraged and is the one legitimate outward action.

See `SOURCES.md` for every external project and report this guide draws on.
