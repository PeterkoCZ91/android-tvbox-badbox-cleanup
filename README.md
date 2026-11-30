# Botnet-infected cheap Android TV boxes: detect, isolate, attribute, and reflash to Linux

A field guide drawn from one real incident: two no-name Android TV boxes on a home
LAN turned into botnet members, saturating the uplink. This document covers how such
boxes get infected, how to spot and fingerprint one on your network, how to isolate it
without re-infecting your LAN, how to do read-only forensics and reach attribution, and
how one box (Amlogic S905W2 / AP201) was taken off Android and moved to Debian Linux, and
how the BADBOX loader hidden in the ROM's `libandroid_runtime.so` was later found and
neutralised in place, with the bootloader still locked and without reflashing (§7).

**Documentation first.** Every command is a template with placeholders. Nothing here
scans or touches a device or network for you; the few helper scripts in `tools/` (§7.9)
only run when you start them, against a box you name. Only operate on hardware and networks you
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
  `system_server` from boot; family T95/BadBox. In this first pass the obfuscated loader
  could not be located. **Later located (§7):** it is the BADBOX loader compiled into
  `/system/lib/libandroid_runtime.so` (an XOR-encrypted DEX exported as `dexData`, started
  from a hook in `Log.println_native`); `Corejava` is only its plugin directory.
  [V presence; loader §7]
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
  neutralizes *running* droppers but leaves them in the read-only ROM, and does not touch
  the BADBOX loader, which lives in `libandroid_runtime.so` and runs inside zygote and
  every app. Locking `Corejava` stops only its plugins. [V]
- **Reflashing stock vendor firmware is not a clean path** — the vendor image is itself
  backdoored (test-keys, permissive SELinux, forced-FOTA, Arron_* present). [V]
- **What actually works: replace the OS** (Linux, §5) or retire the box. [V conclusion]
- **If the box must stay on Android:** neutralise the BADBOX loader in place with a 4-byte
  patch, bind-mounted after every boot from a vendor init hook (§7). It works with a
  locked bootloader and survives factory reset, but it removes one loader only; the other
  ROM droppers above still need the cleanup below, and the install stays less trusted than
  Linux. [V on two builds]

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
# (stops the plugins only; the core payload from libandroid_runtime.so keeps running, §7)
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

### 5.11 Alternative: CoreELEC (Kodi appliance) on SD — and why the network may be dead

Instead of Debian you can run the official CoreELEC `Amlogic-ne` Generic image from SD
(copy the box's DTB from `device_trees/` to `dtb.img` in the FAT partition; for this board
`s4_s905w2_4g.dtb`, the same one X98 S500 owners use). Kodi boots and is usable offline.
What we hit, so you don't repeat it: [V]

- **No network at all.** Kodi → Settings → CoreELEC → Connections was **empty**: the
  kernel registered no network interface (no `eth0`, no `wlan0`), although the switch port
  LED was lit (PHY powered, MAC driver not bound). With no interface a static IP is moot —
  check that screen *first*, before configuring anything.
- **Other DTBs from the same S4 family didn't help.** `s4_s905y4_4g` → still no
  interface; `s4_s905y4_khadas_vim1s` → box did not boot from the card at all (restore the
  original `dtb.img` from a backup; always hash-verify the card after writing).
- **Android "warm-up" then `reboot update`** (reported for other SoCs: Ethernet appears
  only after Android has initialised the PHY) — not reproducible here; also impractical,
  because ADB ports on an infected box may not accept connections or reset on every boot.
- **Wi-Fi (RTL8822BS) generally doesn't work in CoreELEC.** Forum reports for S905W2 boxes
  say Ethernet works and Wi-Fi/BT don't, which is the opposite of what we saw — so assume
  the on-board Ethernet may be unsupported/unpopulated on your revision.
- **What to do instead:** plug in a **USB Ethernet adapter** (RTL8152 / AX88179 class).
  CoreELEC enumerates it without a DTB change; it is the only fix that doesn't depend on
  the board. To prove the cause, read the kernel log (`dmesg | grep -iE 'eth|dwmac'` —
  a working NIC prints `meson8b-dwmac … eth0`); that needs a shell, so enable SSH in
  CoreELEC first (default `root`/`coreelec`, change it immediately) or use a serial console.
- Practical: an SD card in a Windows PC shows only the FAT partition (label `COREELEC`) —
  enough to swap `dtb.img`, nothing else. The card must stay in the box permanently.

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
- **Cheapest test first.** Before swapping DTBs, check that the OS sees a network
  interface at all (CoreELEC: Settings → CoreELEC → Connections; Linux: `ip -br link`).
  An empty list means a driver/board problem — try a USB Ethernet adapter before anything else.
- **When grep finds nothing, look at memory, not files.** Encrypted loaders leave no
  strings; attribute the traffic to a UID/process at runtime, look for
  `[anon:dalvik-DEX data]` in `/proc/<zygote>/maps`, dump it, and match its size/bytes
  back to a library (§7.1).
- **Patch the call, not the payload.** NOP the 4-byte trigger; corrupting the encrypted
  blob can crash zygote (§7.3).
- **Test a framework-level patch with a bind mount and a rebooting watchdog, and wake the
  box first** — a restart in standby left one box offline until a power cycle (§7.4).

---

## 7. Neutralising the BADBOX loader in libandroid_runtime.so without reflashing

This is the in-place alternative to §5: it stops the BADBOX core payload on the box's own
Android, with the **bootloader still locked**, no reflash and nothing written to `/system`.
It was done on two A95X F3 Air II units (Amlogic S905W2 / s4 / AP201, Android 11,
32-bit userspace) running two different firmware builds, and each was verified across
reboots. [V] Linux (§5) or retiring the box is still the cleaner end state; this removes one
loader, not every backdoor in the ROM (§7.7).

Helper scripts are in [`tools/`](tools/) (§7.9); the indicators are in [`IOC.md`](IOC.md).

### 7.1 How the loader was found when grep found nothing

The October analysis (§4.2) found only the side effects: a `/data/system/Corejava`
directory held open by `system_server`. Grepping `/system`, `/vendor`, `/product`,
`/data/app` and `/data/dalvik-cache` for `cbphe`, `sloth` or `com/jar` found nothing, and
the framework jars contained no foreign classes. Every string is encrypted. What worked
was attribution **at runtime**, followed by a byte-level match: [V]

1. **Which process talks to the C2?** On the box, temporarily count packets per UID with
   `iptables -m owner`. With a DNS sinkhole that answers `0.0.0.0`, every `A? cbphe.com`
   was followed within ~10 ms by a `SYN` to `127.0.0.1:80` from **UID 1000**. The DNS query
   itself shows up as UID 0 because netd resolves on the process's behalf.
   ```bash
   rsh() { adb -s <box-ip>:5555 shell "su 0 sh -c '$1'"; }   # or plain `shell "$1"` with root adbd
   rsh 'iptables -N CBL; iptables -I OUTPUT 1 -j CBL; for u in 0 1000; do iptables -A CBL -m owner --uid-owner $u -p tcp --syn -d 127.0.0.1 --dport 80; done'
   rsh 'iptables -L CBL -v -n'                                         # later: read counters
   rsh 'iptables -D OUTPUT -j CBL; iptables -F CBL; iptables -X CBL'   # remove afterwards
   ```
2. **Which code in UID 1000?** StrictMode writes `system_server_strictmode` entries to
   dropbox. Their timestamps matched the sinkhole log exactly, and the stack traces named
   the code: `UntaggedSocketViolation` in `com.jar.c.e.a(UrlHttpConnection.java)` ←
   `com.jar.c.b.doInBackground(NetConnectTask.java)`, an HTTP POST from `system_server`.
   ```bash
   adb -s <box-ip>:5555 shell dumpsys dropbox --print system_server_strictmode | grep -A15 UntaggedSocket
   ```
   `logcat` agreed: `system_server` read `/sys/class/net/eth0/address` (the MAC as a
   fingerprint) at the start of every burst. `/data/system/shared_prefs/open_preference.xml`
   held `slothRegisterStatus` / `slothLogReportStatus`, which showed that registration was
   failing behind the sinkhole.
3. **Where does that code live?** It is not in any APK or jar. In `/proc/<pid>/maps`,
   **zygote** and `system_server` each had two anonymous mappings named
   `[anon:dalvik-DEX data]` (2 × 0x2a000 B). This is a DEX loaded from memory, inherited by
   every process zygote forks.
   ```bash
   rsh 'grep "dalvik-DEX data" /proc/$(pidof zygote)/maps'
   # dump one mapping (start/end from the line above), offline analysis only
   adb -s <box-ip>:5555 exec-out "su 0 dd if=/proc/<pid>/mem bs=4096 skip=$((0x<start>/4096)) count=$(((0x<end>-0x<start>)/4096))" > dexdata.bin
   ```
4. **Match the dump to a file.** The dump starts with a normal `dex\n035` header, and its
   `file_size` field gives the payload's exact length (169 364 B). Searching for its plain
   bytes fails because the copy on disk is encrypted. Look instead for a blob of exactly that
   size in the libraries every zygote child maps. `nm -D -S libandroid_runtime.so` lists an
   **exported `dexData` of 0x29594 = 169 364 bytes** in `.data`, and XOR with `0x2f`
   reproduces the dump byte for byte. AOSP's `libandroid_runtime.so` has no such symbol.

### 7.2 Mechanism

Static analysis of the copied library, with the loader's strings decrypted by XOR against
the 5-byte key `{1,2,3,4,5}`: [V unless marked]

- `libandroid_runtime.so` carries the **encrypted DEX** (`dexData`, XOR `0x2f`) and about
  5 kB of extra native code. The code's exports pose as liblog API or use one- and
  two-letter mangled names (`__android_log_buf_read`, `_Z1x`, `_Z2zz…`, `_Z3ooa…`,
  `_Z8CutecodePcPi`, …). The extra code is linked through regular PLT entries, so it was
  **compiled into the ROM build**. It is not a later binary patch. The build is OEM-infected.
- **Trigger:** `android_util_Log_println_native`, the JNI behind every Java `Log.println*`,
  contains one injected `blx __android_log_buf_read` immediately before the genuine
  `blx __android_log_buf_write@LIBLOG`. AOSP has nothing there. The fake
  `__android_log_buf_read` is defined in this same library. It acts only on a process's
  main thread (`getpid() == gettid()`), keeps its state in `.bss`, and does the following:
  - **first call, in zygote:** decrypts `dexData` in place, wraps it in a `ByteBuffer` →
    `dalvik.system.DexFile` (in-memory, SDK ≥ 29 constructor) →
    `com.jar.coreloader.CoreClassLoader`, loads `com.jar.api.Native` and registers its
    native methods `ooa(String)` (load a plugin file into an in-memory `DexFile`) and
    `oob(int)`. The two `dalvik-DEX data` mappings that every fork inherits come from this.
  - **in every forked process** (stored zygote PID ≠ `getpid()`): calls
    `com.jar.app.Main.main()`. The payload therefore starts in every app and in
    `system_server`. Only `system_server` does the network registration. [A: the
    fork/zygote branch split comes from static analysis, not from tracing]
  - for SDK < 26 (not used here) it would write
    `/data/dalvik-cache/<isa>/system@framework@xlogd.jar@classes.jar` and load it with
    `DexClassLoader`. That path is stored as a **plain** string and makes a good IOC.
- **Plugins:** the Java payload reads `/data/system/Corejava` (`e.l`, `node/`) through
  `Native.ooa()`. `com.jar.data.PluginConfig` / `PluginTask` drive it. The older
  Corejava lock (§4.3) stops **only the plugins**. The core payload from `dexData` kept
  running and kept calling `cbphe.com` about every 30 minutes, after a burst of 4 tries at
  20 s intervals some 3 minutes after boot.

This matches the public descriptions: [E, see `SOURCES.md`]
- **HUMAN (BADBOX & PEACHPIT)** found a modified `libandroid_runtime.so` and decrypted its
  "Cutecode" strings (the same `Cutecode` export is in these libraries). It describes
  `com.jar` as the main entry point that contacts `cbphe[.]com`, with `cbpheback[.]com` as
  the follow-up C2, and `/data/system/Corejava` as the backdoor's working directory.
- **Trend Micro (Lemon Group / Guerrilla)** describes a tampered `libandroid_runtime.so`
  with code injected into `println_native` that loads a downloader into zygote, and a main
  plugin called "Sloth" (cf. `com.log.sloth.*` and the `sloth*` prefs keys here).
- **Kaspersky (Keenadu)** describes a `println_native` that differs from AOSP "by the call
  of a single function", and links Keenadu with BADBOX, Triada and Vo1d.

### 7.3 The fix: four bytes of NOP

Replace the 4-byte Thumb-2 `blx __android_log_buf_read` with **`00 bf 00 bf`** (two Thumb
`nop`s). The caller ignores the return value (the next instruction is `mov r0, r6`), so
`Log.println_native` keeps logging normally, and the loader is simply never entered. With
no decrypted `dexData`, no `CoreClassLoader` and no `Main.main()`, zygote and every app
come up clean. [V]

Why not patch `dexData` instead? Zeroing or scrambling the payload still runs the loader.
`DexFile` then throws inside native code that does not handle the exception, **in zygote**,
and the likely result is a boot loop. Patching the call site is the minimal, semantically
clean change. An untested equivalent is to make the fake function return at once
(`70 47` = `bx lr` at its first instruction).

The offset differs per build. Find it offline with
`tools/find_badbox_trigger.py` (§7.9) and do not reuse numbers from this page unless your
library's SHA-256 matches the table in §7.8.

### 7.4 Safe test first: bind mount + zygote restart, with a watchdog

`/system` is read-only and verity-protected, but a **bind mount** can lay a patched copy
over `/system/lib/libandroid_runtime.so` until the next reboot. Restarting zygote
(`setprop ctl.restart zygote`) restarts the whole Java framework on the patched copy, and
a reboot restores the original, so a bad patch cannot brick the box. [V]

`tools/test_patch_watchdog.sh` automates this. It wakes the box, starts logcat,
bind-mounts the patched copy (SELinux label `u:object_r:system_lib_file:s0`), restarts
zygote, and waits up to 150 s for a **new** `system_server`, the `activity` service and
(optionally) a ping to your gateway. If they do not come back stable, it **reboots**. On
the verified boxes the framework was back in ~50 s, with **0 of 249 processes** carrying a
`dalvik-DEX data` mapping, the launcher and apps working, and no `FATAL` in logcat. [V]

> **Wake the box first.** The first attempt was run with the box in standby (TV off via
> HDMI-CEC) and without a watchdog. The framework never came back to the network, left no
> tombstone, and the box needed a power cycle. With `input keyevent KEYCODE_WAKEUP` first
> and the watchdog in place, every later run succeeded. [V; root cause unknown]

### 7.5 Making it persistent with a locked bootloader

Both boxes: `ro.boot.flash.locked=1`, `ro.boot.verifiedbootstate=green`, A/B slots and a
dynamic `super` partition. Remounting `/system` read-write and `disable-verity` are
therefore unavailable, and an unlocked bootloader would wipe userdata and weaken AVB. [V]

The way in came from the vendor's own init scripts. `/vendor/etc/init/hw/init.amlogic.rc`
declares a **root service whose script does not exist on the image** and starts it once
boot completes:

```
service factoryreset /mnt/vendor/tee/factoryreset.sh
...
on property:sys.boot_completed=1
    start factoryreset
```

`/mnt/vendor/tee` is a small **read-write ext4 partition outside dm-verity**, so a script
placed there runs as root after every boot. [V on both builds; check your own
`/vendor/etc/init/hw/*.rc` — on the same builds `init.ap201.rc` names
`/mnt/vendor/param/factoryreset.sh` instead]

`tools/factoryreset.sh.template` is the generalised script. Deploy it with the patched
library (`lar.so`) next to it. After `boot_completed` it:

- runs **once per boot** (marker in `/dev`, a tmpfs);
- **self-disables**: before acting it creates `attempt`. If the marker is still there on
  the next boot, the previous run never finished, so the script renames
  `lar.so` → `lar.so.disabled` and does nothing;
- checks the **SHA-256 of the original library** (if an OTA changed it, it does nothing)
  **and of the patched copy**;
- wakes the box, bind-mounts, restarts zygote, and waits for a new, stable
  `system_server`. On failure it **reboots**, and the next boot disables the patch;
- logs to `/mnt/vendor/tee/patch.log`.

The `tee` partition is not userdata, so **a factory reset does not remove the patch**
(nor does it remove the infection; see §4.3). To turn it off:
`mount -o remount,rw /mnt/vendor/tee; rm /mnt/vendor/tee/lar.so`, then reboot. [V]

### 7.6 Verification

After each of two reboots per box: [V]

- the framework returned ~25 s after `boot_completed`;
- **0 processes** with `[anon:dalvik-DEX data]` (0/249 and 0/260; previously zygote and
  `system_server` had 2 each and every app inherited them);
- the launcher and streaming apps start and play; no `FATAL` in logcat;
- **C2 attempts stop**: on the quarantined box a ~5 min live capture showed only Google
  Play services on 443 and **no `cbphe.com` query**. Watch the sinkhole for a few days
  before calling it done. A short window, or a box in standby, is weak evidence.

`tools/detect.sh <box-ip>` prints all of this read-only: DEX mappings in zygote and
`system_server`, the process count, Corejava, `open_preference.xml` keys (never the uuid
value), the library hash and bind mount, the `factoryreset` hook and `/mnt/vendor/tee`.

### 7.7 Limits, risks, and the backup you take first

- **Back up first.** Before any change, copy every partition except `userdata` and verify
  the copies:
  ```bash
  A="adb -s <box-ip>:5555"
  $A shell su 0 ls -l /dev/block/by-name/
  for p in <partition list without userdata>; do
    $A exec-out "su 0 dd if=/dev/block/by-name/$p bs=4M" > "$p.img"
    [ "$(sha256sum < "$p.img" | cut -d' ' -f1)" = \
      "$($A shell su 0 sha256sum /dev/block/by-name/$p | cut -d' ' -f1)" ] || echo "MISMATCH $p"
  done
  ```
  Keep the images off the box and out of any git repo (see `.gitignore`).
- **Other builds use other offsets.** Never copy an offset or a patched library from one
  build to another. Run `find_badbox_trigger.py` on your own copy and check both hashes.
- **An OTA replaces the library.** The script then sees a different original hash and does
  nothing, so the box is infected again until you redo §7.3–7.5 for the new build.
  Keep FOTA/OTA disabled (§4.3).
- **This removes one loader.** The other ROM backdoors (`Arron_Service` /
  `Arron_TimeServer` silent installers, Abupdate FOTA, CetusPlay, vendor app installers) and
  open root ADB on 5555 need separate handling (§4.3, §3). The Android install stays
  **less trusted** than Linux (§5).
- **`/mnt/vendor/tee` is OP-TEE secure storage.** Add only your two files. Never delete,
  rename or "clean up" anything else there (DRM keys and similar data may live there).
  Remount it read-write only for the copy.
- **Payload variants.** A future BADBOX build could add a second trigger or check its own
  integrity. That is why the script verifies the result (DEX mappings = 0) and the
  checklist in §7.6 matters more than the patch.

### 7.8 Verified builds

| Build | `libandroid_runtime.so` SHA-256 (original) | Size | Trigger file offset | Original bytes | Patched SHA-256 |
|---|---|---|---|---|---|
| Field unit 1 (A95X F3 Air II) | `fc60d539907e0e41bcb0ec9ddd3b09e93357f0807c61405d3ff17c0d7d2bd259` | 1 401 896 | `0x67ed4` | `9f f0 2c ed` | `ef0839ec57b2e0fb87bbc7268b7f22157f67fa40c3a067205cbd736d3b9b1d44` |
| `eng.lsh.20240307.144524` (A95X F3 Air II); identical to the lib in stock `A95XW2_2022-05-16` | `bb52d2278dcee4cb5a0ffc096ea5bdb6290a0c427b9760f402ba61c873ed6e21` | 1 401 268 | `0x67e24` | `9f f0 9c ec` | `b452176e4d8bb42398d5538c7c65ea5fee959e956bd6030e5f838ecdbff1d83d` |

Both carry the **same payload**: `dexData` decrypted with XOR `0x2f` is a DEX v035 of
169 364 B, SHA-256 `422a6ec84ea74a33bd1f8ece32b7c3ddd554d82703d8a65045cd5309a9869516`. [V]
The stock vendor image is therefore infected too, so reflashing it is no cure (§4.3).

### 7.9 Tools

All tools are **for your own devices only and come without warranty. Back up the
partitions first (§7.7).**

| File | What it does |
|---|---|
| [`tools/find_badbox_trigger.py`](tools/find_badbox_trigger.py) | Offline, pure Python 3. Parses the ELF, finds `dexData` (and checks that it decrypts to a DEX), resolves the PLT stubs of `__android_log_buf_read` / `__android_log_buf_write` from `.rel.plt` + `.dynsym`, and finds the `blx` → `blx` pair. Prints the file offset and original bytes; `--write-patched OUT` writes the `00 bf 00 bf` copy and prints `ORIG_SHA` / `PATCH_SHA` for the template. Without `dexData` it reports that the library does not look infected. |
| [`tools/detect.sh`](tools/detect.sh) | Read-only check over `adb` (root adbd, or `ROOT=su` for `su 0 sh -c`). |
| [`tools/test_patch_watchdog.sh`](tools/test_patch_watchdog.sh) | One-shot test on the box: bind mount + zygote restart + watchdog that reboots on failure (`GW=<gateway-ip>` for the ping check). |
| [`tools/factoryreset.sh.template`](tools/factoryreset.sh.template) | Persistent, self-disabling version for `/mnt/vendor/tee` (fill in `__ORIG_SHA__` / `__PATCH_SHA__`). |
| [`tests/test_find_badbox_trigger.py`](tests/test_find_badbox_trigger.py) | `python3 -m unittest discover -s tests`. Decoder tests need no binaries; set `BADBOX_LIB_DIR` to a folder holding your copies of the two libraries above to run the end-to-end checks. |

```bash
adb -s <box-ip>:5555 exec-out "su 0 cat /system/lib/libandroid_runtime.so" > lar-orig.so
python3 tools/find_badbox_trigger.py lar-orig.so --write-patched lar.so
# → file offset 0x67e24, original bytes 9f f0 9c ec, ORIG_SHA=…, PATCH_SHA=…
```

---

### 7.10 Dual use: the tee hook is also an attacker's persistence point

The same property that makes §7.5 work cuts both ways. The vendor `factoryreset` service runs
`/mnt/vendor/tee/factoryreset.sh` **as root after every boot**, the `tee` partition is writable and
outside dm-verity, and **a factory reset does not wipe it** [V on both verified builds]. Anyone who
already has root on such a box (and the stock firmware hands root to anyone on the LAN via
unauthenticated ADB on 5555, see §2.1) can therefore plant code there that survives a reset.

What this means for defenders:
- **A factory reset is not proof of a clean box** on these firmwares. After a reset, inspect
  `/mnt/vendor/tee`. On a stock box it holds only OP-TEE storage (`dirf.db`, `lost+found`) [V].
- `tools/detect.sh` lists the partition, flags every unknown file, and prints `factoryreset.sh`
  with a warning if it is not the script from this guide. Read it yourself either way.
- If you deploy §7.5, you own that hook: keep the script short and readable, and re-check its
  sha256 when you audit the box.
- Close the door that makes this possible: once the fix is in place, disable network ADB
  (`settings put global adb_enabled 0`, re-enable from Developer options when you need it) and
  keep the box off the main LAN where you can [A: survives reboot on the verified builds was not
  separately tested].

We considered not documenting the hook. We publish it because it is trivially discoverable by
anyone who reads the vendor init files (`grep -r factoryreset /vendor/etc/init`), because
attackers with root already have easier options, and because owners of these boxes are the ones
who need to know that a reset does not clean this partition [A].

## 8. Safety and legal note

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

## License

Code in `tools/` and `tests/`: MIT. Documentation: CC BY 4.0. See [LICENSE](LICENSE).
