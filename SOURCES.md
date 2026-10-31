# Sources

Every external project, report, and reference this guide draws on. Threat-intel IOCs
(C2 domains/IPs) are intentionally included in the guide itself as defensive indicators.

## Linux-on-Amlogic projects and board specifics

- **devmfc/debian-on-amlogic** — https://github.com/devmfc/debian-on-amlogic
  (README: https://github.com/devmfc/debian-on-amlogic/blob/main/README.md) — the chosen
  distro: Debian/Ubuntu with a mainline kernel and a generic S905W2/AP201 DTB, booted via
  the original vendor U-Boot; documents `reboot update` from rooted Android, SD/USB boot,
  the `aml-multiboot-setup.sh` / `aml-install-to-emmc.sh` scripts, and the `boot.config`
  `box=` profiles.
- **devmfc/debian-on-amlogic discussion #76** — https://github.com/devmfc/debian-on-amlogic/discussions/76
  — a "4 GB" S905W2 box that reported 2 GB because the vendor bootloader passes the real
  RAM size; the reason to verify RAM and Ethernet from SD/USB before any eMMC install.
- **warpme/miniarch issue #148** — https://github.com/warpme/miniarch/issues/148 — a user
  tested retail A95X F3 Air II (PCB S905W2_V83, AP201-like) on USB and SD; source of the
  `dtb_addr=0x09000000` / `dtbo_addr=0x09100000` fix for the kernel/DTB load-address
  collision, and of the SD-boots-on-this-model data point.
- **warpme/miniarch issue #152** — https://github.com/warpme/miniarch/issues/152 — why a
  custom bootloader can't be assumed: retail F3 Air II / TV98 runs vendor U-Boot, and
  replacing U-Boot bricked one unit (likely active secure boot). Backs the "keep the
  vendor bootloader" rule.
- **warpme/miniarch (README)** — https://github.com/warpme/miniarch/blob/master/README.md
  — the fallback MythTV-oriented distro (`s905w2-ap201` profile), kept as a second attempt.
- **LibreELEC/amlogic-boot-fip — s4.inc** — https://github.com/LibreELEC/amlogic-boot-fip/blob/master/s4.inc
  — packaging recipe that can inject a custom BL33 into an S4 image; requires vendor binary
  blobs and S4 packaging tools, so it is not a complete, drop-in boot chain for this board.
- **CoreELEC wiki — Amlogic USB Burning Tool** — https://wiki.coreelec.org/coreelec:aml_usb_tool
  — the offline USB-burn recovery path; where the "leave `Overwrite key` OFF" guidance
  comes from (unique per-device provisioning).
- **CoreELEC wiki — device-specific firmware** — https://wiki.coreelec.org/coreelec:aml_firmware
  — matching a burn image to the exact board revision.
- **Amlogic vendor U-Boot (BL33 Kconfig, s4_ap201)** — https://android.googlesource.com/platform/external/u-boot/+/85456d35639a7a126d820f7db5801b1f837502bb/bl33/v2019/board/amlogic/Kconfig
  — confirms an `s4_ap201` BL33 config exists upstream (the editable part only, not a full
  signed image).
- **U-Boot mainline S4 port status (mailing list)** — U-Boot mailing list, thread msg07453 (archived at mail-archive.com under the u-boot list)
  — the upstream S4 U-Boot port targets Khadas VIM1S, not AP201, and reports broken eMMC
  reads; reinforces "do not flash a VIM1S bootloader onto AP201."
- **AOSP — dynamic partitions** — https://source.android.com/docs/core/ota/dynamic_partitions/implement
  and **AOSP — A/B (seamless) updates** — https://source.android.com/docs/core/ota/ab/ab_implement
  — reference for reading the box's `super`/A-B partition layout during the flash-map work.

## Botnet / malware attribution and threat intel

- **Nokia Deepfield — Katana report (deepfield/public-research)** —
  https://github.com/deepfield/public-research (katana/report.md) — attribution of
  `thespacemachines.st` / `okiloveyoupleasedonttouchme.net` to **Katana** (Mirai-derived
  DDoS): ADB-5555 + residential-proxy spread, the `wlan_helper.ko` kernel rootkit, the
  5555-lock / ADB-remap-to-12341 behavior, plaintext C2 on 5880/6969, ~150 Gbps DDoS, and
  that Katana carries no scanner/proxy/SIP.
- **abuse.ch ThreatFox** — https://threatfox.abuse.ch — identified the **CECbot** C2
  domains `iloveuevenifudontlovemeback.is` and `lovefromallareas.at` (confidence 100), and
  the initial Mirai-C2 flag on `thespacemachines.st`.
- **abuse.ch MalwareBazaar** — https://bazaar.abuse.ch — sample corroboration for the
  Mirai/Katana family cluster.
- **Dr.Web — Android.Pandora** — https://news.drweb.com/show/?i=14743 — the Pandora
  profile (`pandoraspearrk`, `supervisord`, `s.conf`, `/system/etc/hosts` edits) that was
  checked for and **refuted** on this box.
- **BleepingComputer — "Android.Pandora" TV-box backdoor** —
  https://www.bleepingcomputer.com/news/security/android-tv-boxes-infected-by-pandora-malware-via-malicious-firmware-update/
  — reporting on firmware-update-delivered TV-box backdoors; context for the "infected by a
  background update" vector.
- **The Hacker News — Pandora / malicious firmware updates on Android TV boxes** —
  https://thehackernews.com/2023/09/pandora-malware-targets-android-tv.html — same
  firmware-channel context.
- **desktopecho/t95-h616-malware** — https://github.com/desktopecho/t95-h616-malware — the
  community teardown of the **CoreJava** loader (`/data/system/Corejava`, system_server
  injection) on T95/BadBox-class boxes; basis for identifying that dropper here.
- **QiAnXin XLab — "Kimwolf" / cheap-Android-box botnet research** —
  https://blog.xlab.qianxin.com — corroborating research on Mirai-derived botnets spreading
  through cheap Android boxes and open ADB.
- **SecurityWeek — residential proxy networks on compromised devices** —
  https://www.securityweek.com — context for how rented residential-proxy exit nodes reach
  a LAN "from the inside."
- **Krebs on Security — residential proxies / badbox ecosystem** —
  https://krebsonsecurity.com — further residential-proxy and cheap-TV-box ecosystem
  context (e.g. BadBox takedown coverage).

## Dropper-channel endpoints identified by static APK analysis (threat intel, blockable)

Found in the box's own APKs during offline static analysis; listed so defenders can block
them. Not external reports — provenance is this incident's `apk-analyza.md` / `payload-forensika.md`.

- `jindouapi.com` (`w.`/`log.`), `down.cetusplay.com:10086`, `api.cetusplay.com`,
  `dd.cetusplay.com`, `yaokong.wukongtv.com` — CetusPlay remote-code loader chain.
- `iotapi.abupdate.com`, `iotmqtt.abupdate.com:1883/1884`, `iotapi.adups.com`,
  `*-test.abupdate.com` — Abup/Adups FOTA.
- `mo03.hdiptv.live:2052`, `pdl.toptvpad.com:2052`, `162.254.205[.]113:2052` — Arron_Service C2.
- vendor OTA host on plain HTTP:2300, pirate-IPTV `*.hdiptv.live`, `www.tvboxgroup.com`,
  `aats.amlogic.com` — OTA / telemetry channels.
