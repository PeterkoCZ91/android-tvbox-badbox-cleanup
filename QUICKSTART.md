# Quickstart: is my Android TV box infected with BADBOX, and what now?

For people with no ADB experience. This page only points to the full guide
([README.md](README.md)); it adds nothing new. Read-only checks first, change nothing yet.

## 1. Five minutes: symptoms

Cheap, uncertified Android TV boxes (generic brands, "unlocked / fully loaded" sellers) are
the typical carriers (README section 1). Warning signs (README section 2.1):

- Your Internet uplink is saturated although nobody is using it.
- The box is slow or hot while idle, or ads/apps appear that nobody installed.
- Your router or a port scan shows TCP port **5555** open on the box (network ADB).
- The box's MAC prefix belongs to an unknown ODM vendor.

No symptoms does not prove the box is clean (README section 2.1, caveat).

## 2. Isolate the box first (README section 3)

1. Move it to a network **without Internet**: a guest/quarantine Wi-Fi or VLAN with WAN
   blocked, or simply unplug its Ethernet cable and forget the Wi-Fi network on it.
2. It must not reach your other devices (README 3.1: client isolation, no access to LAN).
3. Do **not** sign in to any account (Google, streaming, banking) on the box, and remove
   accounts you already signed in on it.
4. Beware: infected boxes re-join the home Wi-Fi by themselves (README 3.3). Block the
   box by MAC on every access point.

## 2a. Before touching the box: back it up

Before you change anything on the box, make a read-only copy of its partitions (README 7.7).
Needs `adb` and the box reachable over network ADB inside the quarantine:

```sh
tools/backup-partitions.sh <box-ip>
```

Nothing is written to the box; each image is checked against a sha256 computed on the
device, and a re-run resumes. If adbd is not root, use `ROOT=su tools/backup-partitions.sh <box-ip>`.
The images can hold Wi-Fi passwords, tokens and the payload itself: **never share them and
never put them in git** (add `partition-backup/` and `*.img` to `.gitignore`).

## 2b. Checking a downloaded ROM before flashing

Offline check of a firmware you are about to flash (no box, no network, nothing is executed):

```sh
tools/scan_firmware.py <path>
```

`<path>` is a `libandroid_runtime.so`, an unpacked system directory, or a `system.img` /
`super.img` (needs `simg2img`, `lpunpack`, `debugfs`; the script says what is missing).

| Verdict | Meaning | Exit code |
|---|---|---|
| `NOT DETECTED` | no BADBOX loader structure | 0 |
| `NEUTRALISED` | known repaired build, or payload present but call NOPed | 10 |
| `INFECTED-KNOWN` | hash matches a verified infected build | 11 |
| `INFECTED-VARIANT` | structure matches, hash unknown: a new build | 11 |
| (unknown) | nothing scannable, unreadable input, missing tools | 3 |

Do not flash anything other than `NOT DETECTED`. Compare the hash with `KNOWN-BUILDS.md`. If
you find a build that is not listed, report it with the issue template "Report a build"
(`.github/ISSUE_TEMPLATE/report-build.md`; fingerprint and hash only, no personal data).

## 3. Run the check: `tools/detect.sh`

Needs a PC with `adb` installed (Android platform-tools), on the same isolated network
as the box. The script is read-only: it writes nothing to the box.

1. On the box: Settings > About > tap *Build number* 7 times, then Developer options >
   enable *USB debugging* / *ADB debugging* (network ADB). Find the box IP in its network
   settings. Only do this on a box you own, and only inside the quarantine (README 9).
2. On the PC:

   ```bash
   tools/detect.sh <box-ip>            # box gives root over adb
   ROOT=su tools/detect.sh <box-ip>    # adb is not root: use su
   ```

3. Read the **last line**, `VERDICT: ...`, and the exit code (`echo $?`):

| Exit | VERDICT | Meaning |
|---|---|---|
| 0 | NOT DETECTED | No known BADBOX loader or artefacts. Not a proof the box is safe. |
| 10 | NEUTRALISED | The patched library from this guide is in place, loader inactive. |
| 11 | LOADER PRESENT, NOT ACTIVE | Infected library or BADBOX files found, not running right now. |
| 12 | ACTIVE | The BADBOX payload is running in memory. |
| 3 | UNKNOWN | Could not read the box (no adb, no root, no zygote). Fix access and rerun. |

## 4. What to do per verdict (links only)

- **12 or 11 (infected):** reflashing the vendor firmware is not a cure, the stock image
  is infected too (README 4.3, 7.8). Options: replace Android with Linux (README section 5),
  or neutralise the loader in place (README section 7), or retire the box. Keep it
  isolated meanwhile. Extra hardening: README section 8.
- **10:** nothing more is required for this loader, but other ROM backdoors remain
  (README 7.7). Keep it in quarantine and disable network ADB when not needed (README 8.4).
- **0:** keep the isolation if symptoms persist, check the network side (next section).
  Other builds can differ from the verified ones (README 7.7, 7.8).
- **3:** see the usage notes in `tools/detect.sh` (header) and README 7.9.

Indicators: [IOC.md](IOC.md). Verified builds and hashes: README 7.8.

## 5. Network defence

- **DNS blocklists** for the BADBOX / PEACHPIT C2 domains (for example `cbphe[.]com`) in
  formats for AdGuard Home, Pi-hole, dnsmasq, Unbound and MikroTik:
  [blocklists/README.md](blocklists/README.md). Read its "Limits": DoH/DoT and a second
  DHCP DNS bypass it, and blocking is not cleaning.
- **Find other boxes with open ADB** on your own LAN (read-only scan, private ranges only):

  ```bash
  tools/find-open-adb.sh 192.168.0.0/24
  ```

  Isolate anything it finds **before** you connect to it with adb (script header).
- Suricata rules: `rules/badbox.rules`.

## 6. Cautions

- **Read-only first.** Look before you change anything (README section 4).
- **Back up before any intervention** (README 7.7); keep images off the box and out of git.
- Never copy offsets or patched libraries between different firmware builds (README 7.7).
- Never put tokens, passwords or keys into scripts, issues or reports.
- When reporting publicly, do **not** post identifiers: uuid, MAC address, IMEI, serial
  numbers, public IP, Wi-Fi name. The detect script prints only key names, never the
  per-device uuid value; do not add it.
- Only touch devices and networks you own (README section 9).

## 7. Where to report

Only channels already listed in this repository (README section 9, SOURCES.md):

- C2 domains and samples: abuse.ch ThreatFox, https://threatfox.abuse.ch, and the hosting
  provider's abuse contact.
- Preinfected streaming boxes (US): FBI IC3, https://www.ic3.gov/psa/2025/psa250605
- Background reading: HUMAN Satori report, see SOURCES.md.
