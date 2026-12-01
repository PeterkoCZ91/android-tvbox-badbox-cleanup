# Known builds: A95X F3 Air II ROM

Fingerprints of `libandroid_runtime.so` builds in which the BADBOX loader (README §7) was found,
with the hashes of the neutralised copies. Legend as in the README: **[V]** verified on the
units in this guide, **[A]** assumption.

**Read this first.**

- Only **two units** were verified. This is a list of fingerprints, **not a guarantee of
  cleanliness**: a build that is not listed here is *unknown*, not clean, and a hash that matches
  here only says "same file as the one analysed".
- The stock vendor image of the second build contains the same payload (README §4.3, §7.8), so
  reflashing it is no cure.
- A neutralised library still contains the encrypted payload (README §7.3). Its hash marks a
  patched copy, not an infection and not a clean system.

| | Build 1 | Build 2 |
|---|---|---|
| `ro.build.fingerprint` | `Amlogic/oppen/oppen:11/RD2A.211001.002/lsh09281746:userdebug` | `Amlogic/oppen/oppen:11/RD2A.211001.002/lsh03071443:userdebug` (suffix after `userdebug` as on build 1) [A] |
| Build date | 2023-09-28 | 2024-03-07 (`eng.lsh.20240307.144524`) |
| Infected `libandroid_runtime.so` SHA-256 | `fc60d539907e0e41bcb0ec9ddd3b09e93357f0807c61405d3ff17c0d7d2bd259` | `bb52d2278dcee4cb5a0ffc096ea5bdb6290a0c427b9760f402ba61c873ed6e21` |
| Infected size (bytes) | 1 401 896 | 1 401 268 |
| Trigger file offset | `0x67ed4` | `0x67e24` |
| Original bytes | `9f f0 2c ed` | `9f f0 9c ec` |
| Patched bytes | `00 bf 00 bf` | `00 bf 00 bf` |
| Neutralised SHA-256 | `ef0839ec57b2e0fb87bbc7268b7f22157f67fa40c3a067205cbd736d3b9b1d44` | `b452176e4d8bb42398d5538c7c65ea5fee959e956bd6030e5f838ecdbff1d83d` |
| Neutralised size (bytes) | 1 401 896 (same, 4 bytes replaced) | 1 401 268 (same, 4 bytes replaced) |
| Level | [V] | [V] |

Both builds carry the same payload: the decrypted `dexData` is a DEX v035 of 169 364 bytes,
SHA-256 `422a6ec84ea74a33bd1f8ece32b7c3ddd554d82703d8a65045cd5309a9869516` [V].

Machine-readable hashes: [`ioc/iocs.json`](ioc/iocs.json), [`ioc/iocs.csv`](ioc/iocs.csv).

## How to contribute a build

Open an issue with the "Report a build" template. Send **only** these four things:

1. The output of `getprop ro.build.fingerprint`.
2. The SHA-256 of your copy of `/system/lib/libandroid_runtime.so`.
3. The file size in bytes.
4. The trigger offset and original bytes printed by `python3 tools/find_badbox_trigger.py <lib>`
   (or the statement that it reports the library as not infected).

**Do NOT send** MAC addresses, `uuid` values, IMEI, serial numbers, Wi-Fi names or passwords,
IP addresses, screenshots of settings screens, or the library file itself. None of that is
needed, and the repository is public.
