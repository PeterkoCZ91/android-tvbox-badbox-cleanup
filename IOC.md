# Indicators of compromise: BADBOX loader in libandroid_runtime.so

Defensive indicators for the loader described in README §7. Legend as in the README:
**[V]** seen on the two boxes in this guide, **[E]** from public threat intel
(`SOURCES.md`), **[A]** assumption. The Katana / CECbot / dropper-channel indicators are in
README §2.2 and §4.2 and at the end of `SOURCES.md`.

Block domains at your resolver **and** block the resolved IPs. Clients with DoT/DoH or a
second DHCP-supplied DNS server can bypass a DNS-only block (README §3.3).

## Network

| Indicator | Role | Level |
|---|---|---|
| `cbphe[.]com` | BADBOX core payload registration (`com.jar`): a burst of 4 tries at 20 s intervals ~3 min after boot, then about every 30 min, HTTP POST from `system_server` | [V] queried by both boxes; [E] HUMAN |
| `cbpheback[.]com` | BADBOX follow-up C2 after the boot-time contact | [E] HUMAN |
| `ycxrl[.]com` | BADBOX C2 | [E] HUMAN |
| `dcylog[.]com` | BADBOX C2 | [E] HUMAN |
| `flyermobi[.]com` (`adc.flyermobi[.]com`) | PEACHPIT ad-fraud C2 (modules loaded by BADBOX) | [E] HUMAN |
| `peonyfast[.]com` | dex/jar sideload source for the `com.liberty.lib` module | [E] HUMAN |
| `pro.qazwsxedc[.]xyz` | proxy tasking for the `com.unia.y` module | [E] HUMAN |

The IP addresses behind these domains rotate, so resolve them yourself when you write the
rules.

## On the device

| Indicator | Meaning | Level |
|---|---|---|
| `[anon:dalvik-DEX data]` mappings in `/proc/<zygote>/maps` and `/proc/<system_server>/maps` (2 × 0x2a000 B each on the verified builds) | in-memory BADBOX DEX, inherited by every app | [V] |
| exported symbol `dexData` (D, `.data`, size 0x29594) in `/system/lib/libandroid_runtime.so` | XOR-0x2f-encrypted payload | [V] |
| exports `__android_log_buf_read` (T, defined in `libandroid_runtime.so`, not liblog), `_Z1x`, `_Z1y`, `_Z1z`, `_Z2zz…`, `_Z2xx…`, `_Z2yy…`, `_Z2nn…`, `_Z3ooa…`, `_Z3oob…`, `_Z8CutecodePcPi`, `_Z11CutcodeCharci`, `_Z13getDecodeData…`, `_Z5ooxxov`, `_Z6ooxxoov` | injected loader code | [V] |
| `blx __android_log_buf_read` right before `blx __android_log_buf_write` inside `android_util_Log_println_native` | trigger (find it with `tools/find_badbox_trigger.py`) | [V] |
| plain string `system@framework@xlogd.jar@classes.jar` in `libandroid_runtime.so` | pre-Android-8 drop path `/data/dalvik-cache/<isa>/…` | [V string; path not used on SDK 30] |
| `/data/system/Corejava/` (`e.l`, `node/`) | plugin directory read via `com.jar.api.Native.ooa()` | [V] [E] |
| `/data/system/shared_prefs/open_preference.xml` (mode 666) with keys `slothRegisterStatus`, `slothLogReportStatus`, `uuid` | payload state; `401` / `419` status values = registration failing | [V] |
| dropbox `system_server_strictmode`: `UntaggedSocketViolation` with `com.jar.c.e.a(UrlHttpConnection.java)` / `com.jar.c.b.doInBackground(NetConnectTask.java)` | network call from the payload inside `system_server` | [V] |
| `system_server` reading `/sys/class/net/eth0/address` at the start of every C2 burst | MAC fingerprinting | [V] |

## Classes and packages

| Name | Role | Level |
|---|---|---|
| `com.jar.coreloader.CoreClassLoader` | in-memory class loader created in zygote | [V] |
| `com.jar.api.Native` (`ooa(String)`, `oob(int)`) | JNI bridge back into `libandroid_runtime.so` | [V] |
| `com.jar.app.Main.main()` | entry point run in every forked process | [V static] |
| `com.jar.app.c`, `com.jar.app.d`, `com.jar.data.PluginConfig`, `PluginTask`, `parsePluginJson` (`targetProc`) | plugin loading/config | [V static] |
| `com.jar.c.b` (`NetConnectTask`), `com.jar.c.e` (`UrlHttpConnection`) | C2 HTTP client | [V] |
| `com.log.sloth.*` | reporting/registration ("Sloth", cf. Trend Micro's main plugin of that name) | [V] [E] |
| `com.jar` (+ `a.a.a.a`, `co.fm.ub`, `com.ohmy`, `com.asshow.asshow`, `com.debby`, `com.liberty.lib`, `com.unia.y`) | BADBOX second-stage packages per HUMAN | [E] |

## Hashes (SHA-256)

| Object | SHA-256 | Level |
|---|---|---|
| infected `libandroid_runtime.so`, build "field unit 1" (1 401 896 B) | `fc60d539907e0e41bcb0ec9ddd3b09e93357f0807c61405d3ff17c0d7d2bd259` | [V] |
| infected `libandroid_runtime.so`, build `eng.lsh.20240307.144524` = stock `A95XW2_2022-05-16` (1 401 268 B) | `bb52d2278dcee4cb5a0ffc096ea5bdb6290a0c427b9760f402ba61c873ed6e21` | [V] |
| decrypted `dexData` (DEX v035, 169 364 B), identical in both builds | `422a6ec84ea74a33bd1f8ece32b7c3ddd554d82703d8a65045cd5309a9869516` | [V] |

Patched (neutralised) library hashes are in README §7.8. They are not indicators of
compromise.
