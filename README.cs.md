# Levné Android TV boxy nakažené botnetem: detekce, izolace, atribuce a přechod na Linux

Terénní příručka z jednoho reálného incidentu: dva neznačkové Android TV boxy se
v domácí LAN proměnily v členy botnetu a zahltily uplink. Dokument popisuje, jak se
takové boxy nakazí, jak jeden poznat a otisknout v síti, jak ho izolovat bez
opětovné nákazy LAN, jak dělat read-only forenziku a dojít k atribuci a jak jeden box
(Amlogic S905W2 / AP201) sundat z Androidu a přejít na Debian Linux. Nově také, jak jsme
BADBOX loader ukrytý v `libandroid_runtime.so` v ROM našli a zneškodnili přímo na místě,
se zamčeným bootloaderem a bez reflashe (§7). Třetí kus v karanténě bez Internetu přidává
zpevnění a audit hooků (§8).

**Poprvé tady?** Začněte v [QUICKSTART.cs.md](QUICKSTART.cs.md) (pět minut: je můj box infikovaný a co teď?).

**Hlavně dokumentace.** Každý příkaz je šablona se zástupnými hodnotami. Nic tady za vás
neskenuje ani nesahá na zařízení či síť; těch pár pomocných skriptů v `tools/` (§7.9)
běží jen tehdy, když je sami spustíte proti boxu, který zadáte. Pracujte jen s hardwarem a sítěmi, které
vlastníte. Viz bezpečnostní a právní poznámka na konci.

Použitá legenda:
- **[V] ověřeno** — pozorováno na drátě nebo na zařízení v tomto incidentu.
- **[B] specifické pro desku** — platí pro tuto konkrétní desku (Amlogic S905W2 / AP201); u své ověřte.
- **[E] externí** — z veřejné threat intel nebo upstream projektů (viz `SOURCES.md`).
- **[A] předpoklad** — hodnověrné, ale zde neprokázané.

---

## 1. Přehled a model hrozby

Levné necertifikované Android TV boxy (SoC Amlogic a Rockchip, prodávané pod desítkami
zaměnitelných značek) běžně přicházejí — nebo se OTA aktualizací dostanou — do
kompromitovaného stavu. Vzorec pozorovaný zde a široce popsaný [E] má tyto složky:

- **Z výroby backdoorovaná ROM.** Buildy jsou podepsané veřejnými AOSP `test-keys`, běží
  `userdebug` s `ro.debuggable=1`, SELinux je `permissive` a v `/system/xbin` je setuid
  `su`. Kdokoli má (veřejný) platformní klíč, může podepsat aplikaci nebo OTA, které
  poběží jako `android.uid.system`. [V na tomto boxu]
- **Otevřené root ADB na TCP 5555.** `service.adb.tcp.port=5555`, `ro.adb.secure`
  nenastaveno, žádné `adb_keys` — takže `adb connect` dá okamžitý root bez potvrzení. To
  je klasický vektor Mirai/ADB červů a nepotřebuje k tomu žádnou z předinstalovaných
  aplikací. [V]
- **Tiché OTA/FOTA kanály.** Vendor OTA (prostý HTTP, posílá sériové číslo),
  Abupdate/Adups FOTA (umí vynutit instalaci firmwaru bez souhlasu) a dropper aplikace,
  které stahují další payload. Box může rok běžet normálně a pak ho aktualizace firmwaru
  na pozadí překlopí v bota. [V — uživatel hlásil přesně tohle]
- **Dosah do LAN „zevnitř".** I za NAT jsou dvě cesty, jak je 5555 dosažitelné (ani jedna
  zde neprokázaná, obě hodnověrné [A]):
  1. **Box sám je výstupní uzel rezidentní proxy** (jeho ROM loader se připojí do proxy
     sítě). Útočník si koupí výstup na IP oběti a z vnitřku LAN dosáhne na
     `192.168.x.x:5555`.
  2. **Plochá sdílená nadřazená síť.** Je-li WAN strana neizolovaný L2 segment (bytový
     dům / sdílený subnet ISP), soused může routovat do vaší LAN a trefit 5555 přímo,
     dokud router nezačne zahazovat nová příchozí spojení z WAN.

**NAT není firewall.** Nejnosnější krok ztvrzení v tomto incidentu bylo zahazování
*nových* příchozích spojení z WAN rozhraní.

---

## 2. Detekce a identifikace nakaženého boxu v LAN

### 2.1 Rychlé signatury

| Signál | Co znamená |
|---|---|
| Otevřený TCP **5555** na hostu | Android ADB. Na TV boxu je to skoro vždy *síťové* ADB s rootem; běžný telefon/tablet to nevystavuje. [V] |
| `mdns`/`_adb._tcp.local` inzerce | Box aktivně inzeruje síťové ADB. [V] |
| MAC OUI známých levných ODM | např. *China Dragon Technology*, *Hui Zhou Gaoshengda*. První 3 bajty MAC (OUI) namapovat na výrobce. [V — tyto dva zde] |
| Uplink na 100 % | DDoS nebo SIP sprej z bota; první příznak u uživatele. [V] |

Sken *vlastní* LAN (rozsah upravit podle sebe):

```bash
# Hosty s vystaveným síťovým ADB / telnetem / TR-069 (jen vlastní subnet)
nmap -p 23,2323,5555,7547 192.168.0.0/24 -oG -
```

> Upozornění z praxe: box, který byl při jednom skenu „čistý", měl podle auditu 5555
> přesto zapnuté — nejspíš byl offline nebo mimo rozsah. Negativní sken není důkaz. [V]

### 2.2 Signatury provozu / DNS

Sledujte odchozí provoz boxu (mirror port, torch/sniffer na routeru nebo DNS sinkhole —
viz §3). Zabotnetované levné boxy obvykle ukazují směs:

- **MQTT/TLS 8883** na cloud host — C2 přes MQTT. [V — box A → AWS host:8883]
- **IRC 6667** (často UDP broadcast v LAN) — lokální propagace / řízení. [V]
- **SIP 5060/5061 sprej** na mnoho IP v cizím bloku — sken / toll fraud / DDoS; tohle
  zde saturovalo uplink (desítky IP v jednom brazilském /22). [V]
- **Podivné vysoké C2 porty** — např. TCP **7777**, UDP **22222**, plaintext TCP
  **5880**/**6969** (dokumentované fallback C2 porty Katany [E]). [V pro 7777/22222]
- **Jednorázové C2 domény v „love" stylu** — poznatelný návyk v pojmenování tohoto
  klastru rodin (viz §4). [V — dotazováno z boxu]
- **Vendor OTA / FOTA beacony** — `*.abupdate.com`, `*.adups.com`, vendor OTA host na
  prostém HTTP, domény pirátské IPTV. [V]

DNS sinkhole je nejlepší detektor: nakaženému boxu v karanténě nastavte jako resolver
router, zakažte mu internet a čtěte DNS cache — C2 domény se objeví jako dotazy, i když
žádné spojení neprojde. [V]

---

## 3. Playbook síťové izolace

Nejdřív princip, pak příklad v duchu MikroTik/RouterOS. Cíle:

1. **Dát box na vlastní karanténní bridge/subnet** s client isolation, aby na L2 nemohl
   mluvit s ničím kromě routeru.
2. **Povolit LAN → karanténa, zakázat karanténa → LAN/VPN/router.** Na box se pořád
   potřebujete dostat a pracovat na něm; box se nesmí dostat k ničemu vašemu. (Mirai
   skenuje lokální subnet, tohle zastaví laterální šíření.)
3. **Volitelně zcela zakázat karanténa → internet**, dokud vyšetřujete — zastaví to
   DDoS/C2 a udělá z vašeho resolveru sinkhole, který zachytává C2 domény.
4. **Ztvrdit WAN edge**, aby nadřazená síť nemohla do vaší LAN nic iniciovat.

### 3.1 Karanténní segment (obecně)

- Vyhrazený bridge (`bridge-karantena`) s drátovým portem a virtuálním AP SSID (např.
  `Karantena`), **client isolation zapnuto**.
- Vlastní subnet (příklad `192.168.x.0/24`) a DHCP, které rozdává jako DNS **sám router**,
  aby byl každý dotaz vidět.
- Firewall: karanténa smí na router jen kvůli **DHCP, ICMP, DNS**; vše ostatní (LAN,
  VPN, RFC1918, správa routeru) se zahazuje.
- Logovací pravidlo karanténa→kamkoli, aby byly vidět pokusy o odchozí spojení.
- Omezit L2 správu (MAC-telnet/MAC-winbox na MikroTiku) na interface list LAN, aby box
  v karanténě nedosáhl na správu routeru přes L2.

### 3.2 Příklad RouterOS (adresy upravte; `<...>` jsou placeholdery)

```routeros
# --- sinkhole resolver: odpovídat lokálně, nikdy z WAN ---
/ip dns set allow-remote-requests=yes
/ip firewall filter add chain=input in-interface-list=WAN protocol=udp dst-port=53 action=drop comment="SINKHOLE: zadny otevreny resolver z WAN"
/ip firewall filter add chain=input in-interface-list=WAN protocol=tcp dst-port=53 action=drop comment="SINKHOLE: zadny otevreny resolver z WAN"

# --- odchozi z karanteny: blokovat vsechen internet, DNS na router nechat ---
/ip firewall filter add chain=forward src-address=192.168.x.0/24 out-interface-list=WAN action=drop comment="SINKHOLE: karantena bez internetu"

# --- karantena nesmi do LAN / VPN / na router ---
/ip firewall filter add chain=forward src-address=192.168.x.0/24 dst-address-list=rfc1918 action=drop comment="karantena: zadny lateral"

# --- WAN edge: nic noveho nesmi dovnitr z nadrazene site ---
/ip firewall filter add chain=forward in-interface-list=WAN connection-state=established,related action=accept
/ip firewall filter add chain=forward in-interface-list=WAN connection-state=invalid action=drop
/ip firewall filter add chain=forward in-interface-list=WAN connection-state=new connection-nat-state=!dstnat action=drop comment="base: z WAN dovnitr nic noveho"

# --- sprava routeru zavrena z WAN (povolit jen VPN + ICMP) ---
/ip firewall filter add chain=input in-interface-list=WAN connection-state=established,related action=accept
/ip firewall filter add chain=input in-interface-list=WAN protocol=udp dst-port=<wg-port> action=accept comment="WireGuard dovnitr"
/ip firewall filter add chain=input in-interface-list=WAN protocol=icmp action=accept
/ip firewall filter add chain=input in-interface-list=WAN action=drop comment="base: zbytek z WAN na router zahodit"

# --- C2 blocklist (zahazuje bez ohledu na segment) ---
/ip firewall address-list add list=botnet-c2 address=<c2-ip-nebo-domena>   ;# opakovat pro kazdy IOC
/ip firewall filter add chain=forward dst-address-list=botnet-c2 action=drop comment="botnet C2"
```

Dále: **UPnP vypnuté, žádné port-forwardy, IPv6 vypnuté** (nebo stejně zafirewallované),
aby se zmenšil povrch. V tomto incidentu router dřív přijímal správu z WAN se slabým
heslem — přímá cesta k převzetí — takže po uzavření edge **změňte všechny účty routeru
s plnými právy**. [V]

### 3.2a Čtení DNS logu tak, abyste se nespletli

DNS karantény logujte přes `/system logging add topics=dns action=<vaše-syslog-akce>` (jen topic `dns`,
`dns,packet` je hodně hlučný). Dva druhy řádků vypadají podobně a znamenají něco jiného:

- `dns query from <ip-boxu>: #N example.com. A` — **zeptal se box**. Počítejte jen tyto.
- `local query: #N example.com. A` — **zeptal se router**, bez adresy klienta. RouterOS to dělá pravidelně
  pro každý FQDN záznam v address-listu. C2 blocklist typu `botnet-c2` tedy nutí router překládat právě ty
  C2 domény, které jste do něj dali, a vytváří pro ně dynamické záznamy. Při naivním čtení pak log vypadá,
  jako by box volal C2. Nevolá.

Než vyvodíte závěr, ověřte, který případ máte: hledejte řádek `got query from <ip-boxu>` /
`query from <ip-boxu>` těsně nad dotazem. `tools/dns-quarantine-logger.py` ze syslog proudu nechá jen
dotazy boxu a hlásí C2 doménu (viz komentáře ve skriptu).

Jednu doménu sinkholujte přes `/ip dns static add name=<doména> type=NXDOMAIN`. RouterOS odmítá
`address=0.0.0.0` (`IPv4 address expected`). Statický záznam také zastaví překlad jména pro address-list,
takže skutečné IP už tím blokované nejsou.

### 3.3 Chyba, kterou si stojí za to zapamatovat

> **Zapnutí sdíleného rádia vrátí domácí SSID a nakažení klienti se automaticky
> připojí zpět.** [V]

Když virtuální AP (SSID `Karantena`) visí na stejném fyzickém rádiu jako domácí SSID,
zapnutím toho rádia se znovu vysílá i domácí SSID — a nakažený box, který si pamatuje
domácí SSID a heslo, se okamžitě připojí zpět do vaší skutečné LAN.

Opravy v pořadí preference:
1. **Zablokovat box podle MAC na každém AP *dřív*, než zapnete jakékoli rádio** (pozitivní
   izolace: box se smí asociovat *jen* do karantény).
2. **Přejmenovat master/domácí SSID** po dobu práce (např. na `MT-TMP-DEBUG`), aby uložený
   profil boxu už nesedl. Nezapomenout ho pak přejmenovat zpět.
3. **Ne**dělat izolaci *odebráním* per-MAC blokace — to jen znovu otevře domácí Wi-Fi pro
   ten box. Použít trvalý `reject` ve Wi-Fi access-listu. [V]

Související past: klienti, kteří dělají **DNS-over-TLS** (např. opportunistic DoT na
`1.1.1.1`), obcházejí DNS blokaci na routeru. Blokovat i **IP** C2/OTA (a volitelně
tcp/853), ne jen domény. [V]

---

## 4. Forenzika přes ADB (nejdřív read-only) a atribuce

Zlaté pravidlo: **nejdřív read-only.** Stáhnout a zahashovat; na box nezapisovat. (V tomto
incidentu se jeden pomocný skript omylem `adb push`nul, hned byl smazán a vše další šlo
přes stdin — kvůli poctivosti to poznamenat do logu.) [V]

### 4.1 Read-only sběr

```bash
A="adb -s <ip-boxu>:5555"             # připojit jen přes karanténu
# balíčky (all vs enabled odhalí skryté/vypnuté)
$A shell pm list packages -u ; $A shell pm list packages -e
# procesy a skutečné exe za každým (hledat /data nebo (deleted))
$A shell ps -A ; $A shell su 0 sh -c 'for p in /proc/[0-9]*; do ls -l $p/exe 2>/dev/null; done'
# sockety + vlastnící uid/inode (mapovat na C2 IOC)
$A shell su 0 sh -c 'cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6'
# plochy perzistence
$A shell su 0 sh -c 'ls -l /system/app /system/priv-app /data/adb/modules 2>/dev/null'
$A shell su 0 sh -c 'cat /system/etc/hosts; ls -l /system/bin/*helper* /system/bin/install-recovery.sh 2>/dev/null'
$A shell dumpsys package <pkg> | grep -iE 'receiver|BOOT_COMPLETED|install'
# stáhnout podezřelé APK/části ROM na offline statickou analýzu (jadx/apktool)
$A shell pm path <pkg> ; $A pull <cesta> ./payload/
```

Co hledat (perzistence přežívající reboot): položky v init `.rc`, `BOOT_COMPLETED`
receivery (pozor na max-prioritu `2147483647`), persistentní watchdog službu, Magisk
moduly, backdoory v `/system/app`, kernel modul hákující syscally a jakýkoli proces, jehož
`exe` je pod `/data` nebo je `(deleted)`.

### 4.2 Atribuce dosažená v tomto incidentu

C2 domény v „love" stylu z boxu ukazovaly na **víc než jednu rodinu** — box hostil několik
botnetů najednou. [V dotazy na domény; E mapování rodin]

**Katana** — DDoS botnet odvozený z Mirai [E, Nokia Deepfield]:
- C2 domény zde: `thespacemachines.st`, `okiloveyoupleasedonttouchme.net`.
- **Šíří se přes otevřené ADB 5555** na necertifikovaných Android boxech dosažených přes
  sítě rezidentních proxy.
- Vícevrstvá perzistence (AlarmManager, 40+ broadcast receiverů, Magisk modul
  `systemupdate`, `/system/priv-app/SystemUpdate`, `/system/bin/logd_helper`,
  `install-recovery.sh`, SysVinit `S99*`).
- **Na zařízení zkompilovaný kernel rootkit `wlan_helper.ko`** hákující
  `getdents`/`kill`/`unlinkat`, vystavuje `/proc/wlanhelper`.
- **Zamyká port 5555 a vlastní ADB přemapuje na 12341.** Proto síťové ADB viselo
  „offline" / handshake byl resetován, dokud nepřišel factory reset — byl to zámek
  Katany, ne divné `adbd`. [V chování odpovídalo] Plaintext fallback C2 na TCP 5880/6969.
- 11 DDoS metod, špička ~150 Gbps — tohle saturovalo uplink. Katana nemá **žádný**
  vlastní scanner, proxy ani SIP, takže **SIP sprej 5060/5061 je jiná komponenta** [A —
  pravděpodobně CECbot nebo nájemník proxy].

**CECbot** — C2 `iloveuevenifudontlovemeback.is`, `lovefromallareas.at` (abuse.ch
ThreatFox, confidence 100). [E]

**Neatribuované C2** (bez veřejného záznamu): `iwonderifulovemeaswell.vg`,
`dnsrecordsarepowerful.com`. [A]

**Co zůstalo v ROM** — ne samotný bot payload, ale *dropper kanály*, které ho stahují [V]:
- **Loader CoreJava** — adresář `/data/system/Corejava` (`e.l` + `node/`), od bootu ho drží
  otevřený `system_server`; rodina T95/BadBox. V tomto prvním kole se obfuskovaný loader
  nepodařilo lokalizovat. **Později nalezen (§7):** je to BADBOX loader zkompilovaný do
  `/system/lib/libandroid_runtime.so` (DEX zašifrovaný XORem, exportovaný jako `dexData`,
  spouštěný háčkem v `Log.println_native`); `Corejava` je jen jeho adresář pluginů.
  [V přítomnost; loader §7]
- **`Arron_Service`** (`com.android.service`) + **`Arron_TimeServer`** (`com.android.timeserver`)
  — tichá instalace APK + instalace OTA firmwaru s persistentním watchdogem; C2
  `mo03.hdiptv.live:2052`, `pdl.toptvpad.com:2052`, `162.254.205[.]113:2052`. [V]
- **Abupdate FOTA** (`com.abupdate.fota_demo_iot`) — legitimní Abup/Adups FOTA SDK, ale umí
  **vynutit instalaci firmwaru bez souhlasu**, ověřuje jen MD5 dodanou serverem a jeho
  `HostnameVerifier` přijme jakýkoli host končící na `adups.com`/`abupdate.com`. Kdo
  ovládá účet produktu, může nahrát libovolný test-keys firmware → to odpovídá „nakažení
  aktualizací na pozadí". [V]
- **CetusPlay** (`com.cetusplay.remoteservice`) — nejnebezpečnější nalezené APK: zkontroluje
  platformní cert, nainstaluje vnořené `plugin.apk` s `android.uid.system`, pak stáhne
  `sdk.dex` z `jindouapi.com` a spustí ho přes `DexClassLoader` s vypnutým ověřováním TLS
  → **libovolný kód ze serveru běží jako UID system.** [V statická analýza]

**Dřívější hypotéza vyvrácena:** **nebyla** to Android.Pandora — žádný `pandoraspearrk`,
`supervisord`, `s.conf`, upravený `/system/etc/hosts` ani Pandora domény nebyly
přítomné. [V]

### 4.3 Čištění: co *ne*funguje vs co funguje

- **Factory reset neodstraní malware v ROM.** [V] Zde reset jen vyčistil stage v `/data`
  a *odemkl síťové ADB* (odstranil zámek 5555 od Katany). Dropper kanály v `/system` se
  po rebootu vrátily.
- **Vypnutí/odinstalace aplikací pro user 0** (`pm disable-user`, `pm uninstall -k --user 0`)
  neutralizuje *běžící* droppery, ale nechá je v read-only ROM a na BADBOX loader nesáhne:
  ten je v `libandroid_runtime.so` a běží v zygote i v každé aplikaci. Zámek `Corejava`
  zastaví jen jeho pluginy. [V]
- **Reflash stock vendor firmwaru není čistá cesta** — vendor obraz je sám backdoorovaný
  (test-keys, permissive SELinux, vynucená FOTA, přítomné Arron_*). [V]
- **Co opravdu funguje: vyměnit OS** (Linux, §5) nebo box vyřadit. [V závěr]
- **Když box musí zůstat na Androidu:** zneškodnit BADBOX loader na místě 4bajtovým
  patchem, který po každém bootu bind-mountne vendor init hook (§7). Funguje se zamčeným
  bootloaderem a přežije factory reset, ale odstraní jen jeden loader. Ostatní droppery
  v ROM výše dál potřebují čištění níže a instalace zůstává méně důvěryhodná než Linux.
  [V na dvou buildech]

Minimální (neúplné) čištění, které se skutečně provedlo, pro referenci:

```bash
A="adb -s <ip-boxu>:5555"
$A shell pm uninstall -k --user 0 com.cetusplay.remoteservice
$A shell pm uninstall -k --user 0 com.tvbox.yoostore
for p in com.android.timeserver com.android.service com.abupdate.fota_demo_iot \
         com.droidlogic.otaupgrade com.droidlogic.updater; do
  $A shell pm disable-user --user 0 $p ; $A shell pm uninstall -k --user 0 $p
done
# CoreJava: nahradit adresář souborem chmod 000, aby loader nemohl znovu vytvořit node/
# (zastaví jen pluginy; jádro payloadu z libandroid_runtime.so běží dál, §7)
$A shell su 0 sh -c 'rm -rf /data/system/Corejava && touch /data/system/Corejava && chmod 000 /data/system/Corejava'
```

---

## 5. Náhrada Androidu Linuxem (Amlogic S905W2 / AP201)

Cílová deska: Amlogic **S905W2**, rodina **s4**, produkt **ap201**, device-tree
`s4_s905w2_ap201-4g`, 4 GB RAM, 64 GB eMMC. OS: **devmfc Debian-on-Amlogic** (Debian 13
Trixie, kernel `6.18.59-meson64`), bootovaný přes **původní vendor U-Boot** — bootloader
se **nemění**. [B]

> Proč zachovat vendor bootloader: stav secure-boot/eFuse S4 na tomto kusu nebyl změřen a
> náhrada U-Bootu udělala z jiného S4 boxu v upstream reportech cihlu. Mainline U-Boot /
> VIM1S / LibreELEC FIP zde **nejsou** drop-in. [E/A]

### 5.1 Zápis boot média přes vlastní root ADB boxu (bez čtečky karet)

Když nemáte čtečku karet, zapište obraz přes vlastní root ADB boxu. Použijte `exec-in`
(syrový stream), **ne** `adb shell "..." < soubor` (pty poškodí binární data):

```bash
sha256sum FINAL.img                                   # nejdřív ověřit hash obrazu
# najít USB/SD cíl v boxu, pak ho odpojit z vold (jinak drží připojené)
adb shell su 0 cat /sys/block/<dev>/size              # ×512 ≈ očekávaná velikost
adb shell su 0 sm list-volumes all ; adb shell su 0 sm unmount public:8,1
adb shell su 0 grep <dev> /proc/mounts                # musí být prázdné
# zápis, sync a ověření zpětným hashem přesně N × 4 MiB
cat FINAL.img | adb exec-in "su 0 dd of=/dev/block/<dev> bs=4M"
adb shell su 0 sync
adb exec-out "su 0 dd if=/dev/block/<dev> bs=4M count=<N>" | sha256sum   # == hash obrazu
```

Omezení důvěry: zápis *i* readback dělá nakažený Android, takže shoda hashe je rozumná
jistota, ne důkaz. Čistší cesta je zapsat na samostatném PC a bootovat hardwarovým
tlačítkem (Android vůbec neběží). [V]

### 5.2 KRITICKÉ: eMMC vs SD a čísla zařízení se prohazují

Čísla MMC blokových zařízení se **mezi Androidem a Linuxem prohazují** — takže **nikdy
nevěřit číslu**:

- Pod **Androidem** `mmcblk0` = interní eMMC. [V]
- Pod tímto **mainline Linuxem** naběhla bootovací SD karta jako `mmcblk0` a interní
  **eMMC jako `mmcblk1`**. [V — a pozn.: přípravné dokumenty *hádaly* opačné pořadí, což
  je přesně důvod, proč to pokaždé ověřovat.]

Identifikovat podle **typu + názvu + velikosti**, ne podle čísla, pokaždé před jakýmkoli
zápisem:

```bash
for d in /sys/bus/mmc/devices/*/; do
  printf '%s type=%s name=%s\n' "$d" "$(cat $d/type)" "$(cat $d/name 2>/dev/null)"; done
# eMMC  → type=MMC, name typu CKTM4R, ~58 GiB   (cíl WIPE)
# SD    → type=SD,  name typu SD32G,  ~29 GB     (běžící systém — chránit)
findmnt /        # root musí být na SD, ne na eMMC
```

Instalační skript zde eMMC auto-detekuje podle `type=MMC` a odmítne běžet proti disku,
z něhož bootoval — ale lidský pre-flight výše je ta skutečná pojistka. [V]

### 5.3 Zjištění: USB úložiště nefunguje — použít microSD

Na této desce **U-Boot načte jádro z USB, ale mainline jádro neumí připojit root z USB**
→ `VFS: Unable to mount root fs on unknown-block(8,2)`. MMC controller funguje v U-Bootu
*i* v jádře, takže **bootovat z microSD.** [B]

### 5.4 boot.config pro tuto desku

Jediná změna uvnitř FAT oddílu obrazu je `boot.config` [B]:

```
box=s905w2_generic_slow          # → meson-s4-s905w2-ap201-slow.dtb (generický AP201)
dtb_addr=0x09000000              # posunout DTB nad jádro + rezervaci secmon
dtbo_addr=0x09100000             # (oprava z MiniArch #148)
```

Dále přidat `rootwait` do bootargs (dá MMC root zařízení čas se objevit). [B/E]

`boot.config` se zpracovává jako poslední, takže tyhle hodnoty přepíší výchozí z
`bootscript`. Varianta `_slow` jen snižuje frekvenci SD/eMMC a vypíná HS200; na
`box=s905w2_generic` lze přepnout později, až se eMMC ukáže spolehlivá.

### 5.5 Trvalý boot ze SD (aby nespadl zpět na Android)

Vendor U-Boot režim `update` zkouší SD, pak USB, pak eMMC. Jednorázové
`adb shell su 0 reboot update` nabootuje SD jen **jednou**. Aby to drželo, zapsat
multiboot prostředí (sd-first) — mění to jen U-Boot **env**, ne binárku bootloaderu, a
je to reverzibilní:

```bash
cd /root && ./aml-multiboot-setup.sh      # zapíše fw_setenv: default_boot_order="sd usb emmc org"
fw_printenv default_boot_order            # sd usb emmc org
fw_printenv bootcmd                        # nový multiboot bootcmd; původní uložen jako cmd_boot_org
```

Poté plain `reboot` nabootuje Debian ze SD bez tlačítka; vyndání karty spadne zpět na
Android. eMMC Android je v této fázi pořád nedotčený. [V]

### 5.6 Hardwarový watchdog vás rebootne uprostřed instalace — vypnout ho

Systemd řízený **hardwarový watchdog Meson GXBB s timeoutem 1 minuta** tvrdě rebootuje box
při těžkém I/O (např. „Waiting for sync…" při zápisu eMMC), protože se watchdog nepohladí,
dokud je systém zablokovaný. Vypnout dvěma způsoby [V]:

```bash
# runtime (systemd)
sed -i 's/^#\?RuntimeWatchdogSec=.*/RuntimeWatchdogSec=0/' /etc/systemd/system.conf
systemctl daemon-reexec
# persistentně (kernel arg): přidat `nowatchdog` do bootargs boot configu desky
```

### 5.7 Instalace chybějících balíčků OFFLINE (bez internetu pro box)

Instalace do eMMC potřebuje `dosfstools`, `rsync` (a zde `libpopt0`, `libxxhash0`).
Karanténnímu boxu **ne**dávat internet pro jejich stažení. Stáhnout **arm64 `.deb`y na
samostatném stroji** a `scp`nout je dovnitř [V]:

```bash
# na čistém PC:
apt download dosfstools rsync libpopt0 libxxhash0        # nebo z packages.debian.org (arm64)
scp *.deb root@<ip-boxu>:/root/
# na boxu (karanténa zůstává zavřená):
dpkg -i /root/*.deb
```

### 5.8 Instalace do eMMC — jen režim `msdos`, nikdy `gpt`

Do eMMC instalovat **jen** vendor instalačním skriptem v režimu **`msdos`**. Ten zazálohuje
první 4 MiB eMMC (vendor bootloader) do `/root/vendor-aml-uboot-backup.img`, vytvoří MBR
pro BOOT+ROOTFS a **vrátí bajty vendor U-Bootu**. Režim **`gpt`** dělá
`dd if=/dev/zero … bs=1M count=4` — **vynuluje bootloader = cihla**. Nikdy ho nepoužívat. [V]

```bash
cd /root
./aml-install-to-emmc.sh msdos     # EXPLICITNĚ msdos — nikdy gpt, nikdy proti SD
```

Pre-flight před tímto destruktivním krokem: znovu potvrdit eMMC vs SD podle
typu/názvu/velikosti (§5.2), mít po ruce Debian microSD a kabel pro USB/ADNL obnovu z PC
a vědět, že stock Android **není** fallback (je taky nakažený).

### 5.9 Reality check — co se skutečně stalo

- Na tomto levném boxu **trvalý zápis do eMMC dvakrát zamrzl OS** (link zůstal nahoře na
  100 Mbps, OS mrtvý >100 s) — limit napájení/stability hardwaru, vzdáleně neřešitelný. [V]
- **Trvalý běh Debianu z microSD je zcela validní čistý výsledek.** S multibootem sd-first
  a kartou ponechanou natrvalo nakažený eMMC Android **nikdy nenaběhne** — box je fakticky
  čistý Debian. Instalace do eMMC je „nice to have", ne nutnost. [V]
- **Napájení: dodržet jmenovité napětí.** USB-PD adaptér, který vyjedná >5 V, zničí 5V
  box. Použít jmenovitý 5V zdroj boxu. [E/bezpečnost]

### 5.10 Ověření prvního startu (read-only, před sáhnutím na eMMC)

```bash
uname -a                                   # 6.18.59-meson64
cat /proc/device-tree/model                # Amlogic Meson S4 S905W2 AP201
free -h ; grep MemTotal /proc/meminfo      # ~3,7 GiB OK; ~1,8 GiB = U-Boot předal jen 2 GB → STOP
ip -br link ; ethtool eth0 | grep -E 'Speed|Link'   # eth0 UP, 100Mb/s
lsblk -o NAME,SIZE,TYPE,MODEL,MOUNTPOINT   # vidět obojí; root na SD
ss -tulpn ; ss -ltnp | grep -w 5555 || echo "OK: 5555 nenaslouchá"
systemctl --failed
```

Pak **hned změnit výchozí login** (výchozí distro `root` / `tvbox`), přidat SSH klíč a
teprve pak nastavit `PermitRootLogin prohibit-password` + `PasswordAuthentication no`.
Výchozí root SSH heslem je po instalaci zapnutý. Wi-Fi (`aml_w1`) na mainline nejspíš
nepojede — berte to jako výhodu (box se nemůže připojit zpět na uložené SSID) a heslo k
SSID do Linuxu nezadávejte. [V/B]

### 5.11 Alternativa: CoreELEC (Kodi) ze SD — a proč nemusí fungovat síť

Místo Debianu lze ze SD spustit oficiální obraz CoreELEC `Amlogic-ne` Generic (DTB desky
z `device_trees/` zkopírovat jako `dtb.img` na FAT partici; pro tuto desku
`s4_s905w2_4g.dtb`, stejný jako u X98 S500). Kodi naběhne a jde používat offline. Na co
jsme narazili, ať se to nezkouší znovu: [V]

- **Žádná síť.** Kodi → Nastavení → CoreELEC → Připojení bylo **prázdné**: jádro
  nezaregistrovalo žádné síťové rozhraní (ani `eth0`, ani `wlan0`), ačkoli dioda na portu
  svítila (PHY má napájení, ovladač MAC se nenavázal). Bez rozhraní nemá statická IP smysl
  — tuhle obrazovku zkontrolovat *jako první*, než se cokoli nastavuje.
- **Jiné DTB ze stejné rodiny S4 nepomohly.** `s4_s905y4_4g` → pořád bez rozhraní;
  `s4_s905y4_khadas_vim1s` → box ze SD vůbec nenastartoval (vrátit původní `dtb.img` ze
  zálohy; po zápisu na kartu vždy ověřit hash).
- **„Zahřátí" přes Android a pak `reboot update`** (u jiných SoC se hlásí, že Ethernet se
  objeví až po inicializaci PHY Androidem) — tady nereprodukovatelné; navíc nepraktické,
  protože ADB porty nakaženého boxu nemusí přijímat spojení nebo se při každém bootu vypnou.
- **Wi-Fi (RTL8822BS) v CoreELEC obecně nefunguje.** Fóra u S905W2 boxů uvádějí, že
  Ethernet jde a Wi-Fi/BT ne, což je opak toho, co jsme viděli — počítejte s tím, že
  vestavěný Ethernet může být u vaší revize nepodporovaný nebo neosazený.
- **Co místo toho:** **USB Ethernet adaptér** (třída RTL8152 / AX88179). CoreELEC ho
  rozpozná bez změny DTB; je to jediná oprava nezávislá na desce. Příčinu prokáže log
  jádra (`dmesg | grep -iE 'eth|dwmac'` — funkční NIC vypíše `meson8b-dwmac … eth0`); k
  tomu je potřeba shell, tedy nejdřív povolit SSH v CoreELEC (výchozí `root`/`coreelec`,
  ihned změnit) nebo sériová konzole.
- Prakticky: SD karta ve Windows PC ukáže jen FAT partici (popisek `COREELEC`) — stačí na
  výměnu `dtb.img`, na nic dalšího. Karta musí zůstat v boxu natrvalo.

---

## 6. Poučení / pasti

- **NAT není firewall** — explicitně zahazovat *nová* příchozí z WAN. Uzavřelo to jeden ze
  dvou pravděpodobných vektorů infekce.
- **Factory reset ≠ vyléčení.** ROM malware přežije; reset jen odemkl ADB.
- **Zapnutí sdíleného rádia znovu vysílá domácí SSID** a nakažení klienti se připojí zpět.
  Nejdřív blokovat podle MAC, nebo přejmenovat master SSID.
- **Izolovat pozitivně** (box smí jen do karantény). Nikdy „neizolovat" odebráním blokace.
- **DoT klienti obcházejí DNS blokaci routeru** — blokovat i IP C2/OTA (a tcp/853).
- **Nikdy nevěřit číslu MMC zařízení** — mezi Androidem a Linuxem se prohazuje. Ověřovat
  podle typu/názvu/velikosti pokaždé.
- **USB úložiště může nabootovat jádro, ale selhat při mountu rootu** — použít microSD.
- **Minutový hardwarový watchdog vás rebootne uprostřed instalace** — před těžkým I/O ho
  vypnout.
- **Box držet offline po celou migraci** — `.deb`y stáhnout na jiném PC a `scp`nout.
- **Instalace do eMMC: `msdos` zachová bootloader; `gpt` box ocihlí.**
- **Levný box může prostě zamrznout při trvalém zápisu do eMMC** — persistentní Debian na
  SD je validní čistý konečný stav.
- **Dodržet napětí napájení** — USB-PD >5 V zničí 5V box.
- **Každý obraz ověřit hashem** před zápisem i po něm; readback nakaženým zařízením je
  jistota, ne důkaz.
- **Nejlevnější test jako první.** Dřív než začnete měnit DTB, ověřte, že systém vůbec
  vidí síťové rozhraní (CoreELEC: Nastavení → CoreELEC → Připojení; Linux: `ip -br link`).
  Prázdný seznam znamená problém ovladače/desky — nejdřív zkuste USB Ethernet adaptér.
- **Když grep nic nenajde, hledat v paměti, ne v souborech.** Šifrovaný loader nenechá
  čitelné řetězce. Přiřadit provoz k UID/procesu za běhu, v `/proc/<zygote>/maps` hledat
  `[anon:dalvik-DEX data]`, vydumpovat a podle velikosti/bajtů spárovat s knihovnou (§7.1).
- **Patchovat volání, ne payload.** NOPnout 4bajtový spouštěč; poškozený šifrovaný blob
  může shodit zygote (§7.3).
- **Patch na úrovni frameworku testovat přes bind mount s rebootujícím hlídačem a box
  nejdřív probudit** — restart ve standby nechal jeden box bez sítě až do odpojení
  napájení (§7.4).

---

## 7. Neutralizace BADBOX loaderu v libandroid_runtime.so bez reflashe

Tohle je alternativa k §5 bez výměny systému. Zastaví jádro payloadu BADBOX přímo ve
vlastním Androidu boxu. **Bootloader zůstává zamčený**, nic se nereflashuje a do `/system`
se nic nezapisuje. Provedeno na dvou kusech A95X F3 Air II (Amlogic S905W2 / s4 / AP201,
Android 11, 32bitový userspace) se dvěma různými buildy firmwaru a na každém ověřeno
rebooty. [V] Čistší konečný stav je pořád Linux (§5) nebo vyřazení boxu. Tahle oprava
odstraní jeden loader, ne všechny backdoory v ROM (§7.7).

Pomocné skripty jsou v [`tools/`](tools/) (§7.9), indikátory v [`IOC.md`](IOC.md).

### 7.1 Jak jsme loader našli, když grep nic nenašel

Říjnová analýza (§4.2) našla jen vedlejší projevy: adresář `/data/system/Corejava`, který
drží otevřený `system_server`. `grep` na `cbphe`, `sloth` nebo `com/jar` přes `/system`,
`/vendor`, `/product`, `/data/app` a `/data/dalvik-cache` nenašel nic a ve frameworkových
jarech nebyly cizí třídy, protože všechny řetězce jsou zašifrované. Zafungovala
atribuce **za běhu** a potom shoda na úrovni bajtů: [V]

1. **Který proces mluví s C2?** Na boxu dočasně počítat pakety podle UID přes
   `iptables -m owner`. S DNS sinkholem, který odpovídá `0.0.0.0`, přišel po každém
   `A? cbphe.com` asi do 10 ms `SYN` na `127.0.0.1:80` od **UID 1000**. Samotný DNS dotaz
   se ukáže jako UID 0, protože překlad dělá netd za proces.
   ```bash
   rsh() { adb -s <ip-boxu>:5555 shell "su 0 sh -c '$1'"; }   # s root adbd stačí `shell "$1"`
   rsh 'iptables -N CBL; iptables -I OUTPUT 1 -j CBL; for u in 0 1000; do iptables -A CBL -m owner --uid-owner $u -p tcp --syn -d 127.0.0.1 --dport 80; done'
   rsh 'iptables -L CBL -v -n'                                         # později: čítače
   rsh 'iptables -D OUTPUT -j CBL; iptables -F CBL; iptables -X CBL'   # potom odstranit
   ```
2. **Který kód v UID 1000?** StrictMode zapisuje do dropboxu záznamy
   `system_server_strictmode`. Jejich časy přesně odpovídaly logu sinkholu a stack trace
   kód pojmenoval: `UntaggedSocketViolation` v `com.jar.c.e.a(UrlHttpConnection.java)` ←
   `com.jar.c.b.doInBackground(NetConnectTask.java)`, tedy HTTP POST ze `system_server`.
   ```bash
   adb -s <ip-boxu>:5555 shell dumpsys dropbox --print system_server_strictmode | grep -A15 UntaggedSocket
   ```
   `logcat` to potvrdil: `system_server` na začátku každé dávky četl
   `/sys/class/net/eth0/address` (MAC jako otisk). V
   `/data/system/shared_prefs/open_preference.xml` byly klíče `slothRegisterStatus` /
   `slothLogReportStatus`, takže registrace za sinkholem selhávala.
3. **Kde ten kód leží?** V žádném APK ani jaru. V `/proc/<pid>/maps` měly **zygote**
   i `system_server` po dvou anonymních mapováních `[anon:dalvik-DEX data]`
   (2 × 0x2a000 B). Je to DEX načtený z paměti, který dědí každý proces forknutý ze zygote.
   ```bash
   rsh 'grep "dalvik-DEX data" /proc/$(pidof zygote)/maps'
   # vydumpovat jedno mapování (start/end z řádku výše), jen pro offline analýzu
   adb -s <ip-boxu>:5555 exec-out "su 0 dd if=/proc/<pid>/mem bs=4096 skip=$((0x<start>/4096)) count=$(((0x<end>-0x<start>)/4096))" > dexdata.bin
   ```
4. **Spárovat dump se souborem.** Dump začíná normální hlavičkou `dex\n035` a její pole
   `file_size` udává přesnou délku payloadu (169 364 B). Hledání jeho otevřených bajtů
   selže, protože kopie na disku je zašifrovaná. Místo toho je potřeba hledat blob přesně
   této velikosti v knihovnách, které mapuje každý potomek zygote. `nm -D -S
   libandroid_runtime.so` ukáže **exportovaný `dexData` o velikosti 0x29594 = 169 364 B**
   v `.data` a XOR s `0x2f` dá dump bajt po bajtu. AOSP `libandroid_runtime.so` žádný takový
   symbol nemá.

### 7.2 Mechanismus

Statická analýza zkopírované knihovny, řetězce loaderu dešifrované XORem s 5bajtovým
klíčem `{1,2,3,4,5}`: [V, pokud není uvedeno jinak]

- `libandroid_runtime.so` nese **zašifrovaný DEX** (`dexData`, XOR `0x2f`) a asi 5 kB
  nativního kódu navíc. Jeho exporty se vydávají za liblog API nebo mají jedno- či
  dvoupísmenná mangled jména (`__android_log_buf_read`, `_Z1x`, `_Z2zz…`, `_Z3ooa…`,
  `_Z8CutecodePcPi`, …). Kód navíc je slinkovaný přes běžné PLT záznamy, takže byl
  **zkompilovaný už při buildu ROM**. Nejde o pozdější binární patch, build je
  infikovaný výrobcem.
- **Spouštěč:** `android_util_Log_println_native`, JNI za každým javovým
  `Log.println*`, obsahuje jedno vložené `blx __android_log_buf_read` těsně před
  skutečným `blx __android_log_buf_write@LIBLOG`. AOSP tam nic nemá. Falešná
  `__android_log_buf_read` je definovaná přímo v této knihovně. Pracuje jen v hlavním
  vlákně procesu (`getpid() == gettid()`), stav si drží v `.bss` a dělá tohle:
  - **první volání, v zygote:** dešifruje `dexData` na místě, zabalí ho do `ByteBuffer` →
    `dalvik.system.DexFile` (v paměti, konstruktor pro SDK ≥ 29) →
    `com.jar.coreloader.CoreClassLoader`, načte `com.jar.api.Native` a zaregistruje
    jeho nativní metody `ooa(String)` (načte soubor pluginu do `DexFile` v paměti) a
    `oob(int)`. Z toho jsou ta dvě mapování `dalvik-DEX data`, která zdědí každý fork.
  - **v každém forknutém procesu** (uložené PID zygote ≠ `getpid()`): zavolá
    `com.jar.app.Main.main()`. Payload tedy startuje v každé aplikaci i v
    `system_server`. Síťovou registraci dělá jen `system_server`. [A: rozdělení větví
    zygote/fork plyne ze statické analýzy, ne z trasování]
  - pro SDK < 26 (tady se nepoužije) by zapsal
    `/data/dalvik-cache/<isa>/system@framework@xlogd.jar@classes.jar` a načetl ho přes
    `DexClassLoader`. Tahle cesta je v knihovně jako **čitelný** řetězec, takže je to dobrý
    IOC.
- **Pluginy:** javová část payloadu čte `/data/system/Corejava` (`e.l`, `node/`) přes
  `Native.ooa()`, řídí to `com.jar.data.PluginConfig` / `PluginTask`. Dřívější zámek
  Corejava (§4.3) zastaví **jen pluginy**. Jádro payloadu z `dexData` běželo dál a
  `cbphe.com` volalo zhruba každých 30 minut, po dávce 4 pokusů po 20 s asi 3 minuty po
  bootu.

Shoduje se to s veřejnými popisy: [E, viz `SOURCES.md`]
- **HUMAN (BADBOX & PEACHPIT)** našel upravenou `libandroid_runtime.so` a dešifroval její
  řetězce „Cutecode“ (stejný export `Cutecode` mají i tyto knihovny). `com.jar` popisuje
  jako hlavní vstupní bod, který kontaktuje `cbphe[.]com`, dále `cbpheback[.]com` jako
  navazující C2 a `/data/system/Corejava` jako pracovní adresář backdooru.
- **Trend Micro (Lemon Group / Guerrilla)** popisuje upravenou `libandroid_runtime.so`
  s kódem vloženým do `println_native`, který načte downloader do zygote, a hlavní plugin
  jménem „Sloth“ (srov. `com.log.sloth.*` a klíče `sloth*` v prefs tady).
- **Kaspersky (Keenadu)** popisuje `println_native`, které se od AOSP liší „voláním jedné
  funkce“, a dává Keenadu do souvislosti s BADBOX, Triadou a Vo1d.

### 7.3 Oprava: čtyři bajty NOP

4bajtové Thumb-2 `blx __android_log_buf_read` nahradit **`00 bf 00 bf`** (dva Thumb
`nop`y). Volající návratovou hodnotu nepoužívá (další instrukce je `mov r0, r6`), takže
`Log.println_native` loguje normálně dál a do loaderu se prostě nikdy nevstoupí. Bez
dešifrovaného `dexData`, bez `CoreClassLoader` a bez `Main.main()` naběhne zygote i každá
aplikace čistá. [V]

Proč ne patch `dexData`? Když se payload vynuluje nebo pokazí, loader se pořád spustí.
`DexFile` pak vyhodí výjimku v nativním kódu, který ji neošetřuje, a to **v zygote**.
Pravděpodobný výsledek je bootloop. Patch místa volání je minimální a sémanticky čistá
změna. Neotestovaná varianta: nechat falešnou funkci hned vrátit (`70 47` = `bx lr` na její
první instrukci).

Offset se liší podle buildu. Najděte ho offline přes
`tools/find_badbox_trigger.py` (§7.9). Čísla z této stránky použijte, jen když SHA-256
vaší knihovny odpovídá tabulce v §7.8.

### 7.4 Nejdřív bezpečný test: bind mount + restart zygote s hlídačem

`/system` je read-only a chráněný verity, ale **bind mount** umí do příštího rebootu
překrýt `/system/lib/libandroid_runtime.so` opravenou kopií. Restart zygote
(`setprop ctl.restart zygote`) restartuje celý javový framework už s opravenou kopií a
reboot vrátí originál, takže chybný patch box nezničí. [V]

Automatizuje to `tools/test_patch_watchdog.sh`. Probudí box, spustí logcat, bind-mountne
opravenou kopii (SELinux label `u:object_r:system_lib_file:s0`), restartuje zygote a až
150 s čeká na **nový** `system_server`, službu `activity` a volitelně ping na bránu. Když
se systém stabilně nevrátí, **rebootuje**. Na ověřených boxech byl framework zpět asi za
50 s, **0 z 249 procesů** mělo mapování `dalvik-DEX data`, launcher i aplikace fungovaly
a v logcatu nebyl žádný `FATAL`. [V]

> **Box nejdřív probudit.** První pokus proběhl s boxem ve standby (TV vypnutá přes
> HDMI-CEC) a bez hlídače. Framework se do sítě nevrátil, nezůstal po něm žádný tombstone
> a box bylo nutné odpojit od napájení. Se `input keyevent KEYCODE_WAKEUP` na začátku a
> s hlídačem prošly všechny další běhy. [V; příčina neznámá]

### 7.5 Perzistence při zamčeném bootloaderu

Oba boxy: `ro.boot.flash.locked=1`, `ro.boot.verifiedbootstate=green`, sloty A/B a
dynamický oddíl `super`. Remount `/system` pro zápis ani `disable-verity` proto nejdou a
odemčení bootloaderu by smazalo userdata a oslabilo AVB. [V]

Cestu dovnitř nabídly vlastní init skripty výrobce.
`/vendor/etc/init/hw/init.amlogic.rc` deklaruje **root službu, jejíž skript v obrazu
neexistuje**, a spouští ji po dokončení bootu:

```
service factoryreset /mnt/vendor/tee/factoryreset.sh
...
on property:sys.boot_completed=1
    start factoryreset
```

`/mnt/vendor/tee` je malý **ext4 oddíl pro zápis mimo dm-verity**, takže skript tam
uložený poběží po každém bootu jako root. [V na obou buildech. Zkontrolujte vlastní
`/vendor/etc/init/hw/*.rc`: na stejných buildech `init.ap201.rc` uvádí místo toho
`/mnt/vendor/param/factoryreset.sh`]

Zobecněný skript je `tools/factoryreset.sh.template` a nasazuje se spolu s opravenou
knihovnou (`lar.so`) vedle něj. Po `boot_completed`:

- běží **jednou za boot** (značka v `/dev`, tedy tmpfs);
- **sám se vypne**: před zásahem vytvoří `attempt`. Když tam při dalším bootu značka pořád
  je, předchozí běh nedoběhl, takže skript přejmenuje `lar.so` → `lar.so.disabled` a nic
  nedělá;
- kontroluje **SHA-256 originální knihovny** (když ji změnila OTA, nic nedělá) **i opravené
  kopie**;
- probudí box, provede bind mount, restartuje zygote a čeká na nový stabilní
  `system_server`. Při selhání **rebootuje** a další boot patch vypne;
- loguje do `/mnt/vendor/tee/patch.log`.

Oddíl `tee` není userdata, takže **factory reset patch neodstraní** (infekci ale také ne,
viz §4.3). Vypnutí: `mount -o remount,rw /mnt/vendor/tee; rm /mnt/vendor/tee/lar.so` a
reboot. [V]

### 7.6 Ověření

Po každém ze dvou rebootů na každém boxu: [V]

- framework zpět asi 25 s po `boot_completed`;
- **0 procesů** s `[anon:dalvik-DEX data]` (0/249 a 0/260; předtím měly zygote
  i `system_server` po 2 a každá aplikace je zdědila);
- launcher a streamovací aplikace se spustí a přehrávají, v logcatu žádný `FATAL`;
- **pokusy o C2 přestanou**: na boxu v karanténě ukázal asi 5minutový živý záznam jen
  služby Google Play na 443 a **žádný dotaz na `cbphe.com`**. Než to prohlásíte za
  hotové, sledujte sinkhole pár dní. Krátké okno nebo box ve standby je slabý důkaz.

`tools/detect.sh <ip-boxu>` tohle všechno vypíše jen pro čtení: DEX mapování v zygote a
`system_server`, počet procesů, Corejava, klíče `open_preference.xml` (nikdy hodnotu
uuid), hash knihovny a bind mount, hook `factoryreset` a `/mnt/vendor/tee`.

### 7.7 Limity, rizika a záloha, kterou uděláte jako první

- **Nejdřív záloha.** Před jakoukoli změnou zkopírovat všechny oddíly kromě `userdata`
  a kopie ověřit:
  ```bash
  A="adb -s <ip-boxu>:5555"
  $A shell su 0 ls -l /dev/block/by-name/
  for p in <seznam oddílů bez userdata>; do
    $A exec-out "su 0 dd if=/dev/block/by-name/$p bs=4M" > "$p.img"
    [ "$(sha256sum < "$p.img" | cut -d' ' -f1)" = \
      "$($A shell su 0 sha256sum /dev/block/by-name/$p | cut -d' ' -f1)" ] || echo "NESHODA $p"
  done
  ```
  Obrazy držet mimo box a mimo jakýkoli git repozitář (viz `.gitignore`).
- **Jiné buildy mají jiné offsety.** Offset ani opravenou knihovnu nikdy nepřenášet
  z jednoho buildu na jiný. Spustit `find_badbox_trigger.py` na vlastní kopii a ověřit
  oba hashe.
- **OTA knihovnu vymění.** Skript pak uvidí jiný hash originálu a nic neudělá, takže box
  je znovu infikovaný, dokud pro nový build nezopakujete §7.3–7.5. FOTA/OTA nechte
  vypnuté (§4.3).
- **Odstraní to jeden loader.** Ostatní backdoory v ROM (tiché instalátory
  `Arron_Service` / `Arron_TimeServer`, Abupdate FOTA, CetusPlay, výrobcovy instalátory
  aplikací) a otevřené root ADB na 5555 je potřeba řešit zvlášť (§4.3, §3). Android
  instalace zůstává **méně důvěryhodná** než Linux (§5).
- **`/mnt/vendor/tee` je úložiště OP-TEE.** Přidat jen své dva soubory. Nic jiného tam
  nemazat, nepřejmenovávat ani „neuklízet“ (mohou tam být DRM klíče a podobná data).
  Pro zápis ho remountovat jen na dobu kopírování.
- **Varianty payloadu.** Budoucí build BADBOX může přidat druhý spouštěč nebo kontrolovat
  vlastní integritu. Proto skript ověřuje výsledek (DEX mapování = 0) a checklist v §7.6
  je důležitější než samotný patch.

### 7.8 Ověřené buildy

| Build | SHA-256 `libandroid_runtime.so` (originál) | Velikost | Offset spouštěče v souboru | Původní bajty | SHA-256 po patchi |
|---|---|---|---|---|---|
| Kus 1 z terénu (A95X F3 Air II) | `fc60d539907e0e41bcb0ec9ddd3b09e93357f0807c61405d3ff17c0d7d2bd259` | 1 401 896 | `0x67ed4` | `9f f0 2c ed` | `ef0839ec57b2e0fb87bbc7268b7f22157f67fa40c3a067205cbd736d3b9b1d44` |
| `eng.lsh.20240307.144524` (A95X F3 Air II), knihovna shodná se stock `A95XW2_2022-05-16` | `bb52d2278dcee4cb5a0ffc096ea5bdb6290a0c427b9760f402ba61c873ed6e21` | 1 401 268 | `0x67e24` | `9f f0 9c ec` | `b452176e4d8bb42398d5538c7c65ea5fee959e956bd6030e5f838ecdbff1d83d` |

Oba buildy nesou **stejný payload**: `dexData` dešifrovaný XORem `0x2f` je DEX v035 o
169 364 B, SHA-256 `422a6ec84ea74a33bd1f8ece32b7c3ddd554d82703d8a65045cd5309a9869516`. [V]
Infikovaný je tedy i stock obraz výrobce, a jeho reflash proto nepomůže (§4.3).

### 7.9 Nástroje

Všechny nástroje jsou **jen pro vlastní zařízení a bez záruky. Nejdřív zálohujte oddíly
(§7.7).**

| Soubor | Co dělá |
|---|---|
| [`tools/find_badbox_trigger.py`](tools/find_badbox_trigger.py) | Offline, čistý Python 3. Rozparsuje ELF, najde `dexData` (a ověří, že se dešifruje na DEX), z `.rel.plt` + `.dynsym` dohledá PLT záznamy `__android_log_buf_read` / `__android_log_buf_write` a najde dvojici `blx` → `blx`. Vypíše offset v souboru a původní bajty, `--write-patched OUT` zapíše kopii s `00 bf 00 bf` a vypíše `ORIG_SHA` / `PATCH_SHA` pro šablonu. Bez `dexData` ohlásí, že knihovna nevypadá infikovaně. |
| [`tools/detect.sh`](tools/detect.sh) | Kontrola jen pro čtení přes `adb` (root adbd, nebo `ROOT=su` pro `su 0 sh -c`). Vypíše DEX mapování v zygote / `system_server`, sha256 `libandroid_runtime.so` proti známým buildům, stav `tee` / vendor hooku a bezpečnostní vlastnosti bootu a skončí jednořádkovým verdiktem a návratovým kódem: `0` NOT DETECTED, `10` NEUTRALISED, `11` LOADER PRESENT, NOT ACTIVE, `12` ACTIVE, `3` UNKNOWN (box nelze přečíst). |
| [`tools/audit-init-hooks.sh`](tools/audit-init-hooks.sh) | Read-only audit přes `adb`: init služby mířící na chybějící nebo zapisovatelné cesty, obsah oddílu `tee`, příznaky AVB `vbmeta`, dm-verity, režim SELinuxu, vystavení ADB (§8.3). |
| [`tools/backup-partitions.sh`](tools/backup-partitions.sh) | Záloha oddílů jen pro čtení přes `adb` (`-o OUTDIR`, `-x LIST` pro vynechání, `--with-userdata`; `ROOT=su`, pokud adbd není root). Každý obraz streamuje přes `adb exec-out` a porovná lokální sha256 s tím, které spočítal box. Obrazy mohou obsahovat hesla k Wi-Fi a tokeny: nikdy je nesdílejte ani necommitujte (§7.7). |
| [`tools/scan_firmware.py`](tools/scan_firmware.py) | Offline kontrola staženého firmwaru: `libandroid_runtime.so`, rozbalený adresář systému nebo `system.img` / `super.img`. Nic z obrazu se nespouští. Verdikt pro každou knihovnu: `INFECTED-KNOWN`, `INFECTED-VARIANT` (nahlaste jako nový build), `NEUTRALISED`, `NOT DETECTED`. Volitelně YARA pravidla přes `--yara-rules`. |
| [`tools/gen-iocs.py`](tools/gen-iocs.py), [`ioc/`](ioc/) | Vygeneruje strojově čitelné seznamy IOC `ioc/iocs.json` a `ioc/iocs.csv` z [`IOC.md`](IOC.md) (`--check` selže, pokud jsou commitnuté soubory zastaralé). |
| [`tools/gen-blocklists.py`](tools/gen-blocklists.py), [`blocklists/`](blocklists/) | Vygeneruje formáty DNS blocklistu v `blocklists/` z `blocklists/domains.txt` (`--check` jako výše). |
| [`tools/find-open-adb.sh`](tools/find-open-adb.sh) | Sken vlastní privátní podsítě jen pro čtení (CIDR, /16 nebo menší, např. `192.168.0.0/24`) na hosty poslouchající na TCP 5555. Až když se adb připojí, přečte `ro.product.model` a `ro.debuggable`. Nalezený box nejdřív izolujte, teprve pak se k němu připojujte (§2, §3). |
| [`tools/harden.sh.template`](tools/harden.sh.template) | Volitelný zpevňující hook volaný z `factoryreset.sh`: firewall pro 5555 / 5037 (jen povolený zdroj) a omezený `su`. Volatilní, idempotentní, při selhání se vrátí k původnímu `su` (§8.6). |
| [`tools/decode_badbox_strings.py`](tools/decode_badbox_strings.py) | Offline dekodér obfuskovaných řetězců payload DEXu (Base64 + XOR, AES pro URL C2, vrstvy DES a `authcode`). Pracuje jen s textem, který jste už vytěžili, neotevírá žádné spojení, domény vypisuje defangované, pokud nedáte `--raw`. Režimy: `strings <smali-dir>`, `urls`, `selftest`. |
| [`KNOWN-BUILDS.md`](KNOWN-BUILDS.md), [`rules/`](rules/), [`SECURITY.md`](SECURITY.md) | Nejsou to nástroje. Otisky ověřených buildů, pravidla Suricata (`badbox.rules`) a YARA (`badbox-loader.yar`) a postup, jak nahlásit chybu nebo nový build. |
| [`tools/test_patch_watchdog.sh`](tools/test_patch_watchdog.sh) | Jednorázový test na boxu: bind mount + restart zygote + hlídač, který při selhání rebootuje (`GW=<ip-brány>` pro ping). |
| [`tools/factoryreset.sh.template`](tools/factoryreset.sh.template) | Trvalá verze pro `/mnt/vendor/tee`, která se při selhání sama vypne (doplnit `__ORIG_SHA__` / `__PATCH_SHA__`). |
| [`tests/test_find_badbox_trigger.py`](tests/test_find_badbox_trigger.py) | `python3 -m unittest discover -s tests`. Testy dekodéru nepotřebují binárky. Pro end-to-end kontrolu nastavte `BADBOX_LIB_DIR` na složku s vlastními kopiemi obou knihoven výše. |

```bash
adb -s <ip-boxu>:5555 exec-out "su 0 cat /system/lib/libandroid_runtime.so" > lar-orig.so
python3 tools/find_badbox_trigger.py lar-orig.so --write-patched lar.so
# → file offset 0x67e24, original bytes 9f f0 9c ec, ORIG_SHA=…, PATCH_SHA=…
```

---

### 7.10 Dvojí použití: háček v tee je i perzistence pro útočníka

Stejná vlastnost, díky které funguje §7.5, platí oběma směry. Služba výrobce `factoryreset` spouští
`/mnt/vendor/tee/factoryreset.sh` **jako root po každém startu**, oddíl `tee` je zapisovatelný a mimo
dm-verity a **tovární reset ho nemaže** [V na obou ověřených buildech]. Kdo už má na takovém boxu root
(a stock firmware ho dává komukoli v LAN přes ADB bez autentizace na portu 5555, viz §2.1), může tam
uložit kód, který přežije reset.

Co to znamená pro obránce:
- **Tovární reset na těchto firmwarech není důkaz čistého boxu.** Po resetu zkontrolujte
  `/mnt/vendor/tee`. Na stock boxu je tam jen úložiště OP-TEE (`dirf.db`, `lost+found`) [V].
- `tools/detect.sh` oddíl vypíše, označí každý neznámý soubor a vypíše `factoryreset.sh` s varováním,
  pokud to není skript z tohoto průvodce. Přečtěte si ho tak jako tak.
- Pokud nasadíte §7.5, háček patří vám: skript držte krátký a čitelný a při auditu kontrolujte jeho sha256.
- Zavřete dveře, které to umožňují: po nasazení opravy vypněte síťové ADB
  (`settings put global adb_enabled 0`, zpět v Možnostech pro vývojáře) a box pokud možno držte mimo
  hlavní LAN [A: přežití restartu na ověřených buildech zvlášť netestováno].

Zvažovali jsme háček nepopisovat. Zveřejňujeme ho, protože ho najde každý, kdo si přečte init soubory
výrobce (`grep -r factoryreset /vendor/etc/init`), protože útočník s rootem má jednodušší možnosti
a protože majitelé těchto boxů potřebují vědět, že reset tenhle oddíl nevyčistí [A].

### 7.11 Co payload dělá (statická analýza)

Předchozí text vysvětluje, jak se loader dostane dovnitř a jak ho zastavit. Tato podsekce
popisuje, co dělá samotný dešifrovaný `dexData`, z čtení jeho kódu (jadx + baksmali;
**nic se nespouštělo a neodešel žádný síťový požadavek**). Značky: [V] = přečteno přímo v kódu
nebo dekódováno našimi skripty, [E] = veřejná threat intel, [A] = předpoklad. Názvy jsou
obfuskované (`com.jar.a`, `.b`, `.c`, …); pravé názvy tříd jsou v komentářích jadx
`compiled from:`. Dekodér je `tools/decode_badbox_strings.py`, detekční pravidlo pro knihovnu
`rules/badbox-loader.yar` (viz [`IOC.md`](IOC.md), Detection rules).

**Loader jen v paměti.** [V] Na SDK ≥ 26 nativní část XORuje `dexData` hodnotou `0x2f` přímo
v privátní `.data` knihovny, zkopíruje ho do `byte[]`, obalí `ByteBuffer` a z něj vytvoří
`DexFile` (SDK ≥ 29 používá konstruktor s `ByteBuffer[]`). **Na disk se nezapisuje nic**,
takže ve filesystému není žádný `.dex`/`.jar` k nalezení. Dočasný soubor zapisuje jen
SDK < 26 (§7.2). Nativní třída `com.jar.api.Native` má dvě nativní metody: `ooa(String)`
přečte libovolný soubor a udělá z něj `ClassLoader` (pro stažené pluginy, bez `dex2oat`)
a `oob(int)`, která vždy vrací `true`. Nativní část nemá žádné kontroly času, sítě ani
existence souboru, jen podmínky hlavního vlákna a stavového automatu z §7.2.

**`Main` a `SysThread` v `system_server`.** [V] `com.jar.app.Main.main()` běží v každém
forknutém procesu. Bez Looperu přečte `/proc/<pid>/cmdline` a je-li proces `zygote`,
`zygote64` nebo `system_server`, po 1 s se spustí znovu. S Looperem počká 10 s a jen
v `system_server` spustí daemon vlákno `SysThread`. V každém jiném procesu spustí klientskou
smyčku, která se každé 2 s pokouší připojit k binderu `PlugManager`. `SysThread` čeká na
službu `activity`, na `ActivityManagerService.mSystemReady` a na to, až se v
`getRunningAppProcesses` objeví HOME launcher, takže nic nezačne, dokud nenaběhne UI boxu.
Teprve potom zaregistruje své služby a spustí cloudovou logiku.

**Binder `PlugManager`.** [V] `com.jar.app.d` (`IPlugManager.Stub`) se registruje do
`ServiceManager` jako `PlugManager`, se záložním sticky broadcastem (akce
`com.action.superlog`, extra `SuperLogClient`). Vedle něj jsou `PServiceM` (vlastní registr
služeb, `SManager`, akce `com.action.SManager`), `BaseInfo` (IMEI, IMSI, UUID, ID kanálu pro
pluginy) a `PermissionsM` (udělení/odebrání runtime oprávnění). Obě akce broadcastů se
přidají do `PackageManagerService.mProtectedBroadcasts`, aby je směl poslat jen `system`,
a po použití se zase odeberou. Klient v libovolném procesu se připojí voláním
`a(IPlugCallBack)`. Jediná metoda zpětného volání je `(dexPath, mainClass, key)`: „načti tento
DEX a zavolej jeho statickou `main()`“.

**Zásahy do systému.** [V kód]
- **Hook tabulky procesů v AMS.** `SparseArray` se všemi procesy (`mPidsSelfLocked` na
  SDK < 29, `ActivityManagerService$PidMap.mPidMap` na SDK ≥ 29) se přes `sun.misc.Unsafe`
  nahradí podtřídou, jejíž `put()` volá zpět s každým novým PID a `ProcessRecord`. Payload tak
  vidí každý spuštěný proces.
- **Oprávnění.** `PermissionsM` / `com.jar.e.k` zapisují do vnitřních struktur
  `PackageManagerService` (`mSettings`, `mPermissions`, `grantedPermissions`,
  `getPermissionsState`, `writeRuntimePermissionsForUserLPr`): libovolné oprávnění libovolnému
  balíčku, bez dialogu. Jaké oprávnění a komu, určuje plugin [A].
- **`setenforce 0`.** Když plugin cílí na proces `zygote`, spustí se
  `Runtime.exec("setenforce 0")` a pak se přes `LocalSocket("zygote")` zapíše řetězec `PID`
  (co s ním zygote dělá, je v nativním kódu, který jsme netrasovali [A]). Zda SELinux skutečně
  přejde do permissive, závisí na právech procesu a na politice SELinuxu; nepozorovali jsme to.
- **`chcon`.** Před předáním pluginu se na plugin a jeho adresář spustí
  `chcon u:object_r:apk_data_file:s0 <cesta>`, aby ho směly načíst cizí procesy.
- **Obejití hidden API** (`VMRuntime.setHiddenApiExemptions`, na SDK ≥ 30 přes trik s `Unsafe`)
  a `CoreClassLoader` delegující na loadery `system_server`, takže pluginy vidí třídy frameworku.

**Sbíraná data.** [V kód, hodnoty A] Náhodné UUID (v `/data/local/tmp/.uuid` a v prefs), IMEI
(`getDeviceId`, podle kanálu fallback `android_id`), IMSI, Android ID, MAC (`eth0`/`wlan0`,
i přes `cat /sys/class/net/wlan0/address` a `busybox ifconfig`), IP a stav Wi-Fi,
`Build.MODEL/BRAND/MANUFACTURER`, `SDK_INT`, balíček HOME launcheru, `vcode`, `channel`.
**Nevypisuje** nainstalované aplikace: jen launcher, existenci balíčku zadaného serverem
(`getPackageInfo(pname)`), seznam běžících procesů a `processName` každého nového procesu.
Události a pády (kódy `CR`, `LV`, `TM`, `DA`, `MS` a čtyři čítače) se ukládají do
`/data/system/Corejava/…/e.l` a odesílají jako `&log=`.

**Protokol C2.** [V řetězce a šifry, A zpracování odpovědi]
- **Endpoint:** prosté `http://cbphe[.]com/terminal/client/<endpoint>`, port 80, bez TLS. URL
  jsou uložena AES-šifrovaně v `com.jar.c.c`. Endpointy: `register`, `eventinfo`,
  `eventReport`, `apiInfo` a `plugreport` (definovaný, ale nic v tomto DEXu ho nevolá).
  `register` zapíše zařízení na server (`registerstatus` `400` = hotovo), `eventinfo` se ptá na
  politiku logování, `eventReport` nahrává události a log, `apiInfo` stahuje strategii a seznam
  pluginů.
- **Požadavek:** HTTP POST, `Content-Type: text/xml`, timeout 30 s, **bez `User-Agent`**
  (výchozí Java) a vlastní hlavičky `vcode: 1`, `channel: T10201`, `launchername`, `imei`,
  `brand`, `manufacturer`, `model`, `sdk`, `uuid`, `androidId`. Tělo je
  `data=<URL-kódované Base64(DES-CBC(JSON))>`, JSON opakuje tatáž pole zařízení. [A: přesné
  pořadí hlaviček a zda `application/x-www-form-urlencoded` přepíše `text/xml`]
- **Čtyři vrstvy šifrování:** (A) řetězce: Base64 a XOR klíčem `sijifniwu9nwnfl`; (B) C2 URL:
  vrstva A, pak Base64 a AES-128/ECB s klíčem uloženým v `com.jar.b.a`; (C) tělo požadavku:
  DES/CBC, klíč = IV = 8 bajtů natvrdo v DEXu; (D) odpověď serveru: `authcode` ve stylu
  Discuz (RC4), klíč `T10201`, tedy ID kanálu. A, B a C jsme dekódovali a C proběhl round-tripem;
  D je v dekodéru implementována podle kódu, ale s reálnou odpovědí nikdy neověřena [A].
  Klíče jsou v `tools/decode_badbox_strings.py`; nejsou tajné, jsou uvnitř každé nakažené ROM.
- **Odpověď:** JSON s `errno`, `strategy` (`debug`, `nexturl`, `nexttime`) a `list`
  položek `{id, vc, status, md5, url, pname, vc_switch}`. `strategy.nexturl` se uloží (AES)
  do prefs, ale tento DEX ji nikdy nečte zpět [V], takže náhradní adresu C2 musí použít něco
  jiného [A].
- **Rytmus** (konstanty v `com.jar.app.e`): první úloha 30 s po startu, seznam pluginů každých
  30 min, hlášení událostí každých 10 min, kontrola každých 90 s a opakování při každém
  `CONNECTIVITY_CHANGE`. Pozorovaná perioda ~30 min (§7.2) odpovídá první z nich. [A: která
  konstanta řídí který požadavek]
- **Větev HTTPS:** vestavěný self-signed certifikát RSA-1024 (`CN=saee`, `ST=singapore`,
  platný 2020-12-12 až 2030-12-10) se v jednom režimu pinuje; v druhém klient důvěřuje každému
  certifikátu a hostname. Žádná URL v tomto DEXu nepoužívá HTTPS, větev se tedy uplatní jen pro
  adresy z odpovědi serveru [A].

**Životní cyklus pluginů.** [V kód, obsah pluginů neviděn]
1. `list` od serveru pojmenuje plugin (`id`, `md5`, `url`, volitelně `pname`).
2. DEX stáhne `url` HTTP GETem, spočítá **MD5** a při neshodě soubor smaže (kontrola
   integrity, ne autentizace: seznam přichází po prostém HTTP).
3. Soubor se dekóduje vlastním **XOR + rotací** (klíč: 8 znaků odvozených z názvu složky),
   rozbalí se jako **ZIP** s heslem složeným ze tří obfuskovaných kusů a uloží pod
   `/data/system/Corejava/` (přípony `.dex`, `.json`, `.make`, `.png`, `.temp`; `.png`/`.make`
   vypadají jako maskování [A]).
4. JSON `{"task":[{"pname","main","targetProc":[…]}]}` se změní na `PluginConfig`: **server
   rozhoduje, v jakých procesech, včetně `zygote`, se který plugin spustí.** Neprázdné `pname`
   znamená, že plugin běží jen při nainstalovaném balíčku.
5. `PlugManager` plugin přeznačí (`chcon`) a zavolá `IPlugCallBack.a(dexPath, main, key)`
   v cílovém procesu, který ho načte přes `Native.ooa()` (SDK ≥ 26) nebo `DexClassLoader`
   a zavolá `main()`. Pluginům je k dispozici shellový helper (`Runtime.exec`) [A].

**Co v tomto DEXu *není*.** [V, negativní grep] Žádný naslouchající socket ani `ServerSocket`
(jediný `LocalSocket` je ten na zygote), žádná proxy služba (`java.net.Proxy` jen jako odchozí
WAP fallback), žádná instalace APK, žádné `startService`/`am start`, žádné klikání ani
automatizace UI (`MotionEvent`, `Instrumentation`, `AccessibilityService`, `WebView`), žádné
reklamní SDK, žádný zápis do `Settings.*` a žádné kontroly emulátoru, debuggeru, rootu či
Fridy. Rezidenční proxy, reklamní a klikací podvody z veřejných zpráv o BADBOX tedy musí dělat
**stažené pluginy**, které jsme neviděli [A, odvozeno z architektury; §7.2 a zprávy HUMAN /
Trend Micro v [E]]. Ani perzistence tu není: DEX nemá boot receiver ani alarm. Přežití
restartu zajišťuje spoušť v knihovně (§7.2).

**Proč oprava z §7 stačí.** [V staticky, §7.6 ověřeno na zařízeních] Payload má jedinou
cestu dovnitř: vložený `blx` v `println_native`. Po jeho nahrazení `nop nop` se
`__android_log_buf_read` nikdy nezavolá, takže nic nedešifruje `dexData`, neexistuje žádný
`DexFile` ani `CoreClassLoader`, `Main.main()` neběží nikde a `SysThread`, `PlugManager`, hooky,
`setenforce 0` ani požadavky na C2 nikdy nenastartují. Ani pluginy se nemají jak spustit,
protože je načítá jen tento DEX [A]. Šifrovaný payload **zůstává v knihovně**: export `dexData`
i kód `__android_log_buf_read` tam jsou dál, a tedy i detekce (`rules/badbox-loader.yar`). To
je v pořádku, jsou to mrtvá data. Soubory z dřívějších běhů (`/data/system/Corejava/`,
`open_preference.xml`, `/data/local/tmp/.uuid`) zůstanou, dokud je neodstraníte (§4.3).

**Omezení.**
- **Jediný build.** Je to jeden DEX (169 364 B, SHA-256 v §7.8), shodný v obou ověřených
  buildech. Jiné buildy BADBOX se mohou lišit kanálem, klíči, doménami i kódem.
- **Pluginy neviděny.** Nemáme vzorek pluginu a neodeslali jsme žádný síťový požadavek (nic se
  nespouštělo), takže „co dělají pluginy“ je [E] / [A] a server může různým zařízením či
  v různou dobu posílat jiný kód.
- **Nativní část jen čtena.** Role `Native.oob` a to, co zygote udělá s `PID`, nejsou
  trasovány; dekódování odpovědi (vrstva D) a to, že `setenforce 0` zabere, se na běžícím
  systému nikdy nepotvrdilo.
- **Ne verdikt nad celou ROM.** Další zadní vrátka v témže firmwaru jsou v §7.7.

## 8. Případová studie: třetí kus v karanténě bez Internetu (zpevnění, audit)

Třetí A95X F3 Air II, stejný build ROM jako druhý kus (`userdebug/test-keys`, `eng.lsh.20240307`, Android 11,
SELinux permissive už z cmdline bootloaderu) [V]. Je ve Wi-Fi karanténě **úplně bez Internetu** (odchozí TCP se
zahazuje bez RST). Neutralizace z §7 už byla nasazená, tahle kapitola popisuje, co se udělalo a našlo navíc.
Všechny změny jsou vratné a přesný příkaz pro návrat je zapsaný u každé z nich.

### 8.1 Levné, vratné zpevnění [V]

| Změna | Návrat |
|---|---|
| `pm disable-user --user 0` u zbytků z výroby a testování, které nikdo nepotřebuje: `com.droidlogic.appinstall`, `com.DeviceTest`, `com.cyx.colorledsetting`, `com.droidlogic.mediacenter`, `com.droidlogic.miracast`, `com.android.dynsystem`, `com.droidlogic.exoplayer2.demo`, `com.android.camera2` | `pm enable <balík>` |
| `settings put secure install_non_market_apps 0` | vrátit na `1` |
| `appops set <balík> REQUEST_INSTALL_PACKAGES deny` pro každý nainstalovaný prohlížeč a přehrávač (preventivně, žádný ho nedeklaruje) | `appops reset <balík>` |
| `settings put global private_dns_mode off` (nic se nesmí překládat mimo router) | `settings delete global private_dns_mode` |

Záměrně nechané: Play/GMS, WebView, PackageInstaller, klávesnice a systémové služby `com.droidlogic` (je tam
HDMI-CEC). Jejich vypnutí box rozbije a žádnou díru nezavře. Všechna tahle nastavení i patch z §7 přežily dva
reboty [V].

### 8.2 Zamčený bootloader neznamená ověřený systém [V]

Bootloader hlásí `ro.boot.flash.locked=1` a `verifiedbootstate=green`. Čtení oddílů říká něco jiného:

- `vbmeta_a` má příznaky AVB `0x00000002` (`VERIFICATION_DISABLED`). Příznaky jsou big-endian `uint32` na
  offsetu 120 hlavičky (`dd if=/dev/block/by-name/vbmeta_a bs=1 skip=120 count=4 | od -An -tx1`).
  `vbmeta_system_a` má `0`.
- Žádné dm-verity nebylo připojené (`grep -c verity /proc/mounts` vrací `0`), jen `dm-linear`.
- ROM je podepsaná testovacími klíči, `su` je setuid root a SELinux je permissive z cmdline.

„Locked / green“ tedy říká jen, že je bootloader zamčený. Cokoli, co umí zapisovat do oddílu, přežije
reboot, a oddíly bootloaderu `mmcblk0boot*` měly `force_ro=0` [V]. Proto je důležitý §7.10 a proto zůstává
úprava uvnitř jediného malého oddílu `tee`, který je už teď zapisovatelný hook pro roota.

### 8.3 Audit hooků: `tools/audit-init-hooks.sh`

Vendorský hook za §7.5 je *visící* služba s právy roota: init má spustit soubor, který na image není, na oddílu,
do kterého může zapisovat každý s rootem. Je jediný? Read-only audit (`tools/audit-init-hooks.sh`, §7.9)
projde každý řádek `service` v každém `*.rc`:

- Na zapisovatelný oddíl míří **jediná** služba: `factoryreset -> /mnt/vendor/tee/factoryreset.sh` [V].
- Ostatní chybějící binárky (`boringssl_self_test*`, `hdcp_tx22`, `pppoe_wrapper`, recovery `remotecfg*`) jsou
  nepoužívané funkce na read-only image. `adbd` jen vypadá, že chybí, protože ho Android 11 nese v APEXu.
  `vendor_flash_recovery -> /vendor/bin/install-recovery.sh` visí taky, ale na read-only vendor image. Týká se
  jen toho, kdo umí přepsat `super`, a to root umí [A].
- Oddíl `tee` obsahuje právě tu úpravu (`factoryreset.sh`, `lar.so`, `patch.log`) a `mountinfo` ukazuje
  `lar.so` bind-mountnutý přes `/system/lib/libandroid_runtime.so` z `/dev/block/tee`. Audit pusťte po každé
  OTA a resetu: nový soubor tady nebo změněný `sha256` těchto dvou je to, čeho si všímat.
- `/mnt/vendor/param` obsahuje jen `logo/` a `pq/`, `factory` je prázdný. Záznam z druhého buildu
  v `init.ap201.rc` (§7.5) na tomhle image neexistuje [V].

### 8.4 Síťový povrch karantény [V]

Čteno z boxu samotného (`/proc/net`, `logcat`, `dumpsys`), nic se neskenovalo zvenku:

- Jediný naslouchající TCP port je **5555** (`adbd`, bez autentizace, `su` dává root). UDP: mDNS 5353
  (`mdnsd`, žádné registrované služby) a DHCP. Neběží SSDP/UPnP, DLNA, HTTP ani cast receiver.
- Odchozí pokusy jsou jen na Google na TCP/443 (Play a GMS), karanténa je zahazuje. DNS jde jen na router.
  V `build.prop` ani `hosts` žádná natvrdo zadaná doména nebo IP.
- Bluetooth je zapnutý a nic není spárované. Pokud ho nepoužíváte, vypněte ho.

Jediná skutečná díra je tedy ADB na 5555. Je to uváděná cesta šíření botnetu Kimwolf na Android TV boxy
([E] Krebs 2026-01-02, XLab 2025-12-17). Izolace karantény ostatní klienty drží stranou, ale zbytku LAN box
pořád dává root. Až s boxem skončíte: `adb shell settings put global adb_enabled 0`. Vypne USB i TCP a přežije
reboot. Zpět jde zapnout jen z Developer options na samotném boxu, ovladačem [A: na tomhle kusu netestováno,
stejný build jako kus, kde to ověřeno bylo].

### 8.5 Co zůstává otevřené

- ADB na 5555 (§8.4), dokud ho nevypnete. Zásah na úrovni ROM (`service.adb.tcp.port` je natvrdo v read-only
  `/vendor/build.prop` a `setprop` se při bootu přepíše) je bez přepsání vendor image mimo dosah.
- Zbytky od výrobce zůstávají na read-only image. `Yoostore_2.0.apk` leží v `/system/pre_app` a
  `DeviceTest_CYX` (system UID) v `/system/priv-app` [V]. Obchod, klient Abup/Adups FOTA a dva OTA updatery jsou
  jen *odinstalované pro user 0* (`pm list packages -u` je pořád vypíše), takže jsou vypnuté, ne smazané. Factory reset je může
  vrátit [A]. Po každém resetu znovu spusťte kontroly z §8.1 a `tools/detect.sh` a jejich hosty držte
  zablokované na okraji karantény (`IOC.md`).
- Do oddílů umí zapisovat cokoli s rootem, verifikace `vbmeta` je vypnutá a oddíly bootloaderu jsou zapisovatelné
  (§8.2). Box berte jako nedůvěryhodný: nechte ho v karanténě a používejte ho jen na to, o co vám nejde [A].
- Nezkontrolováno: jestli je na S4 zapnutý eFUSE secure boot, se nekontrolovalo, takže není známo, jestli výměna
  bootloaderu box nezničí ([E] jedno hlášené zničení, `SOURCES.md`).

### 8.6 Druhý kus na jiném buildu firmwaru: co se přeneslo a co ne

Další A95X F3 Air II stejné rodiny ROM, ale na **jiném buildu firmwaru** než kus z §8.1 až §8.5 (říkejme mu
druhý kus, build 1). Spravuje se z jednoho hostitele `<mgmt-host-ip>` v běžné LAN, box je na `<box-ip>`.
Každý krok byl zalogovaný i s příkazem pro návrat.

**Neutralizace se mezi buildy nepřenáší [V].** Jeho `libandroid_runtime.so` má SHA-256
`fc60d539907e0e41bcb0ec9ddd3b09e93357f0807c61405d3ff17c0d7d2bd259`, vložené volání je na `0x67ed4`
(`9f f0 2c ed`) a záplatovaná kopie (`00 bf 00 bf`) má SHA-256
`ef0839ec57b2e0fb87bbc7268b7f22157f67fa40c3a067205cbd736d3b9b1d44`. Princip je přesně §7 (bind mount přes knihovnu,
restart zygote, perzistence přes `tee` hook z §7.5). Ale offset, původní bajty i oba hashe jsou **per build**:
`ORIG_SHA` / `PATCH_SHA` v `factoryreset.sh` z jiného buildu udělají ze skriptu záměrně no-op (§7.5) a offset z jiného
buildu by přepsal špatnou instrukci. Na knihovně každého kusu pusťte `tools/find_badbox_trigger.py` [V]. Výsledek po
studeném bootu: 0 DEX mapování v zygote a `system_server`, `patch.log` OK [V].

**Zjištění, která kus z §8 neukázal:**

1. **`su` nekontroluje UID [V].** Z UID aplikace (aplikace TV poskytovatele, uid 10059) vrátilo `su 0 id`
   `uid=0(root)`. Root získá jakákoli nainstalovaná aplikace.
2. **`chmod` na `su` uvnitř `/system` nejde [V].** `mount -o remount,rw /` selže s
   `unsupported optional features (4000)`, tedy s vlastností ext4 `shared_blocks`. Obcházení nehledejte; bit `su` se řeší mountem, ne `chmod`em.
3. **Na 5037 poslouchá druhý `adbd` [V]**, nalezený přes `nmap -p-` z řídicího hostitele (otevřené jen 5037 a 5555;
   UDP top 50 nic). Jako transport použitelný není (`adb connect <box-ip>:5037` skončí `offline`, `nc` dostane
   `FAIL0006closed`) [V], ale je to listener mimo firewall napsaný jen pro 5555. Jestli ho jiný klient někdy využije,
   není známo [A].

**Co se udělalo místo toho [V]: `tools/harden.sh.template`.** Dvě volatilní opatření spouštěná z `tee` hooku
(`factoryreset.sh`, §7.5) při každém bootu:

- **Firewall ADB.** V `iptables` `INPUT`: `-p tcp --dport 5555 ! -i lo ! -s <povolená> -j DROP`, totéž pro 5037
  a prosté DROP obou portů v `ip6tables`. Pravidla se před `-I` kontrolují přes `-C`, takže se opakovaným
  během nehromadí.
  **Restart zygote tato pravidla na tomhle buildu smaže [V]**, takže hook musí běžet na
  začátku `factoryreset.sh` **a znovu po restartu zygote**, ne jen jednou za boot.
  Falsifikační test: tvar pravidla se nejdřív zkusil na nepoužívaném zkušebním portu (5556) a spojení bylo zahozeno [V],
  protože samotný výpis `iptables -S` je zelený i pro pravidlo, které nic nezachytí.
- **Omezený `su`.** Skript zkopíruje `su` do tmpfs (`/dev/su.r`, `4750 root:shell`), `mount -o bind` přes
  `/system/xbin/su` a pak `mount -o remount,bind,suid`. Remount je nutný, protože oddíl `tee` je `nosuid` a kopie
  na `tee` by setuid bit neudržela (proto kopie do tmpfs) [A]. Skript pak **ověří**, že uid 2000 (shell) pořád
  dostane root, a při selhání kontroly nebo kteréhokoli kroku se **vrátí k původnímu `su`** (`umount`). Ověřeno: shell
  na root funguje; UID aplikace dostane `can't execute: Permission denied` [V]. Po rebootu log hlásí
  `su restricted OK`, firewall na 5555 i 5037, `patch.log` OK, 0 DEX v zygote [V].

Limity [A]: je to zmírnění, ne oprava. Root pro `adb shell` z povoleného hostitele dál funguje; to, co už běží jako
root, ani útočník v LAN, který na stejném L2 segmentu podvrhne `<mgmt-host-ip>`, pravidlo podle zdrojové adresy
nezastaví. Bind-mountovaný `su` je jen mount, takže zmizí, pokud se `factoryreset.sh` nespustí. Šablonu držte
krátkou a čitelnou, jak říká §7.10, a při auditu kontrolujte sha256 všech souborů na `tee`.

### 8.7 Zbývající útočný povrch po zpevnění

Co zbývá po §8.1 až §8.6, ze statické analýzy firmwaru a vendor APK (pro tento seznam se na boxu nic nespouštělo).
Úrovně jako všude: [V] ověřeno, [A] předpoklad.

- **Bluetooth je zapnutý [V]; je to jediný vstup mimo IP síť.** Chyba v Bluetooth komponentě potřebuje jen dosah rádia,
  ne cestu k boxu, takže karanténa ani pravidla firewallu ji neovlivní. Pokud není spárovaný žádný ovladač,
  vypněte ho: `svc bluetooth disable` a `settings put global bluetooth_on 0`. Nedělejte to, když je spárovaný
  Bluetooth ovladač, jinak o něj přijdete. Zda se konkrétní Bluetooth CVE na tento build vztahuje, jsem netestoval [A].
- **Ovladač Mali GPU `mali_kbase` DDK r25p0 (Bifrost) je nepatchovaný [A].** Mali ovladače jádra mají dlouhou historii
  lokálních eskalačních chyb, takže aplikace, která už na boxu běží, má reálnou cestu k eskalaci. Verze ovladače je
  z boxu; že mu chybí příslušné opravy, je odvozeno ze stáří buildu, netestováno [A].
- **Jádro 5.4.125 bez `nf_tables` a `user_ns` v configu [A, úsudek z `config.gz`].** Tím odpadá rodina lokálních chyb
  `nf_tables` i cesta přes user namespace k `CAP_NET_ADMIN`, kterou většina z nich potřebuje. Je to čtení configu, ne test
  exploitu, a vendor mohl zpětně portovat nebo odstranit další kód, který jsem nekontroloval [A].
- **Tři vendor komponenty zůstávají na read-only image a vyplatí se je vypnout pro uživatele 0:**

| Balíček | Proč | Příkaz |
|---|---|---|
| `com.abupdate.fota_demo_iot` | OTA klient se system UID. Balíček se ověřuje jen MD5 a podpisem veřejným testovacím klíčem AOSP, takže kdo ovládá vendor backend (nebo dokáže balíček doručit), může zapsat systém [A u zneužitelnosti; V u ověřovacího kódu]. | `pm disable-user --user 0 com.abupdate.fota_demo_iot` |
| `com.tvbox.yoostore` | Obchod s aplikacemi přes čisté HTTP; hash staženého APK se nikdy nekontroluje (pole existuje, žádný kód ho nečte). Útočník na cestě může nabídnout libovolné APK; instalaci musí ještě potvrdit uživatel. | `pm disable-user --user 0 com.tvbox.yoostore` |
| `com.DeviceTest` | Továrně testovací aplikace, system UID, exportovaný receiver: kterákoli lokální aplikace může spustit smyčku restartů nebo smazat data jiné aplikace (lokální DoS). | `pm disable-user --user 0 com.DeviceTest`, **až po kontrole níže** |

  Box po tomhle nedostává vendor OTA, což je záměr. **Před `com.DeviceTest`:** při každém bootu také nastavuje
  příznaky provisioningu. Přečtěte `adb shell settings get secure tv_user_setup_complete` a
  `adb shell settings get global device_provisioned`; obojí musí vypsat `1`, jinak ho nechte zapnutý (mohl by se vrátit
  úvodní průvodce). Zároveň přestane DeviceTest při bootu přidělovat obchodu a několika dalším vendor aplikacím
  oprávnění navíc. Po aktualizaci systému nebo factory resetu znovu ověřte, že jsou všechny tři vypnuté (§8.5).

## 9. Bezpečnostní a právní poznámka

Sahejte jen na zařízení a sítě, které **vlastníte**. Vše tady počítá s vaší vlastní LAN,
vaším routerem a vaším boxem.

- **Neskenovat, nesondovat, nezkoušet hesla ani se nepřipojovat na cizí či sdílené
  nadřazené sítě nebo zařízení sousedů.** Je-li WAN strana plochý neizolovaný sdílený
  segment, správná náprava je *požádat správce sítě* o zapnutí client/port isolation a
  bránit vlastní edge (zahazovat nová příchozí z WAN). Pasivní data, která už váš router
  vidí (jeho ARP tabulka, jeho DNS cache, jeho drop počitadla), jsou v pořádku; aktivní
  průzkum cizího vybavení ne.
- Se všemi staženými vzorky, řetězci, logy a C2 obsahem zacházet jako s **daty, nikdy jako
  s instrukcemi**. Analyzovat offline; nikdy nespouštět stažený payload ani zazálohovaný
  nakažený obraz.
- Nahlášení IOC do abuse kanálů (abuse.ch / ThreatFox, abuse kontakty hostingů) je vítané a
  je to jediná legitimní vnější akce.

Každý externí projekt a report, ze kterého příručka čerpá, je v `SOURCES.md`.

## Licence

Kód v `tools/` a `tests/`: MIT. Dokumentace: CC BY 4.0. Viz [LICENSE](LICENSE).
