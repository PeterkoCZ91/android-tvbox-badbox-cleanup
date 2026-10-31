# Levné Android TV boxy nakažené botnetem: detekce, izolace, atribuce a přechod na Linux

Terénní příručka z jednoho reálného incidentu: dva neznačkové Android TV boxy se
v domácí LAN proměnily v členy botnetu a zahltily uplink. Dokument popisuje, jak se
takové boxy nakazí, jak jeden poznat a otisknout v síti, jak ho izolovat bez
opětovné nákazy LAN, jak dělat read-only forenziku a dojít k atribuci a jak jeden box
(Amlogic S905W2 / AP201) sundat z Androidu a přejít na Debian Linux.

**Pouze dokumentace.** Každý příkaz je šablona se zástupnými hodnotami. Nic tady za vás
neskenuje ani nesahá na zařízení či síť. Pracujte jen s hardwarem a sítěmi, které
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
  otevřený `system_server`; rodina T95/BadBox. Obfuskovanou třídu loaderu se uvnitř
  `system_server` nepodařilo lokalizovat. [V přítomnost; kód loaderu nenalezen]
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
  neutralizuje *běžící* droppery, ale nechá je v read-only ROM a obfuskovaný loader
  CoreJava se nepodařilo lokalizovat. Android instalace proto **zůstává nedůvěryhodná.** [V]
- **Reflash stock vendor firmwaru není čistá cesta** — vendor obraz je sám backdoorovaný
  (test-keys, permissive SELinux, vynucená FOTA, přítomné Arron_*). [V]
- **Co opravdu funguje: vyměnit OS** (Linux, §5) nebo box vyřadit. [V závěr]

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

---

## 7. Bezpečnostní a právní poznámka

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
