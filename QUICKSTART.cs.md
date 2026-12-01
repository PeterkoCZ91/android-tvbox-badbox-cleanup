# Rychlý start: je můj Android TV box infikovaný BADBOXem a co teď?

Pro lidi bez zkušeností s ADB. Stránka jen odkazuje do úplného návodu
([README.cs.md](README.cs.md), anglicky [README.md](README.md)); nic nového nepřidává.
Nejdřív jen čtecí kontroly, zatím nic neměňte.

## 1. Pět minut: příznaky

Typickými nosiči jsou levné necertifikované Android TV boxy (neznámé značky, „odemčené /
plně nabité“ od prodejců na tržištích; README oddíl 1). Varovné signály (README 2.1):

- Linka do Internetu je zahlcená, ačkoli ji nikdo nepoužívá.
- Box je v klidu pomalý nebo horký, objevují se reklamy či aplikace, které jste neinstalovali.
- Router nebo skener portů ukazuje na boxu otevřený TCP port **5555** (síťové ADB).
- MAC adresa patří neznámému výrobci (ODM).

Žádný příznak neznamená, že je box čistý (README 2.1, upozornění).

## 2. Nejdřív box izolujte (README oddíl 3)

1. Přepojte ho do sítě **bez Internetu**: hostovská/karanténní Wi-Fi nebo VLAN se
   zablokovaným WAN, případně odpojte ethernetový kabel a na boxu zapomeňte Wi-Fi.
2. Box nesmí dosáhnout na ostatní zařízení (README 3.1: izolace klientů, žádný přístup do LAN).
3. **Nepřihlašujte** se na něm do žádných účtů (Google, streaming, banka); už přihlášené
   účty odstraňte.
4. Pozor: infikovaný box se sám znovu připojí do domácí Wi-Fi (README 3.3). Zablokujte ho
   podle MAC na všech přístupových bodech.

## 2a. Než na boxu cokoli změníte: zálohujte

Než na boxu cokoli změníte, pořiďte čistě čtecí kopii jeho oddílů (README 7.7). Potřebujete
`adb` a box dostupný přes síťové ADB uvnitř karantény:

```sh
tools/backup-partitions.sh <ip-boxu>
```

Do boxu se nic nezapisuje; každý obraz se ověřuje proti sha256 spočtenému na zařízení a
opakované spuštění naváže. Pokud adbd není root, použijte `ROOT=su tools/backup-partitions.sh <ip-boxu>`.
Obrazy mohou obsahovat hesla k Wi-Fi, tokeny i samotný payload: **nikdy je nesdílejte a
nedávejte do gitu** (do `.gitignore` přidejte `partition-backup/` a `*.img`).

## 2b. Kontrola staženého ROM před flashnutím

Offline kontrola firmwaru, který chcete flashnout (bez boxu, bez sítě, nic se nespouští):

```sh
tools/scan_firmware.py <cesta>
```

`<cesta>` je `libandroid_runtime.so`, rozbalený adresář systému nebo `system.img` /
`super.img` (vyžaduje `simg2img`, `lpunpack`, `debugfs`; skript napíše, co chybí).

| Verdikt | Význam | Návratový kód |
|---|---|---|
| `NOT DETECTED` | žádná struktura BADBOX loaderu | 0 |
| `NEUTRALISED` | známý opravený build, nebo payload je, ale volání je NOPnuté | 10 |
| `INFECTED-KNOWN` | hash odpovídá ověřenému infikovanému buildu | 11 |
| `INFECTED-VARIANT` | struktura sedí, hash neznámý: nový build | 11 |
| (neznámé) | nelze skenovat, nečitelný vstup, chybí nástroje | 3 |

Neflashujte nic jiného než `NOT DETECTED`. Hash porovnejte s `KNOWN-BUILDS.md`. Pokud
najdete build, který tam není, nahlaste ho šablonou issue „Report a build“
(`.github/ISSUE_TEMPLATE/report-build.md`; jen fingerprint a hash, žádné osobní údaje).

## 3. Spuštění kontroly: `tools/detect.sh`

Potřebujete počítač s nainstalovaným `adb` (Android platform-tools) ve stejné izolované
síti jako box. Skript je čistě čtecí: do boxu nic nezapisuje.

1. Na boxu: Nastavení > O zařízení > 7× klepnout na *Číslo sestavení*, pak Možnosti
   pro vývojáře > zapnout *Ladění USB* / *ladění ADB* (síťové ADB). IP boxu najdete v
   nastavení sítě. Jen na vlastním boxu a jen v karanténě (README 9).
2. Na počítači:

   ```bash
   tools/detect.sh <ip-boxu>            # adbd běží jako root
   ROOT=su tools/detect.sh <ip-boxu>    # adb není root: použije su
   ```

3. Čtěte **poslední řádek** `VERDICT: ...` a návratový kód (`echo $?`):

| Kód | VERDICT | Význam |
|---|---|---|
| 0 | NOT DETECTED | Žádný známý BADBOX loader ani artefakty. Není to důkaz bezpečnosti. |
| 10 | NEUTRALISED | Je nasazena opravená knihovna z tohoto návodu, loader neaktivní. |
| 11 | LOADER PRESENT, NOT ACTIVE | Nalezena infikovaná knihovna nebo soubory BADBOXu, teď neběží. |
| 12 | ACTIVE | Payload BADBOXu běží v paměti. |
| 3 | UNKNOWN | Box nešlo přečíst (bez adb, bez rootu, bez zygote). Opravte přístup a spusťte znovu. |

## 4. Co dál podle verdiktu (jen odkazy)

- **12 nebo 11 (infikován):** přeflashování výrobcovského firmwaru nepomáhá, originální
  image je také infikovaný (README 4.3, 7.8). Možnosti: nahradit Android Linuxem (README
  oddíl 5), nebo loader neutralizovat na místě (README oddíl 7), nebo box vyřadit.
  Mezitím ho držte v izolaci. Další zpevnění: README oddíl 8.
- **10:** pro tento loader není nutné nic dalšího, ale zůstávají jiná zadní vrátka ROM
  (README 7.7). Držte karanténu a síťové ADB vypínejte, když ho nepotřebujete (README 8.4).
- **0:** při přetrvávajících příznacích izolaci nechte a zkontrolujte síť (další oddíl).
  Jiné sestavy firmwaru se mohou lišit od ověřených (README 7.7, 7.8).
- **3:** viz hlavička `tools/detect.sh` a README 7.9.

Indikátory: [IOC.md](IOC.md). Ověřená sestavení a hashe: README 7.8.

## 5. Obrana sítě

- **DNS blocklisty** pro C2 domény BADBOX / PEACHPIT (např. `cbphe[.]com`) ve formátech
  pro AdGuard Home, Pi-hole, dnsmasq, Unbound a MikroTik:
  [blocklists/README.md](blocklists/README.md). Přečtěte si „Limits“: DoH/DoT a druhý
  DNS z DHCP blokaci obejdou a blokace není vyčištění.
- **Hledání dalších boxů s otevřeným ADB** ve vlastní LAN (čtecí sken, jen privátní rozsahy):

  ```bash
  tools/find-open-adb.sh 192.168.0.0/24
  ```

  Nalezené zařízení nejdřív izolujte, **teprve potom** se k němu připojujte přes adb
  (hlavička skriptu).
- Pravidla pro Suricatu: `rules/badbox.rules`.

## 6. Upozornění

- **Nejdřív jen čtení.** Dívejte se, než cokoli změníte (README oddíl 4).
- **Před zásahem zálohujte** (README 7.7); obrazy držte mimo box i mimo git.
- Nikdy nekopírujte offsety ani opravené knihovny mezi různými sestaveními (README 7.7).
- Do skriptů, issues ani hlášení nevkládejte tokeny, hesla ani klíče.
- Při veřejném hlášení **nezveřejňujte** identifikátory: uuid, MAC, IMEI, sériová čísla,
  veřejnou IP, název Wi-Fi. Detect skript vypisuje jen názvy klíčů, nikdy hodnotu uuid.
- Zasahujte jen do zařízení a sítí, které vlastníte (README oddíl 9).

## 7. Kam nahlásit

Jen kanály, které už jsou v tomto repozitáři (README oddíl 9, SOURCES.md):

- C2 domény a vzorky: abuse.ch ThreatFox, https://threatfox.abuse.ch, a abuse kontakt
  hostingu.
- Předinfikované streamovací boxy (USA): FBI IC3, https://www.ic3.gov/psa/2025/psa250605
- Pozadí: zpráva HUMAN Satori, viz SOURCES.md.
