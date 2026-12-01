# DNS blocklists for BADBOX / PEACHPIT C2 domains

`domains.txt` is the source of truth (domains from `IOC.md`, section Network). The other
files are generated from it by `python3 tools/gen-blocklists.py` (stdlib only,
deterministic; `--check` exits 1 if they are stale). `tests/test_gen_blocklists.py` fails
when a committed file differs from the generator output.

| File | Use |
|---|---|
| `adguard.txt` | AdGuard Home / AdGuard DNS: add as a custom filtering rule list (`||domain^` also covers subdomains) |
| `hosts.txt` | Pi-hole or any hosts-file consumer. Hosts files cannot wildcard, so subdomains such as `adc.flyermobi.com` are not covered; prefer a wildcard format where you can |
| `dnsmasq.conf` | `conf-file=/path/dnsmasq.conf` or drop into `/etc/dnsmasq.d/`. `address=/dom/` also matches subdomains; a second line answers AAAA with `::` |
| `unbound.conf` | `include: "/path/unbound.conf"` in `unbound.conf` (`always_null` answers 0.0.0.0 / `::` for the domain and subdomains) |
| `mikrotik.rsc` | RouterOS v7: `/import file-name=mikrotik.rsc`. Entries use `match-subdomain=yes` and the comment `badbox-cleanup`; re-importing first removes the old tagged entries |

Domains from the vendor OTA infrastructure (Abup/Adups, `tvboxgroup`) are deliberately
commented out in `domains.txt`: blocking them also breaks legitimate firmware updates.

## Limits (read before trusting a "green" result)

- **DoH / DoT bypass.** A client that resolves over HTTPS or TLS (or has a hardcoded
  resolver) never asks your DNS server. Block outbound 853 and known DoH endpoints, or
  redirect/deny UDP+TCP 53 to everything except your resolver.
- **Second DNS from DHCP.** If DHCP hands out a second resolver (often the ISP's or
  8.8.8.8), clients may use it and skip the sinkhole. Hand out only your own resolver and
  force port 53 from the box's VLAN to it.
- **IPs rotate.** This is a name-based block. The C2 addresses change, so also block the
  addresses you observe in your logs at the firewall, and keep the box off the WAN.
- **Blocking is not cleaning.** A sinkhole only stops the callbacks and gives you a log of
  who tried. The device stays infected (README sections 3 and 8). Watch the resolver log
  for queries to these names to find affected devices.

Network detection rules for Suricata are in `rules/badbox.rules`.
