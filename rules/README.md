# Suricata rules

`badbox.rules` targets Suricata 7 (tested with 7.0.8). SIDs are in the private
range 9000000+. Set `HOME_NET` / `EXTERNAL_NET` in your `suricata.yaml`.

| SID | Detects |
|---|---|
| 9000001 | HTTP POST to `cbphe.com` (or subdomain), `/terminal/client/{register,eventinfo,eventReport,apiInfo,plugreport}` |
| 9000002 | HTTP POST to `/terminal/client/...` on any host (broader, more false positives) |
| 9000010-16 | DNS query for a listed C2 domain or its subdomains |
| 9000030-36 | TLS SNI of a listed C2 domain or its subdomains |
| 9000050 | 5+ SYN to port 5555 from one internal host to internal hosts within 60 s |
| 9000051 | Internal SYN to port 5555 (inventory, once per 5 min per src/dst pair) |
| 9000052 | Inbound SYN from outside to port 5555 |

## Verify the syntax

Run from the repository root; the container needs no network access.

```sh
docker pull jasonish/suricata:7.0.8
docker run --rm --network none --entrypoint suricata \
  -v "$PWD/rules/badbox.rules:/r/badbox.rules:ro" \
  -v "$PWD/suricata.yaml:/c/suricata.yaml:ro" \
  jasonish/suricata:7.0.8 -T -c /c/suricata.yaml -S /r/badbox.rules
```

Expect `19 rules successfully loaded, 0 rules failed`. `suricata.yaml` can be
the stock one or a minimal file defining `HOME_NET`, `EXTERNAL_NET`,
`default-log-dir`, `classification-file` and a `fast`/`eve-log` output.

## Verify detection against a pcap

Replay your own (synthetic) capture offline and check which SIDs fire:

```sh
mkdir -p out
docker run --rm --network none --user "$(id -u):$(id -g)" --entrypoint suricata \
  -v "$PWD/rules/badbox.rules:/r/badbox.rules:ro" \
  -v "$PWD/suricata.yaml:/c/suricata.yaml:ro" \
  -v "$PWD/test.pcap:/c/test.pcap:ro" -v "$PWD/out:/out" \
  jasonish/suricata:7.0.8 -c /c/suricata.yaml -S /r/badbox.rules -k none -l /out -r /c/test.pcap
jq -r 'select(.event_type=="alert") | .alert.signature_id' out/eve.json
```

Build test captures with scapy (full TCP handshake for HTTP/TLS cases, a
negative control for each rule: other host/path, look-alike domain such as
`notcbphe.com`, fewer than 5 SYN, other port). Do not commit pcaps.
