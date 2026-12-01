#!/usr/bin/env python3
"""Log the DNS queries of ONE quarantined box from a MikroTik syslog stream.

RouterOS can send its log over UDP syslog. With `/system logging add topics=dns action=<remote>`
it emits lines such as

    dns query from 192.168.77.10: #1234 example.com. A     <- the quarantined box asked
    local query: #1235 example.com. A                      <- the ROUTER asked (not the box)

The second kind appears when the router resolves FQDN entries of an address-list (for example
a C2 blocklist) and has no client address. It is NOT evidence about the box. Only lines that
name the client are written, one per query:  HH:MM:SS domain TYPE

A query for a listed C2 domain (or a subdomain) also writes an ALERT line, at most once per
hour per domain. The script only writes files; received data is never executed.

    python3 tools/dns-quarantine-logger.py --client 192.168.77.10 --router 192.168.1.1 --out ./dns-log
"""

import argparse
import datetime
import os
import re
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DOMAINS = os.path.join(HERE, "..", "blocklists", "domains.txt")


def parse_query(line, client):
    """Return (domain, qtype) for a DNS query made by `client`, else None."""
    m = re.search(r"dns query from %s: #\d+ (\S+?)\.? (\w+)" % re.escape(client), line)
    return (m.group(1).lower(), m.group(2)) if m else None


def read_domains(path):
    out = set()
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            raw = raw.strip().lower()
            if raw and not raw.startswith("#"):
                out.add(raw)
    return out


def ioc_hit(domain, iocs):
    return any(domain == i or domain.endswith("." + i) for i in iocs)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--client", required=True, help="IP of the quarantined box")
    ap.add_argument("--router", required=True, help="IP the syslog arrives from (accept only this)")
    ap.add_argument("--port", type=int, default=5140)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--out", default="dns-log", help="output directory")
    ap.add_argument("--domains", default=DEFAULT_DOMAINS, help="C2 domain list, one per line")
    a = ap.parse_args(argv)

    iocs = read_domains(a.domains)
    os.makedirs(a.out, exist_ok=True)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((a.bind, a.port))
    last_alert = {}
    while True:
        data, addr = sock.recvfrom(4096)
        if addr[0] != a.router:
            continue
        q = parse_query(data.decode("utf-8", "replace"), a.client)
        if not q:
            continue
        dom, qtype = q
        now = datetime.datetime.now()
        with open(os.path.join(a.out, now.strftime("dns-%Y-%m-%d.log")), "a", encoding="utf-8") as fh:
            fh.write("%s %s %s\n" % (now.strftime("%H:%M:%S"), dom, qtype))
        if ioc_hit(dom, iocs) and time.time() - last_alert.get(dom, 0) >= 3600:
            last_alert[dom] = time.time()
            with open(os.path.join(a.out, "ALERT.log"), "a", encoding="utf-8") as fh:
                fh.write("%s C2 DNS query from the box: %s (%s)\n"
                         % (now.astimezone().isoformat(timespec="seconds"), dom, qtype))


if __name__ == "__main__":
    sys.exit(main())
