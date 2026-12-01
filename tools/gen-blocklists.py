#!/usr/bin/env python3
"""Generate DNS blocklist formats from blocklists/domains.txt (stdlib only, deterministic).

Usage:
    python3 tools/gen-blocklists.py            # write files into blocklists/
    python3 tools/gen-blocklists.py --check    # exit 1 if committed files are stale
"""

import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
BLDIR = os.path.join(ROOT, "blocklists")
SRC = os.path.join(BLDIR, "domains.txt")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

HEADER = "BADBOX blocklist, generated from blocklists/domains.txt by tools/gen-blocklists.py. Do not edit."


def read_domains(path=SRC):
    seen = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.split("#", 1)[0].strip().lower()
            if not line:
                continue
            if not DOMAIN_RE.match(line):
                raise ValueError("%s:%d: invalid domain %r" % (path, n, line))
            if line not in seen:
                seen.append(line)
    return sorted(seen)


def render(domains):
    domains = sorted(set(domains))
    c = "# " + HEADER + "\n"
    out = {}
    out["adguard.txt"] = "! " + HEADER + "\n" + "".join("||%s^\n" % d for d in domains)
    out["hosts.txt"] = (c + "# hosts files cannot wildcard: subdomains are NOT covered.\n"
                        + "".join("0.0.0.0 %s\n" % d for d in domains))
    out["dnsmasq.conf"] = c + "".join(
        "address=/%s/0.0.0.0/\naddress=/%s/::\n" % (d, d) for d in domains)
    out["unbound.conf"] = c + "server:\n" + "".join(
        '    local-zone: "%s." always_null\n' % d for d in domains)
    rsc = ["# " + HEADER,
           "# RouterOS v7. Removes earlier entries tagged badbox-cleanup, then re-adds them.",
           ':do { /ip dns static remove [find where comment="badbox-cleanup"] } on-error={}']
    for d in domains:
        rsc.append("/ip dns static add name=%s type=A address=0.0.0.0 match-subdomain=yes "
                   "comment=badbox-cleanup" % d)
        rsc.append("/ip dns static add name=%s type=AAAA address=:: match-subdomain=yes "
                   "comment=badbox-cleanup" % d)
    out["mikrotik.rsc"] = "\n".join(rsc) + "\n"
    return out


def main(argv):
    out = render(read_domains())
    if "--check" in argv:
        bad = []
        for name, text in out.items():
            p = os.path.join(BLDIR, name)
            if not os.path.exists(p) or open(p, encoding="utf-8").read() != text:
                bad.append(name)
        if bad:
            print("stale: " + ", ".join(bad), file=sys.stderr)
            return 1
        return 0
    for name, text in out.items():
        with open(os.path.join(BLDIR, name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        print("wrote blocklists/" + name)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
