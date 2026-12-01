#!/usr/bin/env python3
"""Generate machine-readable IOC lists (ioc/iocs.json, ioc/iocs.csv) from IOC.md.

Domains, URL paths, SHA-256 values and their roles/confidence are PARSED from the
tables in IOC.md (domains are defanged there, plain in the output). Device-side
names (file paths, packages, preference keys) are fixed lists below, because the
prose cells in IOC.md are too free-form to parse safely; tests/test_gen_iocs.py
checks that every domain and hash in IOC.md is present in the JSON.

Stdlib only, deterministic (no timestamps).

Usage:
    python3 tools/gen-iocs.py            # write ioc/iocs.json and ioc/iocs.csv
    python3 tools/gen-iocs.py --check    # exit 1 if committed files are stale
"""

import csv
import io
import json
import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SRC = os.path.join(ROOT, "IOC.md")
OUTDIR = os.path.join(ROOT, "ioc")
SCHEMA_VERSION = 1
TYPES = ["domain", "url-path", "sha256", "file-path", "package", "prop", "other"]
CONF = ("verified", "public-intel", "assumption")

DEFANGED_RE = re.compile(r"\b((?:[a-z0-9-]+(?:\[\.\]|\.))+[a-z]{2,63})\b")
SHA_RE = re.compile(r"\b[0-9a-f]{64}\b")
COLON_SHA_RE = re.compile(r"\b(?:[0-9A-F]{2}:){31}[0-9A-F]{2}\b")


def section(text, title):
    """Return the lines of the markdown table under '## <title>'."""
    m = re.search(r"^## %s\s*$(.*?)(?=^## |\Z)" % re.escape(title), text, re.M | re.S)
    if not m:
        raise ValueError("IOC.md: section %r not found" % title)
    rows = []
    for line in m.group(1).splitlines():
        if line.startswith("|") and not re.match(r"^\|[\s|-]+\|$", line):
            cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
            rows.append(cells)
    return rows[1:]  # drop header


def level(cell):
    if "[V]" in cell:
        return "verified"
    if "[E]" in cell:
        return "public-intel"
    return "assumption"


def parse_network(text):
    items = []
    for cells in section(text, "Network"):
        if len(cells) < 3:
            continue
        ind, role, lvl = cells[0], cells[1], cells[2]
        conf = level(lvl)
        src = "IOC.md#Network"
        if ind.startswith("`http://"):
            m = re.search(r"`http://([a-z0-9.\[\]-]+)/([a-z/]+)/\{([^}]+)\}`", ind)
            if not m:
                raise ValueError("IOC.md: cannot parse URL row: %r" % ind)
            for name in m.group(3).split(","):
                items.append(("url-path", "/%s/%s" % (m.group(2), name.strip()),
                              "c2-path", conf, src))
            continue
        for d in DEFANGED_RE.findall(ind):
            if "[.]" not in d:
                continue
            items.append(("domain", d.replace("[.]", "."), "c2-domain", conf, src))
        for fp in COLON_SHA_RE.findall(ind):
            items.append(("sha256", fp.replace(":", "").lower(), "tls-cert-fingerprint",
                          conf, src))
    return items


def parse_hashes(text):
    items = []
    for cells in section(text, "Hashes (SHA-256)"):
        obj, value, lvl = cells[0], cells[1], cells[2]
        low = obj.lower()
        role = ("neutralised-library" if low.startswith("neutralised") else
                "infected-library" if low.startswith("infected") else
                "decrypted-payload" if low.startswith("decrypted") else "other-hash")
        for h in SHA_RE.findall(value):
            items.append(("sha256", h, role, level(lvl), "IOC.md#Hashes"))
    return items


V, E = "verified", "public-intel"
FIXED = [
    # Source: IOC.md "On the device" and "Classes and packages".
    ("file-path", "/system/lib/libandroid_runtime.so", "infected-library-location", V, "IOC.md#On the device"),
    ("file-path", "/data/system/Corejava/", "plugin-directory", V, "IOC.md#On the device"),
    ("file-path", "/data/local/tmp/.uuid", "payload-install-id", V, "IOC.md#On the device"),
    ("file-path", "/data/system/shared_prefs/open_preference.xml", "payload-state", V, "IOC.md#On the device"),
    ("file-path", "system@framework@xlogd[.]jar@classes[.]jar", "legacy-drop-path-string (defanged: [.] = .)", V, "IOC.md#On the device"),
    ("package", "com.jar.coreloader.CoreClassLoader", "in-memory-class-loader", V, "IOC.md#Classes and packages"),
    ("package", "com.jar.api.Native", "jni-bridge", V, "IOC.md#Classes and packages"),
    ("package", "com.jar.app.Main", "entry-point", V, "IOC.md#Classes and packages"),
    ("package", "com.log.sloth", "reporting-registration", V, "IOC.md#Classes and packages"),
    ("package", "com.jar", "second-stage-package", E, "IOC.md#Classes and packages"),
    ("package", "a.a.a.a", "second-stage-package", E, "IOC.md#Classes and packages"),
    ("package", "co.fm.ub", "second-stage-package", E, "IOC.md#Classes and packages"),
    ("package", "com.ohmy", "second-stage-package", E, "IOC.md#Classes and packages"),
    ("package", "com.asshow.asshow", "second-stage-package", E, "IOC.md#Classes and packages"),
    ("package", "com.debby", "second-stage-package", E, "IOC.md#Classes and packages"),
    ("package", "com.liberty.lib", "second-stage-package", E, "IOC.md#Classes and packages"),
    ("package", "com.unia.y", "second-stage-package", E, "IOC.md#Classes and packages"),
    # "prop" covers payload preference keys in open_preference.xml (no system props are IOCs).
    ("prop", "slothRegisterStatus", "payload-preference-key", V, "IOC.md#On the device"),
    ("prop", "slothLogReportStatus", "payload-preference-key", V, "IOC.md#On the device"),
    ("prop", "uuid", "payload-preference-key", V, "IOC.md#On the device"),
    ("prop", "registerstatus", "payload-preference-key", V, "IOC.md#On the device"),
    # Neutralised build 2 library: README section 7.8 (not an infection indicator).
    ("sha256", "b452176e4d8bb42398d5538c7c65ea5fee959e956bd6030e5f838ecdbff1d83d",
     "neutralised-library", V, "README.md#7.8"),
]


def build(text=None):
    if text is None:
        with open(SRC, encoding="utf-8") as fh:
            text = fh.read()
    items = parse_network(text) + parse_hashes(text) + FIXED
    seen = {}
    for t, v, role, conf, src in items:
        assert t in TYPES and conf in CONF, (t, conf)
        seen.setdefault((t, v), (t, v, role, conf, src))
    ordered = sorted(seen.values(), key=lambda i: (TYPES.index(i[0]), i[1]))
    return [dict(type=t, value=v, role=r, confidence=c, source=s) for t, v, r, c, s in ordered]


def render(items):
    doc = {
        "schema_version": SCHEMA_VERSION,
        "generated_by": "tools/gen-iocs.py from IOC.md",
        "note": "Defensive indicators only. A hash match means 'known build', not proof of "
                "cleanliness. 'prop' = payload preference key.",
        "indicators": items,
    }
    js = json.dumps(doc, indent=2, sort_keys=False, ensure_ascii=False) + "\n"
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["type", "value", "role", "confidence", "source"])
    for i in items:
        w.writerow([i["type"], i["value"], i["role"], i["confidence"], i["source"]])
    return {"iocs.json": js, "iocs.csv": buf.getvalue()}


def main(argv):
    out = render(build())
    if "--check" in argv:
        bad = []
        for name, text in out.items():
            p = os.path.join(OUTDIR, name)
            if not os.path.exists(p) or open(p, encoding="utf-8").read() != text:
                bad.append(name)
        if bad:
            print("stale: " + ", ".join(bad), file=sys.stderr)
            return 1
        return 0
    os.makedirs(OUTDIR, exist_ok=True)
    for name, text in out.items():
        with open(os.path.join(OUTDIR, name), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        print("wrote ioc/" + name)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
