#!/usr/bin/env python3
"""Check that ioc/iocs.{json,csv} match tools/gen-iocs.py and cover IOC.md.

Run:  python3 -m unittest discover -s tests -v
"""

import importlib.util
import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "gen_iocs", os.path.join(HERE, "..", "tools", "gen-iocs.py"))
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)

IOC_MD = open(gen.SRC, encoding="utf-8").read()
with open(os.path.join(gen.OUTDIR, "iocs.json"), encoding="utf-8") as fh:
    DOC = json.load(fh)
VALUES = {(i["type"], i["value"]) for i in DOC["indicators"]}


class GenIocs(unittest.TestCase):
    def test_committed_files_match_generator(self):
        for name, text in gen.render(gen.build()).items():
            with open(os.path.join(gen.OUTDIR, name), encoding="utf-8") as fh:
                self.assertEqual(fh.read(), text, name + " is stale; run tools/gen-iocs.py")

    def test_schema(self):
        self.assertEqual(DOC["schema_version"], gen.SCHEMA_VERSION)
        self.assertNotRegex(json.dumps(DOC).lower(), r"generated_at|timestamp")
        for i in DOC["indicators"]:
            self.assertEqual(set(i), {"type", "value", "role", "confidence", "source"})
            self.assertIn(i["type"], gen.TYPES)
            self.assertIn(i["confidence"], gen.CONF)

    def test_every_sha256_in_ioc_md_present(self):
        found = set(re.findall(r"\b[0-9a-f]{64}\b", IOC_MD))
        found |= {m.replace(":", "").lower()
                  for m in re.findall(r"\b(?:[0-9A-F]{2}:){31}[0-9A-F]{2}\b", IOC_MD)}
        self.assertGreaterEqual(len(found), 5)
        for h in found:
            self.assertIn(("sha256", h), VALUES)

    def test_every_domain_in_ioc_md_present_and_plain(self):
        found = {m.replace("[.]", ".") for m in
                 re.findall(r"\b(?:[a-z0-9-]+(?:\[\.\]|\.))*[a-z0-9-]+\[\.\][a-z]{2,63}\b", IOC_MD)}
        self.assertGreaterEqual(len(found), 7)
        for d in found:
            self.assertIn(("domain", d), VALUES)
        for t, v in VALUES:
            if t == "file-path":   # string IOCs are defanged on purpose (e-mail look-alike)
                continue
            self.assertNotIn("[.]", v)

    def test_blocklist_domains_covered(self):
        with open(os.path.join(gen.ROOT, "blocklists", "domains.txt"), encoding="utf-8") as fh:
            doms = [l.split("#")[0].strip() for l in fh]
        for d in filter(None, doms):
            self.assertIn(("domain", d), VALUES)

    def test_c2_paths(self):
        for p in ("register", "eventinfo", "eventReport", "apiInfo", "plugreport"):
            self.assertIn(("url-path", "/terminal/client/" + p), VALUES)

    def test_deterministic(self):
        self.assertEqual(gen.render(gen.build()), gen.render(gen.build()))

    def test_check_flag(self):
        self.assertEqual(gen.main(["--check"]), 0)


if __name__ == "__main__":
    unittest.main()
