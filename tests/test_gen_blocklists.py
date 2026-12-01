#!/usr/bin/env python3
"""Check that committed blocklists match tools/gen-blocklists.py.

Run:  python3 -m unittest discover -s tests -v
"""

import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "gen_blocklists", os.path.join(HERE, "..", "tools", "gen-blocklists.py"))
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)


class GenBlocklists(unittest.TestCase):
    def test_committed_files_match_generator(self):
        for name, text in gen.render(gen.read_domains()).items():
            with open(os.path.join(gen.BLDIR, name), encoding="utf-8") as fh:
                self.assertEqual(fh.read(), text, name + " is stale; run tools/gen-blocklists.py")

    def test_deterministic_and_sorted(self):
        d = gen.read_domains()
        self.assertEqual(d, sorted(set(d)))
        self.assertEqual(gen.render(d), gen.render(list(reversed(d))))

    def test_expected_domains_present(self):
        d = gen.read_domains()
        for dom in ("cbphe.com", "cbpheback.com", "ycxrl.com", "dcylog.com",
                    "flyermobi.com", "peonyfast.com", "pro.qazwsxedc.xyz"):
            self.assertIn(dom, d)

    def test_rejects_invalid(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("not a domain\n")
        try:
            with self.assertRaises(ValueError):
                gen.read_domains(fh.name)
        finally:
            os.unlink(fh.name)


if __name__ == "__main__":
    unittest.main()
