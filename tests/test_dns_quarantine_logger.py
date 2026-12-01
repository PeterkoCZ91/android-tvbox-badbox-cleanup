#!/usr/bin/env python3
"""Check the client filter of tools/dns-quarantine-logger.py.

Run:  python3 -m unittest discover -s tests -v
"""

import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "dns_logger", os.path.join(HERE, "..", "tools", "dns-quarantine-logger.py"))
dl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dl)

CLIENT = "192.168.77.10"


class ParseQuery(unittest.TestCase):
    def test_client_query_is_parsed(self):
        line = "dns query from 192.168.77.10: #661154 Connectivitycheck.gstatic.com. A"
        self.assertEqual(dl.parse_query(line, CLIENT), ("connectivitycheck.gstatic.com", "A"))

    def test_router_local_query_is_ignored(self):
        # The router resolving an address-list FQDN carries no client address.
        self.assertIsNone(dl.parse_query("local query: #661153 c2.example. A", CLIENT))

    def test_other_client_is_ignored(self):
        self.assertIsNone(dl.parse_query("dns query from 192.168.77.100: #1 a.example. A", CLIENT))

    def test_client_ip_is_not_a_prefix_match(self):
        self.assertIsNone(dl.parse_query("dns query from 192.168.77.101: #1 a.example. A", "192.168.77.10"))


class IocHit(unittest.TestCase):
    def test_exact_and_subdomain(self):
        iocs = {"cbphe.com"}
        self.assertTrue(dl.ioc_hit("cbphe.com", iocs))
        self.assertTrue(dl.ioc_hit("api.cbphe.com", iocs))
        self.assertFalse(dl.ioc_hit("notcbphe.com", iocs))

    def test_default_list_loads(self):
        self.assertIn("cbphe.com", dl.read_domains(dl.DEFAULT_DOMAINS))


if __name__ == "__main__":
    unittest.main()
