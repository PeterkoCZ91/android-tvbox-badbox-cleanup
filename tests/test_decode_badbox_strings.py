#!/usr/bin/env python3
"""Tests for tools/decode_badbox_strings.py. No network, no malware sample needed.

Run:  python3 -m unittest discover -s tests -v
"""

import os
import sys
import tempfile
import unittest
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))

import decode_badbox_strings as d  # noqa: E402


class XorLayer(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(d.decode_xor("EgtPWFRd"), b"ab%123")
        self.assertEqual(d.decode_xor("Jj0sRF4="), b"UTF-8")

    def test_round_trip(self):
        for s in (b"", b"a", b"hello world, longer than the 15-byte key!"):
            self.assertEqual(d.decode_xor(d.encode_xor(s)), s)

    def test_unpadded_input(self):
        self.assertEqual(d.decode_xor("Jj0sRF4"), b"UTF-8")

    def test_aes_key_blob(self):
        self.assertEqual(
            d.decode_xor("RFBdW19cXUNAeipPXSNcQ1AsUVMqK0YzClxDXF9eQS0=").decode(), d.AES_KEY_HEX)


class AesUrlLayer(unittest.TestCase):
    def test_round_trip(self):
        u = "http://example.invalid/a/b?c=d"
        self.assertEqual(d.decode_aes_url(d.encode_aes_url(u)), u)

    def test_embedded_urls(self):
        urls = [d.decode_aes_url(d.decode_xor(b).decode()) for b in d.URL_BLOBS.values()]
        self.assertEqual(len(urls), 5)
        self.assertEqual(len(set(urls)), 5)
        for u in urls:
            self.assertTrue(d.defang(u).startswith("http://cbphe[.]com/terminal/client/"), u)

    def test_defang(self):
        self.assertEqual(d.defang("http://a.b.c/x.y"), "http://a[.]b[.]c/x.y")


class DesLayer(unittest.TestCase):
    def test_round_trip(self):
        t = '{"vcode":"1","x":"é"}'
        enc = d.encode_des_body(t)
        self.assertTrue(enc.startswith("data="))
        self.assertEqual(d.decode_des_body(urllib.parse.unquote_plus(enc[5:])), t)


class AuthcodeLayer(unittest.TestCase):
    def test_round_trip(self):
        for s in ("", "x", '{"ok":1,"list":[1,2,3]}'):
            self.assertEqual(d.authcode_decode(d.authcode_encode(s)), s if s else "")

    def test_tamper_rejected(self):
        enc = d.authcode_encode("hello")
        bad = enc[:-2] + ("AA" if not enc.endswith("AA") else "BB")
        self.assertEqual(d.authcode_decode(bad), "")


class SmaliScan(unittest.TestCase):
    def test_strings_command(self):
        smali = ('    const-string v0, "Jj0sRF4="\n    .line 5\n'
                 '    invoke-static {v0}, Lcom/jar/e/n;->a(Ljava/lang/String;)[B\n')
        with tempfile.TemporaryDirectory() as t:
            with open(os.path.join(t, "A.smali"), "w") as f:
                f.write(smali)
            import io
            import contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                d.cmd_strings(t)
        self.assertIn("UTF-8", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
