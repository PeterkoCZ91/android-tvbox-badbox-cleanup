#!/usr/bin/env python3
"""Tests for tools/find_badbox_trigger.py.

Run:  python3 -m unittest discover -s tests -v

The decoder tests need no binaries. The end-to-end tests run only when you point
BADBOX_LIB_DIR at a directory holding copies of the two verified infected builds of
libandroid_runtime.so, named by their SHA-256 (e.g. `<sha256>.so`). The libraries are
NOT part of this repository and must never be committed (see .gitignore).
"""

import hashlib
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))

import find_badbox_trigger as fbt  # noqa: E402

# Verified builds (A95X F3 Air II, Amlogic S905W2 / s4, Android 11 armeabi-v7a).
KNOWN_BUILDS = {
    # build 1 (an infected unit in the field)
    "fc60d539907e0e41bcb0ec9ddd3b09e93357f0807c61405d3ff17c0d7d2bd259": {
        "offset": 0x67ED4, "orig": "9ff02ced",
        "patched": "ef0839ec57b2e0fb87bbc7268b7f22157f67fa40c3a067205cbd736d3b9b1d44",
    },
    # build 2 (eng.lsh.20240307.144524; identical to the stock A95XW2_2022-05-16 image)
    "bb52d2278dcee4cb5a0ffc096ea5bdb6290a0c427b9760f402ba61c873ed6e21": {
        "offset": 0x67E24, "orig": "9ff09cec",
        "patched": "b452176e4d8bb42398d5538c7c65ea5fee959e956bd6030e5f838ecdbff1d83d",
    },
}
DEX_SHA256 = "422a6ec84ea74a33bd1f8ece32b7c3ddd554d82703d8a65045cd5309a9869516"


class DecoderTests(unittest.TestCase):
    def test_thumb_blx_build1(self):
        hw1, hw2 = struct.unpack("<HH", bytes.fromhex("9ff02ced"))
        self.assertEqual(fbt.decode_thumb_blx(hw1, hw2, 0x68ED4), 0x108930)

    def test_thumb_blx_build2(self):
        hw1, hw2 = struct.unpack("<HH", bytes.fromhex("9ff09cec"))
        self.assertEqual(fbt.decode_thumb_blx(hw1, hw2, 0x68E24), 0x108760)

    def test_thumb_blx_negative_offset(self):
        # BLX back to 0x1000 from 0x2000: imm = -0x1004
        imm = -0x1004 & 0x1FFFFFF
        s = (imm >> 24) & 1
        i1, i2 = (imm >> 23) & 1, (imm >> 22) & 1
        j1, j2 = (1 - i1) ^ s, (1 - i2) ^ s
        hw1 = 0xF000 | (s << 10) | ((imm >> 12) & 0x3FF)
        hw2 = 0xC000 | (j1 << 13) | (j2 << 11) | (((imm >> 2) & 0x3FF) << 1)
        self.assertEqual(fbt.decode_thumb_blx(hw1, hw2, 0x2000), 0x1000)

    def test_not_blx(self):
        self.assertIsNone(fbt.decode_thumb_blx(0xBF00, 0xBF00, 0x1000))  # nop; nop
        self.assertIsNone(fbt.decode_thumb_blx(0xF000, 0xF800, 0x1000))  # BL (Thumb), not BLX

    def test_plt_entry(self):
        # lld short PLT entry seen in build 1 at 0x108930 -> GOT slot 0x11c2ec
        words = (0xE28FC600, 0xE28CCA13, 0xE5BCF9B4)
        self.assertEqual(fbt.decode_plt_entry(words, 0x108930), 0x11C2EC)
        self.assertIsNone(fbt.decode_plt_entry((0xD4D4D4D4,) * 3, 0x108930))

    def test_not_elf(self):
        with self.assertRaises(fbt.ElfError):
            fbt.Elf32(b"not an elf at all")


@unittest.skipUnless(os.environ.get("BADBOX_LIB_DIR"), "set BADBOX_LIB_DIR to run end-to-end tests")
class RealLibraryTests(unittest.TestCase):
    def libs(self):
        d = os.environ["BADBOX_LIB_DIR"]
        found = {}
        for name in os.listdir(d):
            path = os.path.join(d, name)
            if not os.path.isfile(path):
                continue
            with open(path, "rb") as fh:
                h = hashlib.sha256(fh.read()).hexdigest()
            if h in KNOWN_BUILDS:
                found[h] = path
        if not found:
            self.skipTest("no known build in BADBOX_LIB_DIR")
        return found

    def test_known_builds(self):
        for sha, path in self.libs().items():
            exp = KNOWN_BUILDS[sha]
            with open(path, "rb") as fh:
                data = fh.read()
            res = fbt.analyse(data)
            self.assertTrue(res["infected"])
            self.assertEqual(res["dexdata"]["dex_sha256"], DEX_SHA256)
            self.assertEqual(len(res["sites"]), 1)
            self.assertEqual(res["sites"][0]["offset"], exp["offset"])
            self.assertEqual(res["sites"][0]["orig"], exp["orig"])
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "patched.so")
                self.assertEqual(fbt.main([path, "--write-patched", out]), 0)
                with open(out, "rb") as fh:
                    patched = fh.read()
            self.assertEqual(hashlib.sha256(patched).hexdigest(), exp["patched"])
            again = fbt.analyse(patched)
            self.assertEqual(again["sites"], [])
            self.assertEqual(again["patched_candidates"][0]["offset"], exp["offset"])


if __name__ == "__main__":
    unittest.main()
