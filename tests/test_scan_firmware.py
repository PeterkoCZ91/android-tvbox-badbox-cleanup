#!/usr/bin/env python3
"""Tests for tools/scan_firmware.py on SYNTHETIC ELF-like bytes (no real malware).

Run:  python3 -m unittest discover -s tests -v
"""

import contextlib
import io
import json
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))

import scan_firmware as sf  # noqa: E402


def make_dex(total):
    """Synthetic DEX-ish blob: valid magic, header_size 0x70, file_size == total."""
    h = bytearray(0x70)
    h[0:8] = b"dex\n035\0"
    struct.pack_into("<II", h, 32, total, 0x70)
    return bytes(h) + b"\x41" * (total - 0x70)


def build_elf(symbols, payload=b"", machine=40, with_neutral=False, filler=b""):
    """Tiny ELF32 LE with .data (holds payload), .dynsym, .dynstr, .shstrtab.

    symbols: list of (name, defined_in_data: bool). dexData points at the payload.
    """
    data_addr, data_off = 0x1000, 0x100
    body = payload + (sf.NEUTRAL_PATTERN if with_neutral else b"") + filler
    dynstr = b"\0"
    dynsym = struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0)
    for name, defined in symbols:
        no = len(dynstr)
        dynstr += name.encode() + b"\0"
        value = data_addr if (defined and name == "dexData") else (data_addr + 0x40 if defined else 0)
        size = len(payload) if name == "dexData" else 0
        dynsym += struct.pack("<IIIBBH", no, value, size, 0x11, 0, 1 if defined else 0)
    shstr = b"\0.data\0.dynsym\0.dynstr\0.shstrtab\0"
    n = {k: shstr.index(b"." + k.encode()) for k in ("data", "dynsym", "dynstr", "shstrtab")}
    off_dynsym = data_off + len(body)
    off_dynstr = off_dynsym + len(dynsym)
    off_shstr = off_dynstr + len(dynstr)
    shoff = (off_shstr + len(shstr) + 3) & ~3
    sh = lambda *f: struct.pack("<IIIIIIIIII", *f)  # noqa: E731
    sects = (sh(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
             + sh(n["data"], 1, 3, data_addr, data_off, len(body), 0, 0, 4, 0)
             + sh(n["dynsym"], 11, 2, 0, off_dynsym, len(dynsym), 3, 1, 4, 16)
             + sh(n["dynstr"], 3, 2, 0, off_dynstr, len(dynstr), 0, 0, 1, 0)
             + sh(n["shstrtab"], 3, 0, 0, off_shstr, len(shstr), 0, 0, 1, 0))
    ehdr = b"\x7fELF\x01\x01\x01" + b"\0" * 9 + struct.pack(
        "<HHIIIIIHHHHHH", 3, machine, 1, 0, 0, shoff, 0, 52, 32, 0, 40, 5, 4)
    out = bytearray(ehdr.ljust(data_off, b"\0"))
    out += body + dynsym + dynstr + shstr
    out = out.ljust(shoff, b"\0") + sects
    return bytes(out)


def infected_lib(tag=b"", logread=True):
    payload = bytes(b ^ 0x2F for b in make_dex(4096))
    syms = [("dexData", True)] + ([("__android_log_buf_read", True)] if logread else [])
    return build_elf(syms, payload=payload, filler=tag)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, rel, data):
        p = os.path.join(self.tmp.name, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = sf.main(list(args))
        return code, out.getvalue(), err.getvalue()


class ClassifyTests(unittest.TestCase):
    def test_infected_variant(self):
        v, _r, st = sf.classify(infected_lib())
        self.assertEqual(v, "INFECTED-VARIANT")
        self.assertTrue(st["xor_magic"] and st["dex_valid"] and st["dex_size_matches"])
        self.assertEqual(st["dexdata_section"], ".data")
        self.assertTrue(st["logread_defined"])

    def test_known_hash(self):
        lib = infected_lib(b"known")
        old = dict(sf.KNOWN)
        sf.KNOWN[sf.sha256(lib)] = ("INFECTED-KNOWN", "test")
        try:
            self.assertEqual(sf.classify(lib)[0], "INFECTED-KNOWN")
        finally:
            sf.KNOWN.clear()
            sf.KNOWN.update(old)

    def test_known_neutralised_hash(self):
        lib = infected_lib(b"neutral-known")
        old = dict(sf.KNOWN)
        sf.KNOWN[sf.sha256(lib)] = ("NEUTRALISED", "test")
        try:
            self.assertEqual(sf.classify(lib)[0], "NEUTRALISED")
        finally:
            sf.KNOWN.clear()
            sf.KNOWN.update(old)

    def test_neutralised_pattern(self):
        payload = bytes(b ^ 0x2F for b in make_dex(4096))
        lib = build_elf([("dexData", True)], payload=payload, with_neutral=True)
        self.assertEqual(sf.classify(lib)[0], "NEUTRALISED")

    def test_bad_dex_size_is_not_infected_struct(self):
        dex = bytearray(make_dex(4096))
        struct.pack_into("<I", dex, 32, 999999)  # file_size larger than the symbol
        payload = bytes(b ^ 0x2F for b in dex)
        v, _r, st = sf.classify(build_elf([("dexData", True)], payload=payload))
        self.assertFalse(st["dex_size_matches"])
        self.assertEqual(v, "INFECTED-VARIANT")  # symbol still suspicious, but flagged as non-validating
        self.assertIn("does not validate", _r)

    def test_missing_logread_noted(self):
        v, r, st = sf.classify(infected_lib(logread=False))
        self.assertEqual(v, "INFECTED-VARIANT")
        self.assertFalse(st["logread_defined"])
        self.assertIn("__android_log_buf_read", r)

    def test_clean_arm_lib(self):
        v, _r, _s = sf.classify(build_elf([("some_symbol", True)]))
        self.assertEqual(v, "NOT DETECTED")

    def test_x86_elf_negative(self):
        v, _r, _s = sf.classify(build_elf([("some_symbol", True)], machine=3))
        self.assertEqual(v, "NOT DETECTED")

    def test_random_file_is_unknown(self):
        self.assertEqual(sf.classify(os.urandom(4096))[0], "UNKNOWN")

    def test_wrong_key_payload_not_infected_struct(self):
        payload = bytes(b ^ 0x11 for b in make_dex(4096))
        v, _r, st = sf.classify(build_elf([("dexData", True)], payload=payload))
        self.assertFalse(st["xor_magic"])


class CliTests(Base):
    def test_file_infected_exit_and_line(self):
        p = self.write("lar.so", infected_lib())
        code, out, _ = self.cli(p)
        self.assertEqual(code, 11)
        self.assertIn("INFECTED-VARIANT", out.splitlines()[0])
        self.assertEqual(out.strip().splitlines()[-1], "VERDICT: INFECTED-VARIANT")

    def test_directory_recursion_worst_wins(self):
        self.write("a/system/lib/" + sf.LIB_NAME, build_elf([("x", True)]))
        self.write("b/system/lib/" + sf.LIB_NAME, infected_lib())
        self.write("b/system/lib/other.so", infected_lib(b"ignored"))
        code, out, _ = self.cli(self.tmp.name, "--json")
        j = json.loads(out)
        self.assertEqual(code, 11)
        self.assertEqual(len(j["results"]), 2)
        self.assertEqual(j["verdict"], "INFECTED-VARIANT")

    def test_json_clean(self):
        p = self.write("lar.so", build_elf([("x", True)]))
        code, out, _ = self.cli(p, "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["results"][0]["verdict"], "NOT DETECTED")

    def test_neutralised_exit_10(self):
        payload = bytes(b ^ 0x2F for b in make_dex(4096))
        p = self.write("lar.so", build_elf([("dexData", True)], payload=payload, with_neutral=True))
        self.assertEqual(self.cli(p)[0], 10)

    def test_empty_dir_and_missing_path_exit_3(self):
        self.assertEqual(self.cli(self.tmp.name)[0], 3)
        self.assertEqual(self.cli(os.path.join(self.tmp.name, "nope"))[0], 3)

    def test_random_file_exit_3(self):
        self.assertEqual(self.cli(self.write("r.so", os.urandom(2048)))[0], 3)

    def test_image_without_tools_reports_and_exits_3(self):
        img = bytearray(4096)
        img[:4] = sf.SPARSE_MAGIC
        p = self.write("system.img", bytes(img))
        orig = sf.shutil.which
        sf.shutil.which = lambda _n: None
        try:
            code, _out, err = self.cli(p)
        finally:
            sf.shutil.which = orig
        self.assertEqual(code, 3)
        self.assertIn("simg2img", err)

    def test_image_kind_detection(self):
        ext = bytearray(8192)
        ext[1080:1082] = b"\x53\xef"
        self.assertEqual(sf.image_kind(self.write("e.img", bytes(ext))), "ext4")
        sup = bytearray(8192)
        sup[4096:4100] = bytes.fromhex("67446c61")
        self.assertEqual(sf.image_kind(self.write("s.img", bytes(sup))), "super")


if __name__ == "__main__":
    unittest.main()
