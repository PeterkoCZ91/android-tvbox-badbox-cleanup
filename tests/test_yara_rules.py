"""Tests for rules/badbox-loader.yar using synthetic byte blobs (no real malware).

Skipped when yara_x (pip install yara-x) is not available.
"""
import pathlib
import struct
import unittest

try:
    import yara_x
except ImportError:  # pragma: no cover
    yara_x = None

RULES = pathlib.Path(__file__).resolve().parent.parent / "rules" / "badbox-loader.yar"

PAYLOAD = "BADBOX_libandroid_runtime_dexData_payload"
INJECTED = "BADBOX_println_native_injected_call"
NEUTRALIZED = "BADBOX_println_native_NEUTRALIZED"

PAD = b"\x00" * 16
TAIL = bytes.fromhex("30 46 39 46 2a 46 53 46")


def elf_header(machine=40, ei_class=1):
    ident = b"\x7fELF" + bytes([ei_class, 1, 1]) + b"\x00" * 9
    return ident + struct.pack("<HHI", 3, machine, 1) + b"\x00" * 28


def blob(body, **kw):
    return elf_header(**kw) + PAD + body + PAD


PAYLOAD_BODY = (
    bytes.fromhex("4B 4A 57 25 1F 1C 1A 2F") + PAD
    + b"\x00dexData\x00" + PAD
    + b"_Z8CutecodePcPi\x00" + PAD
    + b"__android_log_buf_read\x00"
)
INJ_BODY = bytes.fromhex("82 46 20 46 9f f0 9c ec") + TAIL
NOP_BODY = bytes.fromhex("82 46 20 46 00 bf 00 bf") + TAIL
STOCK_BODY = bytes.fromhex("82 46 20 46 30 46 39 46 2a 46 53 46")


@unittest.skipUnless(yara_x is not None, "yara_x not installed")
class YaraRulesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = yara_x.compile(RULES.read_text())

    def hits(self, data):
        return {m.identifier for m in yara_x.Scanner(self.rules).scan(data).matching_rules}

    def test_rules_compile(self):
        self.assertIsNotNone(self.rules)

    def test_payload(self):
        self.assertEqual(self.hits(blob(PAYLOAD_BODY)), {PAYLOAD})

    def test_payload_needs_two_secondary_markers(self):
        body = (bytes.fromhex("4B 4A 57 25 1F 1C 1A 2F") + PAD + b"\x00dexData\x00"
                + PAD + b"_Z8CutecodePcPi\x00")
        self.assertEqual(self.hits(blob(body)), set())

    def test_injected_call(self):
        self.assertEqual(self.hits(blob(INJ_BODY)), {INJECTED})

    def test_neutralized(self):
        self.assertEqual(self.hits(blob(NOP_BODY)), {NEUTRALIZED})

    def test_original_and_repaired_combined(self):
        self.assertEqual(self.hits(blob(PAYLOAD_BODY + INJ_BODY)), {PAYLOAD, INJECTED})
        self.assertEqual(self.hits(blob(PAYLOAD_BODY + NOP_BODY)), {PAYLOAD, NEUTRALIZED})

    def test_stock_println_native_no_hit(self):
        self.assertEqual(self.hits(blob(STOCK_BODY)), set())

    def test_non_arm_elf_no_hit(self):
        for body in (PAYLOAD_BODY, INJ_BODY, NOP_BODY):
            self.assertEqual(self.hits(blob(body, machine=62, ei_class=2)), set())  # x86-64
            self.assertEqual(self.hits(blob(body, machine=3)), set())  # i386

    def test_non_elf_no_hit(self):
        self.assertEqual(self.hits(PAYLOAD_BODY + INJ_BODY + NOP_BODY), set())


if __name__ == "__main__":
    unittest.main()
