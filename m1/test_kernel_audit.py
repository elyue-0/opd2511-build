"""Synthetic parser fixtures only. They are neither kernels nor boot evidence."""
from pathlib import Path
from tempfile import TemporaryDirectory
import struct
import unittest
from kernel_audit import LINK, audit_kernel


def fixture(standalone=True):
    data = bytearray(0x4000)

    def put(at, fmt, *args):
        struct.pack_into("<" + fmt, data, at, *args)

    put(32, "II16s4Q4I", 0x19, 152, b"__TEXT", LINK, 4096, 0, 4096, 1, 1, 1, 0)
    put(104, "16s16sQQI", b"__thread_starts" if standalone else b"__const", b"__TEXT", LINK+1024, 12, 1024)
    put(184, "II16s4Q4I", 0x19, 72, b"__TEXT_EXEC", LINK+4096, 4096, 4096, 4096, 5, 5, 0, 0)
    put(256, "II16s4Q4I", 0x19, 72, b"__DATA", LINK+8192, 8192, 8192, 8192, 3, 3, 0, 0)
    put(328, "4I", 5, 288, 6, 68)
    put(600, "Q", LINK+4096)
    put(616, "6I", 0x32, 24, 2, 27 << 16, 27 << 16, 0)
    put(640, "6I", 2, 24, 0x3000, 3, 0x3100, 128)
    if not standalone:
        put(664, "4I", 0x80000034, 16, 0x3200, 28)
    put(0, "8I", 0xFEEDFACF, 0x100000C, 0x80000002, 2, 6 if standalone else 7,
        632 if standalone else 648, 1, 0)
    strings = b"\0__start\0_start_first_cpu\0_arm_init\0"
    put(0x3100, "128s", strings)
    for i, (name, offset) in enumerate([(b"__start", 4096), (b"_start_first_cpu", 4160), (b"_arm_init", 4352)]):
        put(0x3000+16*i, "IBBHQ", strings.index(name), 0xF, 2, 0, LINK+offset)
    put(4096, "I", 0x14000010)
    put(4176, "5I", 0xF2E00001, 0xF2C00001, 0xF2B00321, 0xF2800321, 0xD5182041)
    put(1024, "3I", 0, 8192, 0xFFFFFFFF)
    put(8192, "2Q", 2 << 51, (1 << 63) | 0x1000)
    return data


class TestAudit(unittest.TestCase):
    def audit(self, raw, standalone=True):
        with TemporaryDirectory() as d:
            p = Path(d)/"fixture"
            p.write_bytes(raw)
            return audit_kernel(p, require_standalone=standalone)

    def test_threaded(self):
        obj = self.audit(fixture())
        self.assertEqual(obj["threaded_starts"], {"heads": 1, "pointers": 2, "authenticated": 1, "stride": 4})
        self.assertEqual(obj["boot_tcr"], "0x80190019")
        self.assertFalse(obj["boot_demonstrated"])

    def test_collection_input_is_not_standalone(self):
        self.assertEqual(self.audit(fixture(False), False)["standalone_fixups"], "HOLD")
        with self.assertRaisesRegex(ValueError, "standalone"):
            self.audit(fixture(False))

    def test_overlapping_chains(self):
        raw = fixture()
        struct.pack_into("<2Q", raw, 8192, 0, 0)
        struct.pack_into("<I", raw, 1032, 8196)
        with self.assertRaisesRegex(ValueError, "overlapping"):
            self.audit(raw)

    def test_missing_fixups(self):
        raw = fixture(False)
        struct.pack_into("<II", raw, 16, 6, 632)
        with self.assertRaisesRegex(ValueError, "fixup"):
            self.audit(raw, False)

    def test_refusals(self):
        for label, at, typ, value in [
            ("cpu", 8, "I", 0), ("kind", 12, "I", 12), ("truncated commands", 20, "I", 0xFFFF),
            ("bad segment", 32+32, "Q", 0x2000), ("entry protection", 184+60, "I", 1),
            ("malformed flavor", 328+8, "I", 5), ("pc", 600, "Q", LINK+4100),
            ("branch", 4096, "I", 0x14000011), ("absent TCR", 4192, "I", 0),
            ("T0SZ", 4188, "I", 0xF2800001), ("16K TG0", 4188, "I", 0xF2900321), ("16K TG1", 4184, "I", 0xF2A80001),
            ("deployment", 616+12, "I", 17 << 16), ("bad symbol", 0x3000, "I", 0xFFF),
            ("undefined", 0x3004, "B", 1), ("fixup bounds", 1028, "I", 0x4000),
            ("thread bind", 8192, "Q", 1 << 62), ("duplicate thread", 1032, "I", 8192),
        ]:
            with self.subTest(label):
                raw = fixture()
                struct.pack_into("<"+typ, raw, at, value)
                with self.assertRaises(ValueError):
                    self.audit(raw)


if __name__ == "__main__":
    unittest.main()
