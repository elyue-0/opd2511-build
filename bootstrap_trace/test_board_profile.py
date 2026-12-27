"""Static-only mutations of the logger and historical inputs. No pixels are emitted."""
from copy import deepcopy
import unittest

from board_entry_memory import check as mem
from bootstrap_trace import board_profile as board, verify
from physical import check as archive


@unittest.skipUnless((archive.B8/"bootenv.json").is_file() and (mem.PANEL/"SHA256SUMS").is_file()
                     and verify.START.is_file(), "local OPD2511 evidence required")
class BoardProfile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code, _ = verify.assemble()
        cls.boot, cls.third, _ = board.archived()

    def test_expected(self):
        record = board.check(self.code, self.boot, self.third)
        self.assertEqual(record["distinct_words"], 9216)
        self.assertEqual(record["pages_4k"], 108)
        self.assertEqual(record["center"], "0xfd6e99c0")
        self.assertEqual(record["last_word"], "0xfd82463c")

    def test_constructor_and_gate_mutations(self):
        # Comparisons must use all 64 bits, not just a matching low word.
        for off in (0x13c, 0x14c, 0x150, 0x154, 0x158, 0x15f, 0x160, 0x164,
                    0x16c, 0x170, 0x174, 0x17c, 0x180, 0x184, 0x188, 0x18c,
                    0x1e0, 0x1e7, 0x1e8, 0x1ec, 0x1f3, 0x1f4, 0x394, 0x3f4,
                    0x414, 0x418, 0x41c, 0x424, 0x434, 0x454):
            changed = bytearray(self.code)
            changed[off] ^= 0x80 if off % 4 == 3 else 1
            with self.subTest(byte=hex(off)), self.assertRaises(ValueError):
                board.check(changed, self.boot, self.third)

    def test_archives(self):
        for key in ("counter_hz", "mpidr"):
            third = deepcopy(self.third)
            third["readings"][key] = 62500000 if key == "counter_hz" else "0x80000001"
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "observer provenance"):
                board.check(self.code, self.boot, third)
        for key, value in (("framebuffer_base", "0xfc801000"), ("pixels_per_scanline", 13568),
                           ("pixel_format", 0), ("framebuffer_access_authorized", True)):
            boot = deepcopy(self.boot)
            boot["gop"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "GOP"):
                board.check(self.code, boot, self.third)
        boot = deepcopy(self.boot)
        boot["cpu"]["registers"]["MIDR_EL1"] = "0x513f0021"
        with self.assertRaisesRegex(ValueError, "B8"):
            board.check(self.code, boot, self.third)


if __name__ == "__main__":
    unittest.main()
