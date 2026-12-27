"""Host-only mutation tests. No virtual machine or target is launched here."""
import json
import os
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

from . import ramfb as fb

RUNS = {
    "run-04": "b565b93ff83da44d7f9e15a7ea7ae269022a51e6b58724d014c38184ccdc8d05",
    "run-02": "fc248f0ed654c633c58e076f8396d69fdb73dafeb322df641a89a997cc0a3ead",
    "run-03": "80cc676dd0296526b6c530e3eed9b412f254ef4cfeace225d78333b612f3bf63",
}


class Tables(unittest.TestCase):
    def setUp(self):
        self.va = 0xfffffff033600000
        self.pages = {fb.TOP+i*4096: bytearray(4096) for i in range(4)}
        self.l1, self.l2, self.l3 = [self.pages[fb.TOP+i*4096] for i in (1, 2, 3)]
        self.slot = (self.va >> 21 & 511)*8
        struct.pack_into("<Q", self.l1, (self.va >> 30 & 511)*8, fb.TOP+8192+3)
        struct.pack_into("<Q", self.l2, self.slot, fb.TOP+12288+3)
        for i in range(469):
            struct.pack_into("<Q", self.l3, 8*i, fb.FB+i*4096 | fb.FB_BITS)

    def scan(self, count):
        return fb.scan_tables(self.pages.__getitem__, fb.TOP, fb.TOP+4096, self.va, count)

    def test_exact_and_partial(self):
        self.assertEqual(self.scan(469)["mapped_pages"], 469)
        self.l3[8:] = bytes(4088)
        self.assertEqual(self.scan(1)["mapped_pages"], 1)
        self.l3[:8] = bytes(8)
        self.assertEqual(self.scan(0)["mapped_pages"], 0)

    def test_middle_and_last_page(self):
        for i in (0, 126, 468):
            for byte, mask in ((0, 1), (1, 4), (1, 16), (6, 32)):
                self.l3[8*i+byte] ^= mask
                with self.subTest(page=i, byte=byte), self.assertRaises(ValueError):
                    self.scan(469)
                self.l3[8*i+byte] ^= mask

    def test_duplicate_alias_and_block(self):
        struct.pack_into("<Q", self.l2, self.slot+8, fb.TOP+12288+3)
        with self.assertRaisesRegex(ValueError, "framebuffer coverage"):
            self.scan(469)
        struct.pack_into("<Q", self.l2, self.slot+8, (fb.FB & -(2 << 20)) | 0x401)
        with self.assertRaisesRegex(ValueError, "alias"):
            self.scan(469)

    def test_unexpected_lower_mapping(self):
        self.pages[fb.TOP][0] = 3
        with self.assertRaisesRegex(ValueError, "initial TTBR0"):
            self.scan(469)

    def test_out_of_window_pointer(self):
        struct.pack_into("<Q", self.l2, self.slot, fb.FB | 3)
        with self.assertRaisesRegex(ValueError, "out-of-window"):
            self.scan(469)

    def test_pixels(self):
        raw = bytearray(fb.PLANE)
        ppm = bytearray(fb.PPM+bytes(800*600*3))
        raw[0] = 255
        ppm[len(fb.PPM)+2] = 255
        fb.raster(raw, ppm)
        ppm[-1] = 1
        with self.assertRaisesRegex(ValueError, "RGB"):
            fb.raster(raw, ppm)


@unittest.skipUnless(os.getenv("OPD_RAMFB_RUNS"), "set OPD_RAMFB_RUNS to the private trace directory")
class Archived(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = Path(os.environ["OPD_RAMFB_RUNS"])
        cls.archive = Path(os.getenv("OPD_SOURCE_CHAIN", fb.HERE.parent/"chain"))/"test-gsws3hdj"
        cls.link, _ = fb.prepare(cls.archive)
        cls.folder = cls.runs/"run-02"
        receipt = json.loads(fb.sealed(cls.folder/"result.json", RUNS["run-02"]))
        cls.data = json.loads(fb.sealed(cls.folder/"trace.json", receipt["trace_sha256"]))

    def reject(self, stage, field, value):
        row = self.data[stage]
        self.assertIn(field, row)
        self.assertNotEqual(row[field], value)
        with self.subTest(stage=stage, field=field), patch.dict(row, {field: value}), self.assertRaises(ValueError):
            fb.observe(fb.Trace(self.folder, self.data), self.link, self.archive)

    def test_independent_runs(self):
        results = [fb.replay(self.runs/k, self.archive, h) for k, h in RUNS.items()]
        self.assertEqual(len({r["mapped_va"] for r in results} | {results[0]["archived"]["panic_va"]}), 4)
        for r in results:
            self.assertEqual(r["stage_count"], 39)
            self.assertEqual(r["mapped_pages"], 469)
            self.assertFalse(r["boot_demonstrated"])

    def test_transitions(self):
        self.reject("before_tcr", "sp", "0x887a24000")
        self.reject("after_ttbr1", "TTBR1_EL1", hex(fb.ROOT))
        self.reject("after_vbar", "VBAR", "0x88654e000")
        self.reject("before_sctlr", "SCTLR", "0xfc54793d")
        self.reject("before_isb", f"rsp.{fb.FB+fb.TILE:x}.32", "00"*32)
        self.reject("arm_init", "pc", self.data["before_return"]["pc"])
        self.reject("vm_ttbr1", "TTBR0_EL1", hex(fb.TOP))
        self.reject("vm_tcr", "TCR_EL1", hex(fb.BOOT))

    def test_mapping(self):
        self.reject("call_map", "x1", hex(fb.PLANE))
        self.reject("first_store", "x25", hex(fb.FB | fb.FB_BITS ^ 0x400))
        self.reject("one_page", f"ram.{fb.TOP+4096:x}.4096", self.data["one_page"][f"ram.{fb.TOP:x}.4096"])
        self.reject("map_return", "x0", "0xfffffff01b000000")
        self.reject("published", f"rsp.{self.link.symbols['_vinfo']+16:x}.8", "00"*8)

    def test_watchpoint(self):
        self.reject("pixel_watch", "watch", "T05thread:p01.01;watch:46d65380;")
        self.reject("pixel_watch", "x17", "0x46d65390")
        self.reject("pixel_after", "display", self.data["pixel_watch"]["display"])


if __name__ == "__main__":
    unittest.main()
