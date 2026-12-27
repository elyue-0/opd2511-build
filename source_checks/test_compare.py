"""Portable geometry tests plus opt-in, read-only replay on the private source cache."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from . import compare as c, mapping as m
from .compile import M1, APPLE, CI, build, digest, extract
from .macho import Image

ABI = dict(shift=12, l1=30, l2=21, l3=12, page=4096, entries=512,
           link=0xfffffff007004000, pool=34*4096, boot_tcr=0x80022a5192519)


class Geometry(unittest.TestCase):
    def test_boundaries(self):
        rows = m.controls(ABI)["assembly_geometry"]
        self.assertEqual(rows[1]["bytes"]-rows[0]["bytes"], 2 << 20)
        self.assertEqual((rows[1]["identity_l2"], rows[1]["kernel_l2"]), (16, 17))
        self.assertFalse(rows[2]["fits"])
        self.assertEqual(m.geometry(ABI, 0x108000000, 768 << 20)["pages"], 4)
        self.assertEqual(m.geometry(ABI, 0x886000000, 256 << 20)["pages"], 4)

    def test_denied_ranges(self):
        for base, size in ((0, 1 << 21), (1 << 39, 1 << 21), (1 << 30, 0),
                           (1 << 30, (1 << 21)-1), (0x886004000, 1 << 21)):
            with self.subTest(base=base, size=size), self.assertRaises(ValueError):
                m.geometry(ABI, base, size)

    def test_mixed_units(self):
        cases = m.controls(ABI)["debug_va_estimates"]
        self.assertFalse(cases[1]["source_reject"])
        self.assertTrue(cases[1]["units_corrected_reject"])
        self.assertFalse(cases[0]["units_corrected_reject"])

    def test_adrp_range_and_branch_alignment(self):
        self.assertEqual(c.adrp(0x1ffc, 0x2000, 0), 0xb0000000)
        self.assertEqual(c.adrp(0x2000, 0x1ffc, 0), 0xf0ffffe0)
        for fn, args in ((c.adrp, (0, 1 << 32, 0)), (c.branch, (0, 6)), (c.branch, (0, 1 << 27))):
            with self.assertRaises(ValueError):
                fn(*args)

    def test_translation(self):
        va, pa, root = ABI["link"]+16, 0x10010, 0x20000
        raw = bytes.fromhex("0c000000")
        path = [[hex(root+4096*i+((va >> s) & 511)*8), hex(d)]
                for i, (s, d) in enumerate(((30, 0x21003), (21, 0x22003), (12, 0x10403)))]
        row = dict(raw=raw.hex(), sha256=digest(raw),
                   pages=[dict(va=hex(va), pa=hex(pa), size=4, path=path)])
        args = [ABI, row, va, pa, root, root+0x10000, 12, 4]
        m.walk(*args)
        for i in range(3):
            for field in (0, 1):
                old = path[i][field]
                path[i][field] = hex(int(old, 16) ^ (8 if field == 0 else 4096))
                with self.assertRaises(ValueError):
                    m.walk(*args)
                path[i][field] = old
        for key, value in (("raw", "0e000000"), ("sha256", "0"*64)):
            with patch.dict(row, {key: value}), self.assertRaises(ValueError):
                m.walk(*args)
        path[2][1] = "0x10003"
        with self.assertRaises(ValueError):
            m.walk(*args)

    def test_per_section_projection(self):
        syms = {k: 0x1000 for a, group in m.GROUPS.items() for k in (a, *group)}
        anchors = {k: hex(0x2000+i*4096) for i, k in enumerate(m.GROUPS)}
        projected, _ = m.project(syms, anchors)
        self.assertEqual(projected["_page_size"], 0x4000)
        self.assertEqual(projected["_kernel_stack_size"], 0x3000)
        with self.assertRaises(ValueError):
            m.project(syms, anchors | {"_arm_init": "0x3000"})


@unittest.skipUnless(os.getenv("OPD_SOURCE_CHAIN"), "set OPD_SOURCE_CHAIN to the private chain directory")
class Private(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chain = Path(os.environ["OPD_SOURCE_CHAIN"]).resolve()
        cls.ordinary = cls.chain/"test-gsws3hdj"
        cls.pid1 = cls.chain/"test-6_b7wuta"
        with TemporaryDirectory() as d:
            cls.abi, cls.probe, cls.cold = build(M1, Path(d), True)
        cls.link = Image(c.sealed(CI/"mach.opd2511.standalone", c.LINKS["standalone"]), c.SYMBOLS)

    def test_source_lock(self):
        with TemporaryDirectory() as d, self.assertRaisesRegex(ValueError, "direct XNU source digest"):
            extract(APPLE, Path(d), True)

    def test_probe(self):
        for key in ("BA_BOOT_FLAGS", "PGSHIFT", "user_tcr", "BOOTSTRAP_TABLE_BYTES", "pool", "stack_shift"):
            with self.subTest(field=key), self.assertRaises(ValueError):
                c.inspect_object(self.abi | {key: self.abi[key]+1}, self.probe, self.cold, True)

    def test_assembly(self):
        code = self.cold.sections[c.TEXT]
        for offset in (0, 0x84, 0x118, 0x1b4, 0x234, 0x250):
            raw = bytearray(self.cold.raw)
            raw[code.offset+offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                c.inspect_object(self.abi, self.probe, Image(raw), True)

    def test_relocations(self):
        rel = self.cold.sections[c.TEXT].rel
        for i in range(11):
            raw = bytearray(self.cold.raw)
            raw[rel+8*i+7] ^= 1
            with self.assertRaisesRegex(ValueError, "external ARM64"):
                Image(raw).text_relocs()
        raw = bytearray(self.cold.raw)
        raw[rel:rel+4] = raw[rel+8:rel+12]
        with self.assertRaises(ValueError):
            Image(raw).text_relocs()

    def test_ordinary_symbols(self):
        for symbol, delta in (("_arm_init", 4), ("__start", 4), ("_bootstrap_pagetables", 4096)):
            syms = self.link.symbols
            with patch.dict(syms, {symbol: syms[symbol]+delta}), self.assertRaises(ValueError):
                c.compare_text(self.cold, self.link)
        for symbol in ("_page_shift_user32", "_PAGE_SHIFT_CONST", "_set_tcr"):
            syms = self.link.symbols
            with patch.dict(syms, {symbol: syms[symbol]+4}), self.assertRaises(ValueError):
                c.compare_c(self.abi, self.link)

    def test_unchanged_and_changed_words(self):
        section = self.link.sections[c.EXEC]
        raw = bytearray(self.link.raw)
        with patch.object(self.link, "raw", raw):
            for offset in (0, 0x10, 0x14, 0x114, 0x24c):
                pos = section.offset+self.link.symbols[c.FIRST]-section.addr+offset
                raw[pos] ^= 1
                with self.assertRaisesRegex(ValueError, "startup mismatch"):
                    c.compare_text(self.cold, self.link)
                raw[pos] ^= 1

    def test_zero_tail_and_descriptor(self):
        layout = m.geometry(self.abi, 0x108000000, 768 << 20)
        blob = bytearray((self.pid1/"bootstrap.bin").read_bytes())
        self.assertEqual(m.check_pool(self.abi, layout, 0x108ddb000, blob), 770)
        for off in (0, 32, 8192+64*8, -1):
            blob[off] ^= 1
            with self.assertRaises(ValueError):
                m.check_pool(self.abi, layout, 0x108ddb000, blob)
            blob[off] ^= 1

    def test_swapped_archive(self):
        with self.assertRaisesRegex(ValueError, "changed evidence"):
            m.archive(self.pid1, self.abi, self.link.symbols, 0)

    def test_full_source_and_archives(self):
        result = c.review(self.ordinary, self.pid1)
        self.assertEqual(result["armvirt"]["translations_checked"], 24)
        self.assertEqual(result["pid1_armvirt"]["translations_checked"], 32)
        self.assertEqual(result["standalone"]["cold"]["bytes"], 596)
        self.assertEqual(result["prelink_input"]["cold"]["relocations"], 11)
        self.assertFalse(result["pid1_proven"])


if __name__ == "__main__":
    unittest.main()
