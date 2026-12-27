"""Positive and negative controls for aggregate layout measurements."""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import unittest

from . import dyld_pages as p


class Controls(unittest.TestCase):
    def test_record_at_end(self):
        self.assertEqual(p.chain(bytes(p.PAGE), p.PAGE-8, 0), [(p.PAGE-8, None, 0)])
        for start in (-8, 3, p.PAGE, p.EMPTY):
            with self.assertRaisesRegex(ValueError, "chain start"):
                p.chain(bytes(p.PAGE), start, 0)
        with self.assertRaisesRegex(ValueError, "chain start"):
            p.chain(bytes(p.UNIT), 0, 0)

    def test_crossings_and_skips(self):
        data = bytearray(p.PAGE)
        # Last complete word in one unit, first in the next, then skip a unit.
        struct.pack_into("<Q", data, 4088, 1 << 51)
        struct.pack_into("<Q", data, 4096, (1024 << 51) | (1 << 62) | 23)
        struct.pack_into("<Q", data, 12288, (3 << 62) | 2)
        self.assertEqual(p.chain(data, 4088, 24),
                         [(4088, None, 0), (4096, 23, 0), (12288, 2, 1)])

    def test_bad_next_and_bad_import(self):
        data = bytearray(p.PAGE)
        for word, reason in ((1 << 51, "next outside"), ((1 << 62) | 5, "bind row"),
                             ((3 << 62) | (1 << 24), "reserved bits"),
                             ((1 << 62) | (1 << 16), "bind row")):
            struct.pack_into("<Q", data, p.PAGE-8, word)
            with self.subTest(word=word), self.assertRaisesRegex(ValueError, reason):
                p.chain(data, p.PAGE-8, 5)

    def test_longest_chain_and_independent_page(self):
        full = struct.pack("<Q", 1 << 51)*(p.PAGE//8-1) + bytes(8)
        rows = p.chain(full, 0, 0)
        self.assertEqual([at for at, _, _ in rows], list(range(0, p.PAGE, 8)))
        self.assertEqual(p.chain(bytes(p.PAGE), 0, 0), [(0, None, 0)])


@unittest.skipUnless(sys.platform == "linux", "Linux reference tool formats")
class OutputControls(unittest.TestCase):
    def test_compare_record_details_and_empty_images(self):
        from .dyld_tools import match
        from .dyld_symbols import Import
        label = b"/proc/self/fd/9:\n"
        header = label + b"dyld information:\ncolumns\n"
        slot = b"__DATA __data 0x1008 0x4000000000000000 bind 0x0 lib _name (weak import)\n"
        refs = {0x1008: (b"__DATA", 1 << 62, Import(1, True, b"_name", 0))}
        match(label, {})
        match(header+slot, refs)
        for bad in (label, header, header+slot+slot, header+slot.replace(b"_name", b"_next"),
                    header+slot.replace(b" (weak import)", b""), header+slot.replace(b"bind", b"rebase"),
                    header+slot.replace(b"1008", b"1010"), header+slot.replace(b"4000", b"4001")):
            with self.assertRaises(ValueError):
                match(bad, refs)
        with self.assertRaises(ValueError):
            match(header+slot, {})

    def test_llvm_details(self):
        from .dyld_tools import metadata
        from .dyld_symbols import Import
        source = (b"  page_size = 0x4000\n  pointer_format = 12 (X)\n    page_start[0] = 8\n"
                  b"  weak_import = 1\n  name_offset = 1 (_name)\n")
        args = {b"__DATA": (0, (8,))}, [Import(1, True, b"_name", 0)]
        metadata(source, *args)
        for a, b in ((b"4000", b"1000"), (b"12", b"11"), (b"8", b"16"), (b"_name", b"_other"),
                     (b"weak_import = 1", b"weak_import = 0")):
            with self.assertRaises(ValueError):
                metadata(source.replace(a, b), *args)


@unittest.skipUnless(os.getenv("OPD_DESKTOP_MEDIA"), "requires recovery volume and pinned receipt")
class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = p.review(Path(os.environ["OPD_DESKTOP_MEDIA"]),
                              tools=os.getenv("OPD_DYLD_TOOLS") == "1")

    def test_all_slots(self):
        t = self.report["totals"]
        self.assertEqual([t[k] for k in ("files", "segments", "pages_16k", "pages_spanning_units",
                                         "occupied_units_4k", "edges_crossing_units", "edges_skipping_units")],
                         [57, 161, 182, 46, 287, 105, 0])
        self.assertEqual([t[k] for k in ("slots", "bind_slots", "rebase_slots", "referenced_rows",
                                         "unreferenced_rows", "repeated_rows", "weak_import_slots")],
                         [51425, 12559, 38866, 6635, 0, 293, 71])
        self.assertEqual(self.report["slot_layout_sha256"],
                         "4f1f43bafed9158454c606f42ac36ab449811ff5469ba4d074b3f00113a428fa")
        self.assertEqual(self.report["images_without_slots"], ["/usr/lib/swift/libswift_Builtin_float.dylib"])
        if os.getenv("OPD_DYLD_TOOLS") == "1":
            encoded = (json.dumps(self.report, indent=2, sort_keys=True)+"\n").encode()
            self.assertEqual(hashlib.sha256(encoded).hexdigest(),
                             "93d0aaa672d5e081f7ff83c6083910b70a35f17561114683da85e15b90fcd010")
        else:
            self.assertIsNone(self.report["references"])

    def test_init_and_interpreter(self):
        r = self.report
        keys = ("pages_16k", "edges_crossing_units", "bind_slots", "rebase_slots", "referenced_rows")
        self.assertEqual([r["launchd"][k] for k in keys], [3, 6, 960, 1487, 654])
        self.assertEqual([r["dyld"][k] for k in keys], [5, 8, 0, 2578, 0])
        self.assertEqual(r["launchd_selected_row_uses"],
                         {"__NSConcreteGlobalBlock": 181, "_mig_strncpy_zerofill": 2, "_strcmp": 1, "_strncmp": 1})
        self.assertEqual((r["pid1"], r["physical_handoff"]), ("HOLD", "HOLD"))
        self.assertTrue(all(v is None for v in r["runtime"].values()))


if __name__ == "__main__":
    unittest.main()
