"""Interval controls use synthetic forward distances only. No target bits are set."""
import os
import struct
import unittest

from .dyld_pages import LARGE, SMALL, measure, reference_region, run
from . import chain_census


def distances(*values):
    page = bytearray(LARGE)
    for slot, step in values:
        struct.pack_into("<H", page, slot+6, step << 3)
    return bytes(page)


class Boundaries(unittest.TestCase):
    def test_last_slot(self):
        page = measure(distances((0, 2047)), 0)
        self.assertEqual(page.offsets, (0, LARGE-8))
        self.assertEqual(page.edges, ((0, LARGE-8),))
        self.assertEqual(page.quarters, (0, 3))

    def test_out_of_page(self):
        for head, step in ((8, 2047), (LARGE-8, 1)):
            with self.subTest(head=head), self.assertRaisesRegex(ValueError, "outside"):
                measure(distances((head, step)), head)

    def test_late_start(self):
        page = measure(distances((6752, 816)), 6752)
        self.assertEqual(page.offsets, (6752, 13280))
        self.assertEqual(page.quarters, (1, 3))

    def test_start_or_partial_page(self):
        for start in (-8, 7, LARGE, 0x8000, 0xffff):
            with self.subTest(start=start), self.assertRaisesRegex(ValueError, "start"):
                measure(bytes(LARGE), start)
        with self.assertRaisesRegex(ValueError, "start"):
            measure(bytes(SMALL), 0)

    def test_full_page(self):
        offsets = [(i, 1) for i in range(0, LARGE-8, 8)]
        result = measure(distances(*offsets), 0)
        self.assertEqual(len(result.offsets), 2048)
        self.assertEqual(result.edges, ((4088, 4096), (8184, 8192), (12280, 12288)))

    def test_region_shape(self):
        self.assertFalse(reference_region(0, 1, 0))
        self.assertTrue(reference_region(0, 2, 0))
        self.assertTrue(reference_region(0x10, 1, 4))
        self.assertFalse(reference_region(0x10, 2, 5))


@unittest.skipUnless(os.getenv("OPD_SOURCE_CHAIN"), "pinned local archives and source caches required")
class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run()

    def test_startup_pair(self):
        pair = self.report["examples"]
        launchd, dyld = pair["/sbin/launchd"], pair["/usr/lib/dyld"]
        self.assertEqual([sum(len(p["crossings"]) for p in image) for image in (launchd, dyld)],
                         [6, 8])
        self.assertEqual(launchd[0]["crossings"], ((4080, 4096), (8176, 8192), (12272, 12296)))
        self.assertEqual(dyld[-1]["crossings"], ((192, 7224),))
        self.assertFalse(self.report["source"]["syscall_observed"])

    def test_adjacent(self):
        left, right = self.report["examples"]["/usr/lib/dyld"][1:3]
        self.assertEqual(left["segment"], "__AUTH_CONST")
        self.assertEqual(left["segment"], right["segment"])
        self.assertEqual(left["file_interval"], [0xc8000, 0xcc000])
        self.assertEqual(right["file_interval"], [0xcc000, 0xd0000])
        self.assertEqual(left["file_interval"][0]+left["last"]+8, right["file_interval"][0])
        self.assertEqual(right["first"], 0)

    def test_census(self):
        all_files = chain_census.run()
        self.assertEqual(self.report["volume"], all_files["volume"])
        self.assertEqual(all_files["profile"]["format_1"], 71)
        self.assertEqual(all_files["examples"]["late"][-2:], (6752, 13280))
        self.assertTrue(all_files["examples"]["empty"].endswith("/Foundation"))
        self.assertFalse(all_files["executed"])


if __name__ == "__main__":
    unittest.main()
