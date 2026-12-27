"""Scalar-only controls and an optional, local recovery replay."""
from dataclasses import replace
import os
import unittest

from . import vm_pages as vm
from .vm_segments import SMALL, LARGE, Segment, span


class Geometry(unittest.TestCase):
    def setUp(self):
        self.rx = Segment("__TEXT", 0, LARGE, 0, LARGE, 5, 5)
        self.ro = Segment("__LINKEDIT", LARGE, LARGE, LARGE, 5000, 1, 1)

    def test_remainder(self):
        for page, delta in ((SMALL, 8192), (LARGE, 0)):
            self.assertEqual(span(self.ro, LARGE, LARGE+512, LARGE+5000, page), delta)

    def test_short_signed_extent(self):
        with self.assertRaisesRegex(ValueError, "RX extent"):
            span(self.rx, LARGE, LARGE-1, 2*LARGE, SMALL)

    def test_alignment(self):
        self.assertEqual(span(self.rx, SMALL, LARGE, 2*LARGE, SMALL), 0)
        with self.assertRaisesRegex(ValueError, "alignment"):
            span(self.rx, SMALL, LARGE, 2*LARGE, LARGE)
        with self.assertRaisesRegex(ValueError, "alignment"):
            span(self.rx, 1, LARGE, 2*LARGE, SMALL)

    def test_protections(self):
        for row in (replace(self.rx, maximum=7), replace(self.rx, initial=7, maximum=7),
                    replace(self.ro, initial=3, maximum=3)):
            with self.subTest(segment=row), self.assertRaises(ValueError):
                span(row, LARGE, LARGE+512, LARGE+5000, SMALL)

    def test_ranges(self):
        for row in (replace(self.rx, vm=1 << 64), replace(self.rx, memory=0),
                    replace(self.ro, size=5001), replace(self.ro, memory=SMALL)):
            with self.subTest(segment=row), self.assertRaises(ValueError):
                span(row, LARGE, LARGE+512, LARGE+5000, SMALL)

    def test_pagezero(self):
        zero = Segment("__PAGEZERO", 0, 1 << 32, 0, 0, 0, 0)
        self.assertEqual(span(zero, LARGE, LARGE, 2*LARGE, SMALL), 0)
        with self.assertRaisesRegex(ValueError, "page zero"):
            span(replace(zero, initial=1, maximum=1), LARGE, LARGE, 2*LARGE, SMALL)


@unittest.skipUnless(os.getenv("OPD_SOURCE_CHAIN"), "local XNU, recovery and four captures required")
class Private(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = vm.review()

    def test_counterexample(self):
        p = self.results["selectors"]
        self.assertEqual([r["rejects_shift_14"] for r in p["apple_4k_branch"]],
                         [True, True, False, False])
        for row in p["m1_4k"]:
            self.assertEqual((row["kernel_shift"], row["arm64_map_shift"]), (12, 12))
            self.assertFalse(row["rejects_shift_14"])
        if os.getenv("OPD_VM_RESTORED_XNU"):
            self.assertEqual(p["restored_source_with_m1_flags"], p["m1_4k"])

    def test_recovery(self):
        rows = self.results["recovery"]["first_subtype"]
        fields = ("initial_4k", "rx_4k", "linkedit_extra_4k")
        self.assertEqual([rows["/sbin/launchd"][k] for k in fields], [2, 128, 1])
        self.assertEqual([rows["/usr/lib/dyld"][k] for k in fields], [1, 196, 3])
        self.assertEqual(self.results["recovery"]["totals"]["segments"], 646)

    def test_four_runs(self):
        fileset = self.results["fileset"]
        self.assertEqual(len(fileset["runs"]), 4)
        self.assertEqual(sum(len(r["observed_mac_returns"]) for r in fileset["runs"].values()), 4)
        self.assertTrue(all(r["mem_size"] == vm.MEMORY[0] and r["last_el"] == 1
                            for r in fileset["runs"].values()))
        self.assertFalse(fileset["static"]["live_process_map_read"])
        self.assertFalse(self.results["boot_demonstrated"])


if __name__ == "__main__":
    unittest.main()
