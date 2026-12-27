"""Offline unit tests and an optional replay of the pinned historical files."""
import bisect
from hashlib import sha256
from pathlib import Path
import random
import tempfile
import unittest

from memory_history import report as h
from memory_history.report import BLOCK, WINDOW, EXTENT, GIB, PAGE


class Geometry(unittest.TestCase):
    def test_exact_fit_and_one_page_short(self):
        for size in WINDOW, EXTENT:
            with self.subTest(size=size):
                end = BLOCK + size
                single = h.counts([(BLOCK, end)], size)
                self.assertEqual(single["aligned_starts_including_overlaps"], 1)
                self.assertEqual(single["maximum_nonoverlapping"], 1)
                self.assertEqual(single["union_bytes"], size)
                for lo, hi in ((BLOCK, end-PAGE), (BLOCK+PAGE, end+PAGE)):
                    self.assertEqual(h.counts([(lo, hi)], size)["maximum_nonoverlapping"], 0)

    def test_no_firmware_row_join(self):
        half = WINDOW // 2
        one = [(BLOCK, BLOCK+WINDOW)]
        split = [(BLOCK, BLOCK+half), (BLOCK+half, BLOCK+WINDOW)]
        for a, b in ((one, split), (split, one), (split, split)):
            self.assertEqual(h.clip(a, b), split)
            self.assertEqual(h.counts(h.clip(a, b), WINDOW)["maximum_nonoverlapping"], 0)
        self.assertEqual(h.clip(one, []), [])
        self.assertEqual(h.clip([(PAGE, 2*PAGE)], [(2*PAGE, 3*PAGE)]), [])

    def test_persistent_descriptor_boundaries_across_maps(self):
        left = [(0, 3*PAGE), (3*PAGE, 6*PAGE)]
        right = [(PAGE, 5*PAGE), (5*PAGE, 7*PAGE)]
        expected = [(PAGE, 3*PAGE), (3*PAGE, 5*PAGE), (5*PAGE, 6*PAGE)]
        self.assertEqual(h.clip(left, right), expected)
        self.assertEqual(h.clip(right, left), expected)
        self.assertEqual(h.clip(expected, [(2*PAGE, 5*PAGE)]), [(2*PAGE, 3*PAGE), (3*PAGE, 5*PAGE)])

    def test_half_open_4gib_edge(self):
        edge = 4 * GIB
        ranges = [(edge-WINDOW, edge+EXTENT)]
        # An exact end at 4 GiB counts below it. A small suffix changes that classification.
        exact = h.counts(ranges, WINDOW)
        longer = h.counts(ranges, EXTENT)
        self.assertEqual((exact["entirely_below_4gib"], exact["crossing_4gib"], exact["at_or_above_4gib"]),
                         (1, 127, 1))
        self.assertEqual((longer["entirely_below_4gib"], longer["crossing_4gib"], longer["at_or_above_4gib"]),
                         (0, 128, 1))
        self.assertEqual((exact["maximum_nonoverlapping"], longer["maximum_nonoverlapping"]), (2, 1))
        self.assertEqual(longer["first_256mib_crosses_gib"], 127)

    def test_screening_and_limit(self):
        allowed = [(BLOCK, 2 * BLOCK)]
        default = (BLOCK, 2 * BLOCK, 7, 0, 0x100f)
        self.assertEqual(h.visible([default], allowed), allowed)
        self.assertEqual(h.visible([(*default[:3], BLOCK, 8)], allowed), allowed)
        for row in ((2, 0, 8), (7, 2*BLOCK, 8), (7, 0, 0), (7, 0, 0x2008),
                    (7, 0, 0x4008), (7, 0, 0x20008), (7, 0, (1 << 63) | 8)):
            self.assertEqual(h.visible([(*default[:2], *row)], allowed), [])
        cross = [(h.LIMIT-BLOCK, h.LIMIT+BLOCK)]
        self.assertEqual(h.visible([(*cross[0], 7, 0, 8)], cross), [(h.LIMIT-BLOCK, h.LIMIT)])

    def test_invalid_geometry(self):
        invalid = [[(1, PAGE)], [(0, PAGE)] * 2, [(0, 0)], [(False, PAGE)],
                   [(2*PAGE, 3*PAGE), (PAGE, 2*PAGE)], [(h.LIMIT, h.LIMIT + PAGE)]]
        for ranges in invalid:
            with self.subTest(ranges=ranges), self.assertRaises(ValueError):
                h.counts(ranges, WINDOW)
        with self.assertRaises(ValueError):
            h.counts([], PAGE)

    def test_independent_interval_scheduling(self):
        # Enumerate a finite grid, then solve maximum disjoint intervals by dynamic programming.
        rng = random.Random(2511)
        for _ in range(100):
            cuts = sorted(rng.sample(range(1, 2 * GIB // PAGE), 6))
            ranges = [(a*PAGE, b*PAGE) for a, b in zip(cuts[::2], cuts[1::2])]
            for size in WINDOW, EXTENT:
                grid = [p for p in range(0, 2 * GIB, BLOCK)
                        if any(a <= p and p+size <= b for a, b in ranges)]
                dp = [0]
                for i, p in enumerate(grid):
                    j = bisect.bisect_right(grid, p-size, hi=i)
                    dp.append(max(dp[-1], 1+dp[j]))
                actual = h.counts(ranges, size)
                self.assertEqual(actual["aligned_starts_including_overlaps"], len(grid))
                self.assertEqual(actual["maximum_nonoverlapping"], dp[-1])
                self.assertEqual(actual["union_bytes"], h.archive.extent(
                    h.archive.merge((p, p+size) for p in grid)))


class Evidence(unittest.TestCase):
    def test_file_authentication(self):
        with tempfile.TemporaryDirectory() as directory:
            data = b'{"fixture": 1}'
            path = Path(directory) / "fixture.json"
            path.write_bytes(data)
            pin = sha256(data).hexdigest()
            self.assertEqual(h.pinned([path], pin), {"fixture": 1})
            for paths in ([], [path.parent], [path, path]):
                with self.assertRaises(ValueError):
                    h.pinned(paths, pin)
            path.write_bytes(data + b" ")
            with self.assertRaises(ValueError):
                h.pinned([path], pin)

    @unittest.skipUnless((h.RECORDS / "efi-test").is_dir() and h.archive.B8.is_dir() and h.archive.B28.is_dir(),
                         "historical OPD2511 files are absent")
    def test_four_archived_maps(self):
        summary = h.review()
        self.assertEqual(summary["physical_handoff"], "HOLD")
        self.assertIs(summary["live_map_observed"], False)
        captures = summary["snapshots"]
        self.assertEqual(set(captures), {"bootenv", "usb_memmap", "b11_pre", "b12_pre"})
        self.assertEqual({n: r["bytes"] for n, r in captures.items()}, {
            "bootenv": 13322276864, "usb_memmap": 13345808384,
            "b11_pre": 13345710080, "b12_pre": 13345669120})
        common = summary["intersection"]
        self.assertEqual((len(common["intervals"]), common["bytes"], common["longest_below_4gib_bytes"]),
                         (9, 13322223616, 138407936))
        for row in [*captures.values(), common]:
            for name, count, disjoint in (("window_256mib", 5965, 48), ("window_with_prefix", 5964, 47)):
                s = row[name]
                self.assertEqual((s["aligned_starts_including_overlaps"], s["maximum_nonoverlapping"]),
                                 (count, disjoint))
                self.assertEqual(s["at_or_above_4gib"], count)
                self.assertEqual(sum(s["starts_by_gib"].values()), count)
                self.assertEqual(s["first_256mib_crosses_gib"], 1397)
        self.assertEqual(common["window_with_prefix"]["starts_per_interval"], [0]*6 + [204, 0, 5760])
        split = summary["intersection_without_joining_android_nodes"]["window_with_prefix"]
        self.assertEqual((split["aligned_starts_including_overlaps"], split["maximum_nonoverlapping"]),
                         (5836, 46))


if __name__ == "__main__":
    unittest.main()
