"""Unit arithmetic and optional replay of the archived numeric summaries."""
from collections import Counter
from copy import deepcopy
import random
import unittest

from memory_history import capacity as c


class UnitsAndIntervals(unittest.TestCase):
    def test_decimal_binary_and_linux_counts(self):
        self.assertEqual(c.amount(16*c.GB)["delta_from_16GiB_bytes"], -1179869184)
        self.assertEqual(c.amount(16*c.GIB)["GB"], "17.179869184")
        self.assertEqual(c.amount(15792500*c.KIB)["GiB"], "15.060901642")
        for n in (False, 10.0, -1):
            with self.assertRaises(ValueError):
                c.amount(n)

    def test_inclusive_end_and_duplicates(self):
        rows = c.iomem("10-1f : System RAM\n  11-11 : reserved\n  11-11 : reserved\n")
        self.assertEqual(rows["System RAM"], [(16, 32)])
        self.assertEqual(rows["reserved"], [(17, 18)]*2)
        with self.assertRaises(ValueError):
            c.iomem("10-0f : reserved")

    def test_touching_and_empty(self):
        rows = [(5, 10), (0, 5), (5, 5), (9, 9)]
        a = c.measure(rows)
        self.assertEqual((a["empty_rows"], a["union_bytes"], a["excess_bytes"]), (2, 10, 0))
        self.assertEqual(c.measure([])["bytes_at_depth"], {})

    def test_identical_partial_and_three_deep(self):
        a = c.measure([(2, 8), (2, 8), (5, 10)])
        self.assertEqual(a["union_bytes"], 8)
        self.assertEqual(a["bytes_at_depth"], {"1": 2, "2": 3, "3": 3})
        self.assertEqual(a["covered_twice_or_more_bytes"], 6)
        self.assertEqual(a["excess_bytes"], 9)
        self.assertEqual(a["identical_row_excess_bytes"], 6)
        self.assertEqual(a["other_overlap_excess_bytes"], 3)

    def test_sweep_matches_small_per_byte_reference(self):
        rng = random.Random(2511)
        for _ in range(150):
            rows = [tuple(sorted((rng.randrange(20), rng.randrange(20)))) for _ in range(rng.randrange(15))]
            counts = Counter(x for a, b in rows for x in range(a, b))
            a = c.measure(rows)
            self.assertEqual(a["bytes_at_depth"], {str(k): v for k, v in Counter(counts.values()).items()})
            self.assertEqual(a["union_bytes"], len(counts))
            self.assertEqual(a["excess_bytes"], sum(counts.values())-len(counts))
            self.assertEqual(a["excess_bytes"], a["identical_row_excess_bytes"]+a["other_overlap_excess_bytes"])

    def test_invalid_intervals_not_accepted(self):
        for row in ((False, 3), (-1, 2), (1, 0), (1, 1 << 65)):
            with self.assertRaises(ValueError):
                c.measure([row])


class GuestArithmetic(unittest.TestCase):
    def setUp(self):
        self.guest = dict(
            guest_ram_bytes=4*c.GIB, l2_blocks_each=384, _gDramSize=hex(4*c.GIB),
            reservation=dict(start="0x0", prefix=16384, initially_mapped=768*c.MIB,
                             size=768*c.MIB+16384),
            ram_fixture=dict(window=768*c.MIB, pa=hex(136*c.MIB), size=368*c.MIB, top=hex(504*c.MIB)),
            esp=dict(bytes=640*c.MIB, payload_bytes=504*c.MIB-16384, payload_offset=1294336))

    def test_distinct_host_and_guest_accounting(self):
        profile = c.geometry(self.guest)
        self.assertEqual(profile["reservation_bytes"], 805322752)
        self.assertEqual(profile["ramdisk_bytes"] + profile["before_ramdisk_bytes"], profile["payload_bytes"])
        self.assertEqual(profile["mapped_after_payload_bytes"], 264*c.MIB)
        self.assertEqual(profile["initially_mapped_bytes"], profile["prefix_bytes"]+
                         profile["payload_bytes"]+profile["mapped_after_payload_bytes"])
        self.assertNotEqual(profile["host_esp_bytes"], profile["reservation_bytes"])

    def test_missing_reservation_is_unknown(self):
        self.assertIsNone(c.geometry({"l2_blocks_each": 128}))
        bad = deepcopy(self.guest)
        del bad["reservation"]
        with self.assertRaises(ValueError):
            c.geometry(bad)

    def test_reject_mixed_units_double_counts_and_missing_prefix(self):
        for group, key, value in (
                ("reservation", "size", 768*c.MIB), ("reservation", "prefix", 16000),
                ("ram_fixture", "size", 368000000), ("ram_fixture", "top", hex(769*c.MIB)),
                ("esp", "payload_bytes", (504+368)*c.MIB-16384), ("esp", "bytes", 500*c.MIB),
                ("esp", "payload_offset", True)):
            data = deepcopy(self.guest)
            data[group][key] = value
            with self.subTest(group=group, key=key), self.assertRaises(ValueError):
                c.geometry(data)


@unittest.skipUnless((c.h.RECORDS/c.PHASE/"phase0-summary.json").is_file()
                     and (c.h.WORKSPACE/"build-ci/chain/test-6_b7wuta/result.json").is_file()
                     and (c.EVIDENCE/"physical-52054760086.json").is_file(), "archived numeric inputs unavailable")
class FrozenTables(unittest.TestCase):
    def test_capacity_replay(self):
        data = c.report()
        self.assertIsNone(data["installed_bytes"])
        self.assertFalse(data["allocation_authorized"])
        a = data["android"]
        self.assertIsNone(a["memavailable_bytes"])
        self.assertEqual(a["memtotal"]["bytes"], 16171520000)
        self.assertEqual(a["dt_exclusive_tail_bytes"], 2363392)
        self.assertEqual(a["tables"]["iomem_reserved"]["identical_row_excess_bytes"], 2363392)
        self.assertEqual(a["tables"]["active_static_reserved"]["other_overlap_excess_bytes"], 65536)
        self.assertEqual(a["reserve_intersection_bytes"], 292585472)
        self.assertEqual(a["residual_after_clipped_union"]["bytes"], 15423692800)
        self.assertEqual(a["historical_intersection"]["bytes"], 13322223616)
        self.assertEqual(a["coverage_across_snapshots"]["union_bytes"], 13345931264)
        vm = data["armvirt"]
        self.assertEqual((vm["unique_names"], vm["explicit_reservations"], vm["result_missing"],
                          vm["result_without_reservation"], vm["repeated_paths"]), (67, 45, 12, 10, 4))
        by_size = Counter()
        for row in vm["profiles"]:
            by_size[row["initially_mapped_bytes"] // c.MIB] += row["reports"]
        self.assertEqual(by_size, {256: 34, 512: 6, 768: 5})


if __name__ == "__main__":
    unittest.main()
