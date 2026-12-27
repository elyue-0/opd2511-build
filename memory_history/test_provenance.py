"""Read-only checks on the archived source evidence and in-memory mutations."""
from copy import deepcopy
import json
import unittest

from memory_history import provenance as p
from memory_history import report as h


class RawLog(unittest.TestCase):
    def test_one_row(self):
        # Minimal OPDUSB1 wire record with one known descriptor.
        import struct
        state = 14695981039346656037
        for byte in struct.pack("<I4Q", 7, 4096, 0, 1, 8):
            state = ((state ^ byte) * 1099511628211) & ((1 << 64) - 1)
        doc = dict(schema="OPDUSB1", count=1, descriptor_size=48, descriptor_version=1,
                   gop_interface="0x0", fnv64=f"{state:016x}", descriptors=[dict(
                       index=0, type=7, physical_start="0x1000", virtual_start="0x0", pages=1,
                       attributes="0x8", end_exclusive="0x2000")])
        log = ("(bootloader) OPDUSB1 H 0001 0030 00000001 0000000000000000\r\n"
               "(bootloader) OPD D0000:BwAAAAAQAAAAAAAAAAAAAAAAAAABAAAAAAAAAAgAAAAAAAAA\r\n"
               f"(bootloader) OPDUSB1 F {state:016X}\r\n").encode()
        self.assertEqual(p.check_log(log, doc, doc), 1)
        for bad in (log.replace(b"0030", b"0040"), log.replace(b"D0000", b"D0001"),
                    log.replace(b"BwA", b"AwA"), log[:-3], log+log):
            with self.assertRaises(ValueError):
                p.check_log(bad, doc, doc)


@unittest.skipUnless((h.RECORDS / p.B13).is_file() and h.archive.B8.is_dir() and h.archive.B28.is_dir(),
                     "historical OPD2511 inputs are absent")
class HistoricalEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy, cls.meta, cls.captures, cls.hashes = h.historical_inputs(h.WORKSPACE, h.RECORDS)
        pins = cls.policy["source_hashes"]
        cls.base = h.pinned([h.RECORDS / p.BASELINE], pins[p.BASELINE])
        cls.evidence = h.pinned([h.RECORDS / p.B13], pins["upload/reserved-evidence.json"])
        cls.summary = p.review()
        cls.tree, cls.properties = p.tree_inputs(h.WORKSPACE, h.RECORDS, cls.meta, cls.base)

    def test_sources(self):
        src = self.summary["origins"]
        self.assertEqual([v["folder_local"] for v in src.values()], [
            "2026-12-26T16:01:06.192576", "2026-12-26T16:27:23.481505",
            "2026-12-26T17:27:22.769130", "2026-12-26T17:39:58.300782"])
        self.assertEqual(sum(v["all_log_rows_checked"] for v in src.values()), 886)
        self.assertEqual(sum(v["rows_selected"] for v in src.values()), 443)
        self.assertTrue(all(v["embedded_utc"] is None for v in src.values()))
        self.assertEqual(self.summary["b13"]["captured_utc"], "2026-12-26T09:47:45.284553+00:00")
        self.assertEqual(self.summary["physical_handoff"], "HOLD")

    def test_phase_mutation(self):
        path = h.RECORDS / p.SOURCE["b11_pre"]["relative"]
        raw = path.with_name("query.log").read_bytes()
        doc = json.loads(path.read_bytes())
        self.assertEqual(doc["snapshots"]["PRE"], doc["snapshots"]["FINAL"])
        with self.assertRaises(ValueError):
            p.check_log(raw.replace(b"SNAP PRE", b"SNAP FINAL"), doc, self.captures["b11_pre"])

    def test_adjacent_reg_entries(self):
        self.assertEqual((self.tree["bytes"], self.tree["memory_node"], self.tree["reg_entries"],
                          self.tree["zero_length_entries"], self.tree["static_entries"]),
                         (1848568, "/memory", 20, 1, 48))
        left, right = self.tree["adjacent_reg_entries"]
        self.assertEqual((left["index"], right["index"]), (12, 11))
        self.assertEqual((left["bytes"], right["bytes"]), (5*h.GIB, 8*h.GIB))
        self.assertEqual(left["end_exclusive"], right["start"])
        self.assertEqual(left["end_exclusive"], hex(40*h.GIB))
        for origin in self.summary["origins"].values():
            row = origin["covering_type7_row"]
            self.assertEqual((row["start"], row["end_exclusive"]), ("0x8c0000000", "0xba0000000"))

    def test_unresolved(self):
        c = self.summary["constraints"]
        self.assertEqual(c["dt_properties_compared"], 135)
        self.assertEqual(c["by_constraint"], {"below_4gib": {"count": 11, "bytes": 411041792},
                                              "above_or_at_4gib": {"count": 2, "bytes": 100925440},
                                              "both": {"count": 1, "bytes": 4096}})
        self.assertEqual(c["size_request_bytes"], 511971328)
        self.assertEqual(c["possible_high_request_bytes"], 100929536)
        self.assertEqual(c["iommu_only"], ["/reserved-memory/fastrpc_far_region"])
        self.assertTrue(all(v["physical_base"] is None for v in c["requests"].values()))
        self.assertEqual(c["named_physical_addresses_confirmed"], 0)
        self.assertEqual(len(c["assignment_names"]), 5)

    def test_dynamic_mutations(self):
        for field, bad in (("size", b"\0"*8), ("reg", b""), ("alloc-ranges", b"\xff"*16)):
            props = deepcopy(self.properties)
            props["/reserved-memory/debug_kinfo_region"][field] = bad
            with self.subTest(field=field), self.assertRaises(ValueError):
                p.dynamic_requests(props, self.meta, self.base, self.evidence, self.policy)
        changed = deepcopy(self.evidence)
        changed["sources"]["live_dt"]["stdout"] = changed["sources"]["live_dt"]["stdout"].replace(
            " no-map HEX", " no-map MISSING", 1)
        with self.assertRaises(ValueError):
            p.dynamic_requests(self.properties, self.meta, self.base, changed, self.policy)

    def test_applied_exclusions(self):
        a = self.summary["applied_exclusions"]
        self.assertEqual((a["raw_iomem_reserved_rows"], a["merged_iomem_reserved_intervals"]), (24, 12))
        self.assertEqual(a["iomem_reserved_union_bytes"], 1192194048)
        self.assertEqual(a["augmented_exclusion_bytes"], 1412886528)
        self.assertEqual(a["lost_if_separating_reg_entries"],
                         {"aligned_starts_including_overlaps": 128, "maximum_nonoverlapping": 1})
        for item in a["changes_by_map"].values():
            self.assertEqual((item["further_excluded_bytes"], item["dropped_starts"]), (4194304, 0))
            self.assertEqual(item["further_excluded"], [{"start": "0xff400000", "end_exclusive": "0xff800000"}])
        changed = deepcopy(self.evidence)
        src = changed["sources"]["iomem_filtered"]
        src["stdout"] = src["stdout"].replace("ff7fffff : reserved", "ff6fffff : reserved", 1)
        with self.assertRaises(ValueError):
            p.exclusions(changed, self.policy, self.meta, self.captures)


if __name__ == "__main__":
    unittest.main()
