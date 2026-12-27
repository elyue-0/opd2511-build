"""Endpoint comparisons use in-memory controls. The optional real fixture is read-only."""
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from . import geometry
from . import slot_audit as slots

RECORDS = Path("/mnt/e/OPD2511-rescue")
EVIDENCE = Path("/mnt/e/OPD2511/evidence")
ORIGINAL = RECORDS / "gpt" / geometry.SNAPSHOT / slots.HISTORIC_AUDIT
AT = slots.instant("2026-12-27T21:30:00+08:00")
KEY = ("sde", 12, "boot_a")


class Comparison(unittest.TestCase):
    def setUp(self):
        step = timedelta(minutes=1)
        self.before = slots.Endpoint(AT-2*step, AT-step, "a", "_a", {KEY: 0x77 << 48}, {"part": "a"})
        self.after = replace(self.before, created=AT+step, verified=AT+2*step, manifest="b")

    def test_reference(self):
        a = slots.projection(0x77 << 48)
        b = slots.projection(0x7b << 48)
        self.assertEqual([a["active"], a["retry_count"], b["active"], b["retry_count"]],
                         [True, 6, False, 7])
        self.assertTrue(a["successful"] and b["successful"])
        self.assertFalse(a["unbootable"] or b["unbootable"])
        self.assertTrue(slots.projection(1 << 55)["unbootable"])
        for value in (True, -1, 1 << 64):
            with self.assertRaisesRegex(ValueError, "invalid attributes"):
                slots.projection(value)

    def test_match_observation_limit(self):
        report = slots.compare(self.before, self.after, AT)
        self.assertTrue(report["endpoints_equal"])
        self.assertFalse(report["absence_of_intermediate_writes_proven"])

    def test_each_change(self):
        attr = self.before.attributes[KEY]
        for modified in (replace(self.after, attributes={KEY: attr ^ (1 << 55)}),
                         replace(self.after, attributes={KEY: attr ^ 1}),
                         replace(self.after, pieces={"part": "b"}), replace(self.after, suffix="_b")):
            self.assertFalse(slots.compare(self.before, modified, AT)["endpoints_equal"])

    def test_ambiguous(self):
        for bad in (replace(self.after, created=AT), self.before,
                    replace(self.after, manifest="a"), replace(self.after, attributes={})):
            with self.assertRaises(ValueError):
                slots.compare(self.before, bad, AT)
        with self.assertRaisesRegex(ValueError, "timezone"):
            slots.instant("2026-12-27T21:30:00")

    def test_duplicate_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "test.json"
            p.write_bytes(b'{"status":"first", "status":"second"}')
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                slots.read_record(p)


@unittest.skipUnless(ORIGINAL.is_file(), "requires the pinned offline GPT snapshot")
class Archived(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        manifest, audit, _, aliases = geometry.load(RECORDS, EVIDENCE)
        cls.ref = manifest, audit, aliases

    def test_review(self):
        result = slots.review(RECORDS, EVIDENCE)
        self.assertIsNone(result["pair"])
        self.assertEqual(result["partition_entries"], 156)
        self.assertEqual(result["metadata_pieces"], 30)
        self.assertEqual([r["reused_previous_return"] for r in result["historical_android"]],
                         [False, True, False])
        self.assertFalse(result["boot_authorized"])

    def test_legacy_not_reusable(self):
        with self.assertRaisesRegex(ValueError, "reused snapshot"):
            slots.endpoint(ORIGINAL, *self.ref)
        with self.assertRaisesRegex(ValueError, "both audits"):
            slots.review(RECORDS, EVIDENCE, before_audit=ORIGINAL)

    def test_bad_copy(self):
        path = ORIGINAL.parent / "sde"
        disk = self.ref[0]["disks"]["sde"]
        head = slots.regular(path / "primary-header.bin", 4096)
        data = slots.regular(path / "primary-entries.bin", 16384)
        spec = deepcopy(disk["copies"]["primary"])
        last = disk["geometry"]["sectors"] - 1
        with self.assertRaisesRegex(ValueError, "CRC"):
            slots.check_copy(head, data[:-1] + bytes([data[-1] ^ 1]), spec, 1, last, {})
        spec["partitions"][11]["attributes"] ^= 1 << 55
        with self.assertRaisesRegex(ValueError, "attribute evidence"):
            slots.check_copy(head, data, spec, 1, last, {})

    def test_alias_only_and_rejections(self):
        manifest, audit, _ = deepcopy(self.ref)
        audit["original_manifest_sha256"] = "synthetic"

        def inspect():
            with patch.object(slots, "read_record", side_effect=[(audit, "control"), (manifest, "synthetic")]):
                return slots.endpoint(ORIGINAL, *self.ref)

        self.assertEqual(inspect().attributes[KEY], 0x77 << 48)
        manifest["disks"]["sde"]["errors"].append("unexplained")
        with self.assertRaisesRegex(ValueError, "acquisition failure"):
            inspect()
        audit["original_manifest_sha256"] = None
        with self.assertRaisesRegex(ValueError, "unverified"):
            inspect()

    def test_new_capture_schema(self):
        # Project the complete v2 schema in memory over the unmodified historical
        # metadata. No new receipt is exported and no device claim is made.
        manifest, audit, _ = deepcopy(self.ref)
        manifest["status"] = audit["original_status"] = "complete"
        audit["original_manifest_sha256"] = "synthetic"
        for disk in manifest["disks"].values():
            disk.update(status="verified", errors=[])
        with patch.object(slots, "read_record", side_effect=[(audit, "control"), (manifest, "synthetic")]):
            sample = slots.endpoint(ORIGINAL, *self.ref)
        self.assertEqual(sample.attributes[KEY], 0x77 << 48)
        self.assertEqual(len(sample.attributes), 156)


if __name__ == "__main__":
    unittest.main()
