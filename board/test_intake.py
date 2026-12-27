"""Replay real historical records and separately test synthetic optical values."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

import intake as i

LABEL = 0xd511abcd


class Intake(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        i.verify_sources()
        i.SCRATCH.mkdir(parents=True, exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=i.SCRATCH)
        cls.addClassCleanup(tmp.cleanup)
        cls.exe = i.compile_frame(Path(tmp.name))
        cls.profile = i.historical(cls.exe)
        b8 = i.load_json(i.WORKSPACE / "b8-admission-v1/evidence/bootenv.json")
        cls.raw = i.frame_record(b8)

    def setUp(self):
        # Local controls. These records never leave the test process.
        self.pre = dict(stage=1, mpidr=0x81000400, hz=19200000, daif=0x300, map_hash=1, tile_id=LABEL)
        self.post = dict(self.pre, stage=2, daif=0x3c0, map_hash=2)

    def check(self, record, source="operator-OPD2511", label=LABEL):
        return i.observation(self.profile, record, label, source)

    def test_gic_feature_and_ownership_are_distinct(self):
        b = self.profile["b8"]
        self.assertEqual((b["pfr0_gic"], b["descriptor_count"]), (3, 111))
        self.assertEqual(b["gicd_gicr_descriptor_intersections"], [0, 0])
        self.assertEqual(self.profile["physical_handoff"], "HOLD")

    def test_pre_ebs_display(self):
        info = self.profile["display"]
        self.assertEqual(info["b25_center"], [1648, 1152, 96, 96])
        self.assertEqual(info["row_bytes"], 13568)
        self.assertEqual(info["center_first"], "0xfd6e99c0")
        self.assertEqual(info["center_end_exclusive"], "0xfd824640")
        self.assertEqual(info["center_distinct_4k_pages"], 108)
        self.assertFalse(info["live_mapping_verified"])

    def test_pinned_c_policy_rejects_changed_frame_and_map(self):
        for offset, value in ((0, 0x40000000), (32, 13568), (40, 0), (48, 0),
                              (56, 0xfd6e99c0), (88, 1), (96, 7)):
            with self.subTest(offset=offset):
                raw = bytearray(self.raw)
                struct.pack_into("<Q", raw, offset, value)
                result = subprocess.run([str(self.exe)], input=raw, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 3)
                self.assertEqual(result.stdout, b"")

    def test_pre_only_preserves_unknown_post(self):
        info = self.check({"pre": self.pre})
        self.assertEqual(info["stages"], 1)
        self.assertEqual(info["boot_affinity_candidate"], "0x400")
        self.assertEqual(info["physical_ebs"], "NOT_INDEPENDENTLY_VERIFIED")

    def test_two_stages_preserve_hold_and_unknown_ownership(self):
        data = i.pair(self.pre, self.post, LABEL)
        info = self.check(data)
        self.assertEqual(info["stages"], 2)
        self.assertFalse(info["map_ownership_verified"])
        self.assertEqual(info["physical_handoff"], "HOLD")
        self.assertEqual(info["physical_ebs"], "NOT_INDEPENDENTLY_VERIFIED")
        for field in ("physical_handoff", "physical_ebs", "scope"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "provenance"):
                self.check(data | {field: "PASS"})

    def test_pre_does_not_imply_final_daif(self):
        for bits in range(16):
            value = bits << 6
            info = self.check({"pre": self.pre | {"daif": value}})
            self.assertEqual(info["pre_paint_daif"], value)
            self.assertIsNone(info["daif_at_exit_call"])
            self.assertIsNone(info["post_daif"])

    def test_post_irq_and_fiq_masks(self):
        record = i.pair(self.pre, self.post, LABEL)
        for bits in range(16):
            value = bits << 6
            data = record | {"post": self.post | {"daif": value}}
            if value & 0xc0 == 0xc0:
                info = self.check(data)
                self.assertEqual(info["pre_paint_daif"], 0x300)
                self.assertEqual(info["post_daif"], value)
                self.assertIsNone(info["daif_at_exit_call"])
            else:
                with self.subTest(daif=value), self.assertRaisesRegex(ValueError, "IRQ and FIQ"):
                    self.check(data)

    def test_daif_width_and_presence(self):
        record = i.pair(self.pre, self.post, LABEL)
        for key in ("pre", "post"):
            rec = record[key]
            for value in (-1, 0x3c1, 0x7c0, True, None):
                with self.subTest(stage=key, daif=value), self.assertRaises(ValueError):
                    self.check(record | {key: rec | {"daif": value}})
            with self.subTest(stage=key), self.assertRaisesRegex(ValueError, "optical fields"):
                self.check(record | {key: {k: v for k, v in rec.items() if k != "daif"}})

    def test_qemu_or_unknown_source_rejected(self):
        for origin in ("QEMU", None, "OPD2513", "reference"):
            with self.subTest(origin=origin), self.assertRaisesRegex(ValueError, "provenance"):
                self.check({"pre": self.pre}, source=origin)

    def test_cannot_inherit_tile_label_from_observation(self):
        for other in (None, 0, LABEL + 1):
            with self.subTest(label=other), self.assertRaisesRegex(ValueError, "label"):
                self.check({"pre": self.pre}, label=other)

    def test_nonphysical_labels_rejected_even_when_record_and_argument_match(self):
        for label in (0x4511abcd, 0x2511abcd, 0x1d511abcd, -1):
            pre = self.pre | {"tile_id": label}
            post = self.post | {"tile_id": label}
            for data in ({"pre": pre}, i.pair(pre, post, label)):
                with self.subTest(label=label, stages=len(data)), self.assertRaisesRegex(ValueError, "label"):
                    self.check(data, label=label)

    def test_pre_only_invalid_register_or_field(self):
        for field, value in (("stage", 2), ("mpidr", 0x512f0021), ("mpidr", 0x80000900),
                             ("mpidr", 0x180000400), ("map_hash", 0), ("map_hash", 1 << 64),
                             ("hz", 62500000), ("hz", 24000000), ("stage", True), ("hz", None)):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                self.check({"pre": self.pre | {field: value}})

    def test_cpu_drift_between_valid_stages(self):
        data = i.pair(self.pre, self.post, LABEL)
        self.post["mpidr"] = 0x81000300
        with self.assertRaisesRegex(ValueError, "drift"):
            self.check(data)
