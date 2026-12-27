"""Review synthetic per-stage returns against an independent snapshot stream."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from . import alias_probe as probe
from .test_transition import HISTORY


class Assembly(unittest.TestCase):
    def test_rebuild(self):
        with tempfile.TemporaryDirectory() as d:
            image = probe.build(Path(d))
        self.assertEqual(len(image), 6228)
        self.assertEqual(image[8:80], bytes(72))
        self.assertEqual(probe.digest(image), probe.PROGRAM)


@unittest.skipUnless((HISTORY.parent/"alias1").is_dir(), "requires archived TCG exception probes")
class Stages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = HISTORY.parent/"alias1"
        cls.image = (cls.data/"probe.bin").read_bytes()
        cls.info = probe.layout(HISTORY.parent, "strict-carry")
        cls.records = (cls.data/"strict-carry/records.bin").read_bytes()
        cls.stops = json.loads((cls.data/"strict-carry/stops.json").read_bytes())

    def test_all(self):
        report = probe.review(HISTORY.parent, self.data)
        self.assertEqual(sum(c["confirmed_returns"] for c in report["cases"].values()), 32)
        self.assertFalse(report["xnu_executed"])
        self.assertEqual(report["physical_handoff"], "HOLD")
        raw = (json.dumps(report, sort_keys=True, indent=2)+"\n").encode()
        self.assertEqual(probe.digest(raw), "d04e795cf74bfaeba144d6d6ab97e61dd2dff5cead589e917c48d673b466f6b6")

    def test_every_field_in_every_record(self):
        for stage in range(8):
            for i, key in enumerate(probe.NAMES):
                with self.subTest(stage=stage+1, field=key), self.assertRaisesRegex(ValueError, "guest record"):
                    bad = bytearray(self.records)
                    bad[128*stage+8*i] ^= 1
                    probe.assess(self.info, self.image, bad, self.stops)

    def test_independent_observer(self):
        for i, row in enumerate(self.stops):
            for key in row:
                with self.subTest(stage=i+1, field=key), self.assertRaisesRegex(ValueError, "independent"):
                    bad = deepcopy(self.stops)
                    bad[i][key] ^= 1
                    probe.assess(self.info, self.image, self.records, bad)
        duplicate = deepcopy(self.stops)
        duplicate[3] = duplicate[2]
        self.assertEqual(duplicate[3]["entry"], self.stops[3]["entry"])
        with self.assertRaisesRegex(ValueError, "independent"):
            probe.assess(self.info, self.image, self.records, duplicate)

    def test_layout_and_lengths(self):
        with self.assertRaisesRegex(ValueError, "case length"):
            probe.assess(self.info, self.image, self.records[:-1], self.stops)
        with self.assertRaisesRegex(ValueError, "case length"):
            probe.assess(self.info, self.image, self.records, self.stops[1:])
        with self.assertRaisesRegex(ValueError, "fixture layout"):
            probe.payload(self.info | {"low": self.info["pa"]}, self.image)
        with self.assertRaisesRegex(ValueError, "record area"):
            probe.payload(self.info | {"low": self.info["pa"]+probe.RECORD}, self.image)
        with self.assertRaisesRegex(ValueError, "probe digest"):
            probe.payload(self.info, self.image[:-4])
        other = probe.layout(HISTORY.parent, "ordinary-carry")
        with self.assertRaisesRegex(ValueError, "caller_top"):
            probe.assess(other, self.image, self.records, self.stops)
