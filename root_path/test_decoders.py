"""Saved-observation controls. Synthetic records never authorize a guest."""
from hashlib import sha256
import os
from pathlib import Path
import unittest

from . import decoders


def field(raw, delta):
    page = dict(va=hex(4096+delta), pa=hex(8192+delta), size=len(raw), path=[[1, 2]])
    return dict(pages=[page], raw=raw.hex(), sha256=sha256(raw).hexdigest())


class Occupancy(unittest.TestCase):
    def setUp(self):
        self.records = {"root.decompressors": field(bytes(32)+b"x"+bytes(71), 0)}

    def test_unobserved(self):
        row = decoders.slots(self.records, 4096)
        self.assertEqual(row["prefix_occupied"], [4])
        self.assertIsNone(row["type14_occupied"])

    def test_zero_and_occupied(self):
        for raw, occupied in ((bytes(8), False), (bytes(7)+b"x", True)):
            self.records[decoders.EXTRA] = field(raw, 112)
            row = decoders.slots(self.records, 4096)
            self.assertIs(row["type14_occupied"], occupied)
            self.assertFalse(row["type14_decode_proven"])

    def test_wrong_slot_or_alias(self):
        for key, val in (("va", hex(4096+104)), ("pa", hex(8192+104)), ("path", [[3, 4]]), ("size", 4)):
            extra = field(bytes(8), 112)
            extra["pages"][0][key] = val
            with self.assertRaisesRegex(ValueError, "supplementary"):
                decoders.slots(self.records | {decoders.EXTRA: extra}, 4096)

    def test_changed_observation(self):
        extra = field(bytes(8), 112)
        extra["raw"] = "ff"*8
        with self.assertRaisesRegex(ValueError, "supplementary"):
            decoders.slots(self.records | {decoders.EXTRA: extra}, 4096)

    @unittest.skipUnless(os.getenv("OPD_DESKTOP_MEDIA") and os.getenv("OPD_ROOT_PATH_CAPTURES"),
                         "pinned media and captures required")
    def test_archives(self):
        result = decoders.review(Path(os.environ["OPD_DESKTOP_MEDIA"]), Path(os.environ["OPD_ROOT_PATH_CAPTURES"]))
        runs = result["captures"].values()
        self.assertEqual(sum(item["translation_files"] for item in runs), 325)
        self.assertEqual(sum(item["page_spans"] for item in runs), 8889)
        self.assertEqual(result["app"]["executable_files_by_type"], {14: 30})
        self.assertEqual(result["guest_type14"], "UNOBSERVED")
        self.assertNotIn(14, result["guest"]["declared_types"])
        self.assertTrue(all(row["type14_occupied"] is None for r in runs for row in r["stages"].values()))


if __name__ == "__main__":
    unittest.main()
