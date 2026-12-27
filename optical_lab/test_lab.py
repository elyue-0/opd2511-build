"""Synthetic-only tests. No actual board recordings or historical decoders are loaded."""
from dataclasses import replace
from itertools import product
import unittest
import importlib.util

from . import reader, synthetic as sim


class Lab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tiles = sim.fixtures()
        cls.rails = {r: [sim.exact(t) for t in tiles] for r,tiles in cls.tiles.items()}

    def test_linked_records(self):
        for run in self.rails:
            for split in (True, False):
                result = reader.sequence(sim.timeline(self.rails[run], split=split))
                self.assertEqual(result["physical_handoff"], "HOLD")
                self.assertFalse(result["boot_demonstrated"] or result["stop_pc_verified"])
                self.assertEqual(result["split_exposures"], 9 if split else 0)
                a,b = result["records"]
                self.assertEqual((a["label"], b["label"]), ("f153594e", "f253594e"))
                self.assertEqual((a["run"], b["run"]), (run,run))
                self.assertEqual((a["cpu"], b["cpu"]), ("123456789a",)*2)
                self.assertEqual(a["clock"], 12345678)
                self.assertEqual((a["word"], b["word"]), ("fedcba9876543210", "0000002468ace000"))
                self.assertEqual((a["status"], b["status"]), (0x7f,0xff))
                self.assertEqual((a["stop_intent"], b["stop_intent"]), (False, True))
                self.assertEqual(a["crc32"], b["previous"])

    def test_2880_single_module_faults(self):
        count = 0
        for tiles in self.tiles.values():
            for tile in tiles:
                for y,x in product(range(12), repeat=2):
                    changed = [list(row) for row in tile]
                    changed[y][x] ^= 1
                    with self.assertRaises(ValueError):
                        sim.exact(changed)
                    count += 1
        self.assertEqual(count, 2880)

    def test_no_orientation_search(self):
        for tiles in self.tiles.values():
            for tile in tiles:
                rotated = tile
                for k in range(4):
                    if k:
                        with self.assertRaises(ValueError):
                            sim.exact(rotated)
                    with self.assertRaises(ValueError):
                        sim.exact(tuple(reversed(rotated)))
                    rotated = tuple(zip(*reversed(rotated)))

    def test_no_unconfirmed_mixed_samples(self):
        rails = self.rails[1]
        stream = sim.timeline(rails, split=True)
        def changed(k, **params):
            return stream[:k] + [replace(stream[k], **params)] + stream[k+1:]
        for seq in (stream[:-12], stream[13:], stream[12:], stream[1:5]+stream[6:],
                    sim.timeline(rails,repeats=9), changed(2,left=rails[1][0]),
                    changed(12,right=rails[2][1]), changed(12,left=self.rails[2][0][0]),
                    changed(12,right=self.rails[2][1][1]), changed(3,pts_us=0), changed(3,index=-1),
                    changed(40,pts_us=stream[39].pts_us+70000)):
            with self.assertRaises(ValueError):
                reader.sequence(seq)
        for left in rails:
            for right in rails:
                if left != right:
                    with self.assertRaises(ValueError):
                        reader.join(left[0], right[1])

    def test_no_session_splicing(self):
        a,b = self.rails[1], self.rails[2]
        with self.assertRaisesRegex(ValueError, "linkage"):
            reader.sequence(sim.timeline(a[:5] + b[5:]))
        with self.assertRaisesRegex(ValueError, "record CRC"):
            reader.sequence(sim.timeline(a[:1] + b[1:2] + a[2:]))
        with self.assertRaisesRegex(ValueError, "mixed rails"):
            reader.join(a[0][0], b[0][1])
        # The two runs share their first seven payload bytes. The full run hint must differ.
        self.assertEqual(reader.join(*a[0])[0], reader.join(*b[0])[0])
        with self.assertRaisesRegex(ValueError, "pair token linkage"):
            reader.sequence(sim.timeline(b[:1] + a[1:]))
        for i in range(10):
            for side in (0,1):
                self.assertNotEqual(a[i][side],b[i][side])

    def test_no_missing_or_dissenting_sample(self):
        obs = sim.samples(self.tiles[1][0], sim.MODELS[0], 0)
        for side in range(2):
            for value in (float("nan"), -1, 256, 127, 230, 24):
                points = [row[:] for row in obs[side]]
                if points[14][3] == value:
                    continue
                points[14][3] = value
                with self.assertRaises(ValueError):
                    reader.quantize(points,side)
            short = [row[:] for row in obs[side]]
            short[35].pop()
            with self.assertRaises(ValueError):
                reader.quantize(short,side)

    def test_horizontal_tears(self):
        for tiles in self.tiles.values():
            for a,b in zip(tiles,tiles[1:]):
                for boundary in range(1,12):
                    blend = a[:boundary] + b[boundary:]
                    # Rows that happen to be identical carry no evidence of a change.
                    if blend != a and blend != b:
                        with self.assertRaises(ValueError):
                            sim.exact(blend)

    @unittest.skipUnless(importlib.util.find_spec("av"), "optional PyAV")
    def test_in_memory_hevc(self):
        from .codec import experiment
        for run in (1,2):
            for quality in (28,36):
                result = experiment(self.tiles[run], quality)
                self.assertEqual(result["decoded"], 120)
                self.assertEqual(result["result"]["records"][1]["run"], run)
                self.assertFalse(result["real_capture_used"] or result["result"]["boot_demonstrated"])

    def test_synthetic_motion_and_extremes(self):
        for model in sim.MODELS:
            for run in self.tiles.values():
                outcome = sim.evaluate(run,model)
                self.assertEqual(outcome["undetected_corruptions"], 0)
                if model.name in ("collapsed contrast", "half-cell displacement"):
                    self.assertFalse(outcome["complete"])
                    self.assertEqual(outcome["read"], 0)
                elif model.name == "strong defocus":
                    # Count decisions without assuming every blurred scene is readable.
                    self.assertEqual(outcome["samples"], 120)
                else:
                    self.assertTrue(outcome["complete"], outcome)


if __name__ == "__main__":
    unittest.main()
