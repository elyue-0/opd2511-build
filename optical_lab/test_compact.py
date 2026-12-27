"""Disjoint synthetic LAB2 summaries against the full LAB1 timeline rules."""
from itertools import product
from dataclasses import replace
import unittest
import importlib.util

from . import compact, reader, rolling, synthetic as sim


class Compact(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tiles = compact.fixtures()
        cls.long = sim.fixtures()
        cls.pairs = {r: [compact.exact(t) for t in tiles] for r,tiles in cls.tiles.items()}

    def test_summaries_disclose_missing_fields(self):
        for run,pairs in self.pairs.items():
            for split in (True, False):
                reply = compact.sequence(sim.timeline(pairs,split=split))
                a,b = reply["records"]
                self.assertEqual((a["run"],b["run"]),(run,run))
                self.assertEqual((a["label"],b["label"]),("SYN-C2","SYN-DA"))
                self.assertEqual((a["status"],b["status"]),(0x7f,0xff))
                self.assertFalse(a["stop_intent"])
                self.assertTrue(b["stop_intent"])
                self.assertEqual(a["previous"],0)
                self.assertEqual(reply["physical_handoff"],"HOLD")
                self.assertEqual(reply["split_exposures"],int(split))
                self.assertFalse(reply["boot_demonstrated"] or reply["same_execution_verified"])
                for key in ("clock","word","cpu","record_crc32"):
                    self.assertIn(key,reply["unavailable"])
                    self.assertNotIn(key,a)
                    self.assertNotIn(key,b)

    def test_version_separation(self):
        for session in self.long.values():
            for tile in session:
                with self.assertRaisesRegex(ValueError,"LAB2"):
                    compact.exact(tile)
            with self.assertRaisesRegex(ValueError,"LAB2"):
                compact.sequence(sim.timeline(list(map(sim.exact,session[:2]))))
        for session in self.tiles.values():
            for tile in session:
                with self.assertRaisesRegex(ValueError,"header"):
                    sim.exact(tile)
            with self.assertRaises(ValueError):
                reader.sequence(sim.timeline(list(map(compact.exact,session))))

    def test_all_single_module_faults(self):
        count = 0
        for session in self.tiles.values():
            for tile in session:
                for y,x in product(range(12),repeat=2):
                    changed = [list(row) for row in tile]
                    changed[y][x] ^= 1
                    with self.assertRaises(ValueError):
                        compact.exact(changed)
                    count += 1
        self.assertEqual(count,576)

    def test_no_splicing_no_shortcuts(self):
        a,b = self.pairs.values()
        seq = sim.timeline(a,split=True)
        wrong = replace(seq[12],right=b[1][1])
        for bad in (sim.timeline([a[0],b[1]]), sim.timeline([b[0],a[1]]),
                    sim.timeline(a,repeats=9),seq[:12],seq[13:],seq[:12]+seq[13:],
                    seq[:12]+[wrong]+seq[13:]):
            with self.assertRaises(ValueError):
                compact.sequence(bad)

    def test_same_photometry_thresholds(self):
        for session in self.tiles.values():
            for tile in session:
                for model in sim.MODELS:
                    pts = sim.samples(tile,model,0)
                    def pair():
                        return tuple(compact.decode(pts[s],s) for s in (0,1))
                    if model.name in ("collapsed contrast","half-cell displacement"):
                        with self.assertRaises(ValueError):
                            pair()
                    elif model.name != "strong defocus":
                        self.assertEqual(pair(),compact.exact(tile))

    @unittest.skipUnless(importlib.util.find_spec("av"), "optional PyAV")
    def test_joint_rolling_and_compression(self):
        from . import combined
        for run in (1,2):
            for offset in (0,15):
                result = combined.profile(self.tiles[run],True,400,offset)
                self.assertEqual(result["frames"],24)
                self.assertEqual(result["direct"]["complete"],offset == 15)
                for method in ("direct","hevc"):
                    row = result[method]
                    self.assertEqual(row["read"]+sum(row["rejected"].values()),24)
                    self.assertEqual(len(row["dispersion"]),row["rejected"].get("sample dispersion",0))
                    self.assertTrue(all(p["fraction"] > .30 for p in row["dispersion"]))
                    if row["dispersion"] or offset == 0:
                        self.assertFalse(row["complete"])

    def test_all_phases(self):
        rows = rolling.experiment(self.tiles,compact.profile)
        self.assertEqual(rows["sequences"],9600)
        self.assertEqual(rows["read"],7728)
        self.assertEqual(rows["undetected_accepted_changes"],0)
        self.assertFalse(rows["real_capture_used"] or rows["boot_demonstrated"])
        self.assertEqual(len(rows["profiles"]),192)
        for row in rows["profiles"]:
            self.assertEqual(row["read"]+sum(row["first_rejections"].values()),50)


if __name__ == "__main__":
    unittest.main()
