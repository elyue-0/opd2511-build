"""Checks of the LAB1 synthetic rolling integration against independent limiting cases."""
import unittest
from itertools import product

from . import rolling as rs, synthetic as sim


class Rolling(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = sim.fixtures()

    def test_exposure_entirely_before_or_after_edge(self):
        for tiles in self.fixtures.values():
            for a,b in zip(tiles,tiles[1:]):
                for axis,sign in product(("x","y"),(-1,1)):
                    width, skew = 12*rs.MS, sign*4*rs.MS
                    margin = (width + abs(skew))//2
                    self.assertEqual(rs.sample(a,b,-margin,width,skew,axis),sim.exact(a))
                    self.assertEqual(rs.sample(a,b,margin,width,skew,axis),sim.exact(b))

    def test_mid_exposure_is_not_a_valid_payload(self):
        for tiles in self.fixtures.values():
            for a,b in zip(tiles,tiles[1:]):
                for axis in ("x","y"):
                    with self.assertRaisesRegex(ValueError,"ambiguous samples"):
                        rs.sample(a,b,0,rs.MS,0,axis)

    def test_global_shutter_phase_window(self):
        # At zero sweep and exact 400 ms cadence every boundary has identical
        # phase. An exposure is rejected if it straddles the edge with >35%
        # of both light states. Check the resulting +/-15% width analytically.
        for fps,width in product((30,60),(1,4,8,12)):
            period = rs.HZ//fps
            predicted = [p for p in range(rs.PHASES)
                         if 20*period*min(p,rs.PHASES-p) >= 3*width*rs.MS*rs.PHASES]
            for axis in ("x","y"):
                row = rs.profile(self.fixtures[1],fps,400,width,0,axis)
                self.assertEqual(row["phase_indices_read"],predicted)
                self.assertEqual(sum(row["first_rejections"].values()),rs.PHASES-len(predicted))

    def test_phase_drift_and_full_record_rejection(self):
        for tiles in self.fixtures.values():
            for axis,skew in product(("x","y"),(-4,4)):
                on = rs.profile(tiles,60,400,12,skew,axis)
                off = rs.profile(tiles,60,401,12,skew,axis)
                self.assertGreater(on["read"],off["read"])
                self.assertGreater(off["read"],0)
                for row in (on,off):
                    self.assertEqual(row["first_rejections"],{"ambiguous samples":rs.PHASES-row["read"]})


if __name__ == "__main__":
    unittest.main()
