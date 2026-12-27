"""Regression checks against the original ArmVirt captures. No image output."""
import json
from pathlib import Path
import sys
import unittest

from telemetry.decode import decode_ppm, pair, record
from telemetry.optical import photo, project, raster, read_frames, sample_grid

BOX = [352,252,448,252,448,348,352,348]


class Optical(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = json.loads((run/"review.json").read_bytes())["qemu"]
        cls.q = run/"Qemu"
        cls.a, cls.b = (cls.report[name] for name in ("pre","post"))
        cls.label = cls.a["tile_id"]

    def test_pre_and_post(self):
        for key in ("pre","post"):
            self.assertEqual(photo(self.q/(key+".png"), BOX), self.report[key])
            self.assertEqual(photo(self.q/(key+".ppm"), BOX), decode_ppm(self.q/(key+".ppm")))
        self.assertEqual(read_frames(self.a, self.b, self.label), self.report)
        self.assertEqual(read_frames(self.a, None, self.label), {"pre": self.a})

    def test_phase_and_identity(self):
        for bad in (self.a, dict(self.b, tile_id=self.label+1), dict(self.b, hz=self.b["hz"]+1),
                    dict(self.b, mpidr=self.b["mpidr"]+1)):
            with self.assertRaises(ValueError):
                pair(self.a, bad, self.label)
        for a, b, tag in ((self.b,None,self.label), (self.b,self.a,self.label),
                           (self.a,self.b,self.label+1)):
            with self.assertRaises(ValueError):
                read_frames(a,b,tag)

    def test_rotations_exposure_and_scale(self):
        # Synthetic sampling coordinates and deterministic exposure variation.
        # Input colors all come from actual guest tiles, never written back.
        for phase in ("pre","post"):
            _,_,src = raster(self.q/(phase+".ppm"))
            for size in (64,86,96,180):
                for rotation in range(4):
                    corners = [0,0,size,0,size,size,0,size]
                    quad = corners[rotation*2:]+corners[:rotation*2]
                    def read(x,y):
                        u,v = (x+.5)/size,(y+.5)/size
                        for _ in range(rotation):
                            u,v = v,1-u
                        rgb = src(352+int(u*96),252+int(v*96))
                        return [32+int(v*.70)+(x+3*y+7*c)%15 for c,v in enumerate(rgb)]
                    self.assertEqual(sample_grid(size,size,read,quad),self.report[phase])

    def test_perspective(self):
        # u,v -> (200u,200v)/(1+u/4), with known inverse.
        _,_,src = raster(self.q/"pre.png")
        def read(x,y):
            d = 200-(x+.5)/4
            return src(352+int((x+.5)*96/d),252+int((y+.5)*96/d))
        self.assertEqual(sample_grid(201,201,read,[0,0,160,0,160,160,0,200]), self.a)

    def test_reject_ambiguous_input(self):
        for corners in ([0,0,50,0,50,50,0,50], [0,0,90,0,0,90,90,90], [-1]+BOX[1:],
                        [float("nan")]+BOX[1:]):
            with self.assertRaises(ValueError):
                project(800,600,corners)
        with self.assertRaises(ValueError):
            sample_grid(800,600,lambda x,y:[100]*3,BOX)
        with self.assertRaises(ValueError):
            photo(self.q/"pre.png", BOX[2:]+BOX[:2])

    def test_every_single_module_change(self):
        # Every one of the 196 data/trailer changes and 60 surrounding cells
        # in each frame must cause a rejection, including an altered DAIF bit.
        for name,phase,other in (("pre","pre","post"),("post","post","pre")):
            _,_,src = raster(self.q/(name+".png"))
            grid = [[("origin" if x == y == 0 else phase) if x in (0,15) or y in (0,15)
                     else int(src(355+6*x,255+6*y)[0] > 128) for x in range(16)] for y in range(16)]
            self.assertEqual(record(grid), self.report[name])
            for y in range(16):
                for x in range(16):
                    old = grid[y][x]
                    grid[y][x] = other if isinstance(old,str) else 1-old
                    with self.assertRaises(ValueError):
                        record(grid)
                    grid[y][x] = old


if __name__ == "__main__":
    run = Path(sys.argv.pop(1))
    unittest.main()
