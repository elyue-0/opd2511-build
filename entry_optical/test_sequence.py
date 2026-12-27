"""Synthetic protocol and sequencing tests. All labels differ from the frozen board."""
from copy import deepcopy
from dataclasses import replace
from fractions import Fraction
import unittest

from entry_optical import sequence as seq
from entry_optical.calibration import describe
from entry_telemetry.test_decode import encode, surface

LABELS = (0xd1234567, 0xb1234567)
BASE = 0x82800000
TABLES = BASE + 0x4000 + 0x1b3000
QUAD = (0,0,384,0,384,384,0,384)
PROFILE = seq.Profile(*LABELS, dict(
    memory=dict(sha256="test-kernel", offsets={"__start": 0x549490}),
    logger=dict(code_sha256="test-log", offsets={"_bootstrap_pagetables":0x1b3000,
                                                "_opd_bootstrap_log":0x54b294}),
    layout=dict(boot_args_offset=0x1a20000, top_offset=0x1a24000)),
    ((BASE,0x99500000),), "test-only-pe","test-manifest")


def grid(phase, word=58, tables=TABLES):
    if phase == "yellow":
        return encode(LABELS[1],tables=tables)
    g = encode(LABELS[0],header=0xdf,hz=19_200_000,tables=0x76543210,trailer=6)
    for i,c in enumerate(f"{word:06b}"):
        for j,b in enumerate((int(c),1-int(c)),start=2*i+1):
            g[0][j] = g[15][j] = g[j][0] = g[j][15] = b
    for x,y in seq.CORNERS:
        g[y][x] = "orange"
    if phase == "transition":
        g[:8] = grid("yellow")[:8]
    return g


def raster(g, dark=0):
    pixels = surface(g, pitch=24,dark=dark)
    def read(x,y):
        i = (y*384+x)*3
        return pixels[i:i+3]
    return read


def observed(g, dark=0, profile=PROFILE):
    return seq.read_marker(384,384,raster(g,dark),QUAD,profile)


class Calibration(unittest.TestCase):
    def test_lifted_black_reference(self):
        measured = [(253,74,1)] * 25
        result = describe(measured,[(148,125,137),(254.5,255,254)], "orange")
        self.assertEqual(result["outside"],25)
        self.assertEqual([c["outside"] for c in result["relative_error_rgb"]],[0,25,25])
        self.assertEqual(describe(measured,[(0,)*3,(255,)*3],"orange")["outside"],0)


class Markers(unittest.TestCase):
    def test_complete_pair_and_partial_update(self):
        a,b = (observed(grid(k)) for k in ("orange","yellow"))
        self.assertEqual(a["edge_code"],58)
        self.assertEqual(a["first_return_daif"],0x280)
        self.assertEqual(b["fields"]["bootstrap_pagetables"],TABLES)
        self.assertEqual(observed(grid("transition")),{"marker":"transition"})
        self.assertEqual(observed(grid("orange",word=59))["first_return_daif"],0x2c0)

    def test_color_crc_trailer_and_identity(self):
        for phase in ("orange","yellow"):
            with self.subTest(phase=phase):
                g = grid(phase)
                for x,y in ((0,0),(7,9),(14,14),(15,2)):
                    changed = deepcopy(g)
                    bit = g[y][x]
                    changed[y][x] = 1-bit if type(bit) is int else 0
                    with self.assertRaises(ValueError):
                        observed(changed)
                with self.assertRaisesRegex(ValueError,"calibration"):
                    observed(g,dark=128)
                other = replace(PROFILE,orange=0xd7654321,yellow=0xb7654321)
                with self.assertRaisesRegex(ValueError,"candidate|label"):
                    observed(g,profile=other)

    def test_orientation_maps_pixel_centers_without_rotation_guess(self):
        read = raster(grid("orange"))
        for q, raw in (
            (QUAD,read),
            ((384,0,384,384,0,384,0,0),lambda i,j: read(j,383-i)),
            ((384,384,0,384,0,0,384,0),lambda i,j: read(383-i,383-j)),
            ((0,384,0,0,384,0,384,384),lambda i,j: read(383-j,i))):
            w,h,fn,corners = seq.oriented(384,384,raw,q)
            self.assertEqual((w,h,corners),(384,384,QUAD))
            self.assertEqual(seq.colors(w,h,fn,corners),"orange")
            self.assertEqual([fn(i,j) for i,j in ((0,0),(383,383),(58,160))],
                             [read(i,j) for i,j in ((0,0),(383,383),(58,160))])
        with self.assertRaises(ValueError):
            seq.oriented(384,384,read,(0,0,0,384,384,384,384,0))
        with self.assertRaises(ValueError):
            seq.colors(*seq.oriented(384,384,read,(384,0,384,384,0,384,0,0)))

    def test_linked_x25_and_board_exclusions(self):
        self.assertEqual(PROFILE.layout(TABLES)["inferred_window_pa"],hex(BASE))
        for invalid in (TABLES+4096, TABLES-0x200000, 0x481b7000, TABLES+0x10000000):
            with self.assertRaises(ValueError):
                PROFILE.layout(invalid)


class Timeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a,cls.b = (observed(grid(k)) for k in ("orange","yellow"))
        cls.mix = dict(marker="transition")

    def frames(self, n=0):
        return [seq.Exposure(i,i,str(i),r) for i,r in enumerate(
            [self.a]*13+[self.mix]*n+[self.b]*13)]

    def review(self, frames, tb=Fraction(1,30), profile=PROFILE):
        return seq.summarize(frames,tb,profile)

    def test_interval_only(self):
        for n in (0,1,2):
            obs = self.review(self.frames(n))
            self.assertTrue(obs["ordered_marker_samples"])
            self.assertFalse(obs["same_execution_verified"] or obs["boot_demonstrated"])
            self.assertEqual(obs["transitional_frames"],n)
            self.assertEqual(obs["physical_handoff"],"HOLD")
            self.assertFalse(obs["linked_layout"]["allocation_observed"])

    def test_clock_and_sequence_refusals(self):
        frames = self.frames()
        for invalid in ([], frames[:13], frames[1:], frames[:-1], list(reversed(frames)),
                        frames[:2]+frames[3:], self.frames(3)):
            with self.assertRaises(ValueError):
                self.review(invalid)
        for tb in (Fraction(1,14),Fraction(1,60),0,0.0):
            with self.assertRaises(ValueError):
                self.review(frames,tb)
        for field in (dict(index=1), dict(pts=6), dict(pts=18), dict(reading=self.b),
                      dict(reading=self.a | dict(edge_code=59)), dict(reading=self.mix)):
            copy = frames[:]
            copy[7] = replace(copy[7],**field)
            with self.assertRaises(ValueError):
                self.review(copy)
        with self.assertRaisesRegex(ValueError,"repeated stills"):
            self.review([replace(f,raster_sha256=str(i%2)) for i,f in enumerate(frames)])
        with self.assertRaisesRegex(ValueError,"invalid reviewed pair"):
            self.review(frames,profile=replace(PROFILE,yellow=0xb7654321))


if __name__ == "__main__":
    unittest.main()
