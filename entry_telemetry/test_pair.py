"""Synthetic same-tag and independent refusal checks. No real launch evidence."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from entry_telemetry import pair
from entry_telemetry.test_decode import BOARD, VM, encode, png, surface


def old(camera=False, *, word=58, mpidr=0x80000000, dark=0):
    label = 0xd1234567 if camera else 0x41234567
    g = encode(label, header=0xdf, tables=0x76543210, trailer=6, mpidr=mpidr,
               hz=19_200_000 if camera else 62_500_000)
    for i, c in enumerate(f"{word:06b}"):
        for k, value in enumerate((int(c), 1-int(c)), start=2*i+1):
            g[0][k] = g[k][0] = g[15][k] = g[k][15] = value
    g = [["orange" if cell == "yellow" else cell for cell in row] for row in g]
    if camera:
        return png(surface(g, pitch=24, dark=dark), 384, 384)
    return surface(g, "bgrx", screen=True)


class TestPair(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def read(self, first, second, *, suffix=".bgrx", **overrides):
        a, b = self.root/("before"+suffix), self.root/("entry"+suffix)
        a.write_bytes(first)
        b.write_bytes(second)
        args = dict(ebs_id=0x41234567, entry_id=VM, ebs_sha256=sha256(first).hexdigest(),
                    entry_sha256=sha256(second).hexdigest())
        return pair.inspect(a, b, **(args | overrides))

    def test_labels_and_digests(self):
        for a, b, camera in ((0x40000000, 0x50000000, False), (0x41234567, VM^1, False),
                             (0xd1234567, VM, False), (0x41234567, BOARD, True),
                             (0xd1234567, BOARD, False), (0x41234567, VM, True)):
            with self.assertRaises(ValueError):
                pair._labels(a, b, camera)
        a = old()
        b = surface(encode(), "bgrx", screen=True)
        with self.assertRaisesRegex(ValueError, "digest"):
            self.read(a, b, entry_sha256="0"*64)
        with self.assertRaisesRegex(ValueError, "digest"):
            self.read(a, b, ebs_sha256="0"*64)
        with self.assertRaisesRegex(ValueError, "identical"):
            self.read(a, a)
        with self.assertRaisesRegex(ValueError, "CPU"):
            self.read(old(mpidr=0x80000001), b)
        with self.assertRaises(ValueError):
            self.read(a, surface(encode(), "bgrx"))

    def test_exact_camera_separation_and_other_pixels(self):
        a = old()
        b = surface(encode(), "bgrx", screen=True)
        r = self.read(a, b)
        self.assertEqual(r["status"], "EXACT")
        self.assertEqual(r["first_return_daif"], 0x280)
        self.assertEqual(r["kernel_daif"], 0x3c0)
        self.assertFalse(r["same_execution_verified"] or r["boot_demonstrated"])
        self.assertTrue(r["comparison"]["all_reserved_bytes_equal"])
        for pos in (0, len(b)-4, 3, 252*3200+352*4+3):
            bad = bytearray(b)
            bad[pos] ^= 1
            with self.assertRaisesRegex(ValueError, "outside|X channel"):
                self.read(a, bad)
        # The same synthetic planes as two lossless RGB files.
        def as_png(raw):
            rgb = bytearray(800*600*3)
            rgb[0::3], rgb[1::3], rgb[2::3] = raw[2::4], raw[1::4], raw[::4]
            return png(rgb, 800, 600)
        result = self.read(as_png(a), as_png(b), suffix=".png")
        self.assertEqual(result["status"], "EXACT")
        self.assertIsNone(result["comparison"]["all_reserved_bytes_equal"])

    def test_camera_pair_and_calibration(self):
        quad = [0, 0, 384, 0, 384, 384, 0, 384]
        args = dict(ebs_id=0xd1234567, entry_id=BOARD, ebs_quad=quad, entry_quad=quad)
        for dark, status in ((0, "CALIBRATED"), (128, "BINARY_ONLY")):
            a = old(True, dark=dark)
            b = png(surface(encode(BOARD), pitch=24, dark=dark), 384, 384)
            r = self.read(a, b, suffix=".png", **args)
            self.assertEqual(r["status"], status)
            self.assertIsNone(r["comparison"]["outside_rgb_equal"])
            self.assertFalse(r["chronological_order_verified"])
            with self.assertRaises(ValueError):
                self.read(a, b, suffix=".png", **(args | {"entry_quad": None}))


if __name__ == "__main__":
    unittest.main()
