"""Synthetic faults and an optional read-only replay.

Set TAKEOVER_TRIAL_DIR, TAKEOVER_TRIAL_SHA256 (external manifest digest) and
TAKEOVER_TRIAL_ID (independently reviewed label) for local regression. No images
or receipt files are included here. No guest or device is started.
"""
from contextlib import redirect_stdout, redirect_stderr
from copy import deepcopy
from io import StringIO
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from telemetry_ladder import camera_code as cc, optical, takeover as tk, takeover_bits as reader
from telemetry_ladder.test_takeover import LABEL, RGB, make


PITCH = 24
SIDE = 16 * PITCH
QUAD = optical.rectangle(0, 0, SIDE, SIDE)
TRIAL = os.environ.get("TAKEOVER_TRIAL_DIR")


def synthetic(grid, dark=0):
    def sample(x, y):
        cell = grid[y//PITCH][x//PITCH]
        return (dark,)*3 if cell == 0 else RGB[cell]
    return sample


def read(grid, dark=0):
    return reader._read(SIDE, SIDE, synthetic(grid, dark), QUAD)


class TestBinary(unittest.TestCase):
    def test_original_calibration_and_unresolved_scope(self):
        for marker, code in (("violet", 28), ("cyan", 47), ("orange", 58)):
            grid = make(marker, code)
            full = read(grid)
            bits = read(grid, dark=128)
            self.assertEqual(full["status"], "CALIBRATED")
            self.assertEqual(full["calibrated_reader"], {"accepted": True})
            self.assertEqual(bits["status"], "BINARY_ONLY")
            self.assertEqual(bits["calibrated_reader"],
                             {"accepted": False, "error": "uncertain border color"})
            self.assertEqual(full["decoded"], bits["decoded"])
            self.assertEqual(full["raw"], bits["raw"])
            self.assertEqual(bits["absolute_rgb"]["marker"], marker)
            self.assertEqual(len(bits["fixed_9x9"]), 5)
            self.assertEqual([e["bits"] for e in bits["original_5x5"]["edges"].values()],
                             [f"{code:06b}"]*4)
            self.assertEqual(bits["decoded"]["border_daif"], (code & 15) << 6)
            self.assertEqual(bits["physical_ebs"], "UNRESOLVED")
            self.assertEqual(bits["physical_handoff"], "HOLD")
            self.assertFalse(bits["boot_demonstrated"] or bits["complete_sequence"])
            self.assertIsNone(bits["daif_at_exit_call"])
            if marker == "orange":
                self.assertEqual(bits["decoded"]["return_daif"], 0x280)
                self.assertEqual(bits["decoded"]["post"]["daif"], 0x3c0)
            else:
                self.assertNotIn("return_daif", bits["decoded"])
            with self.assertRaises(ValueError):
                tk.sequence([bits]*4, LABEL)

    def test_bad_original_and_wide_geometry(self):
        draw = synthetic(make("orange", 55))
        for q in (QUAD[2:]+QUAD[:2], optical.rectangle(-1, 0, SIDE, SIDE),
                  optical.rectangle(8, 8, 160, 160), optical.rectangle(0, 0, 210, 210)):
            with self.assertRaises(ValueError):
                reader._read(SIDE, SIDE, draw, q)
        # Every 15x15 center square is disjoint, but skew pushes a corner
        # of a sampling window across the module boundary.
        skew = (0, 0, 288, 0, 378, 288, 90, 288)
        with self.assertRaisesRegex(ValueError, "crosses cell edge"):
            reader._read(SIDE, SIDE, draw, skew)
        with self.assertRaisesRegex(ValueError, "outside raster"):
            reader._read(SIDE, SIDE, draw, optical.rectangle(0, 0, 200, 200))

    def test_all_single_bit_damage_and_noncomplementary_edges(self):
        # Flip each of the 244 monochrome modules, including every CRC bit,
        # without changing an actual camera image.
        grid = make("orange", 58)
        centers = {(x, y): [RGB[v]]*25 for y, row in enumerate(grid) for x, v in enumerate(row)}
        for point in cc.INTERIOR + sum(cc.SIDES.values(), ()):
            x, y = point
            broken = centers | {point: [RGB[grid[y][x] ^ 1]]*25}
            with self.subTest(point=point), self.assertRaisesRegex(
                    ValueError, "non-complementary|record CRC|stage or trailer"):
                reader._measure(broken)
        dark = next(pt for pt in cc.INTERIOR if grid[pt[1]][pt[0]] == 0)
        with self.assertRaisesRegex(ValueError, "colored binary center"):
            reader._measure(centers | {dark: [(120, 0, 0)]*25})
        for side in cc.SIDES.values():
            broken = centers.copy()
            for x, y in side[4:6]:
                broken[x, y] = [RGB[grid[y][x] ^ 1]]*25
            with self.assertRaisesRegex(ValueError, "four sides disagree"):
                reader._measure(broken)

    def test_mismatch_and_unusable_cells(self):
        for bad in (make("orange", 47), make("cyan", 58), make("cyan", 43),
                    make("orange", 62, 0x2c0), make("orange"), make("green")):
            with self.assertRaises(ValueError):
                read(bad)
        g = make("cyan", 47)
        for x, y in ((0, 0), (13, 0), (0, 14), (15, 15), (15, 13), (13, 15)):
            bad = deepcopy(g)
            bad[y][x] = "orange"
            with self.assertRaises(ValueError):
                read(bad)
        with self.assertRaisesRegex(ValueError, "contrast"):
            read(g, dark=210)
        # The absolute channel check still rejects a marker made from a
        # green/violet blend even though its hue is superficially cyan.
        source = synthetic(g, 128)
        def mixed(x, y):
            rgb = source(x, y)
            return (76, 145, 146) if rgb == RGB["cyan"] else rgb
        with self.assertRaisesRegex(ValueError, "uncertain border color"):
            reader._read(SIDE, SIDE, mixed, QUAD)

    def test_wide_window_disagreement_and_unrelated_failures(self):
        grid = make("orange", 55)
        draw = synthetic(grid)
        # Last pixel in a shifted 9x9 window, outside the 5x5 center.
        def altered(x, y):
            if (x, y) == (PITCH+PITCH//2+7, PITCH+PITCH//2+7):
                return (214,)*3
            return draw(x, y)
        self.assertEqual(tk._sample(SIDE, SIDE, altered, QUAD)["code"], 55)
        with self.assertRaisesRegex(ValueError, "wide binary"):
            reader._read(SIDE, SIDE, altered, QUAD)
        with patch.object(tk, "_sample", side_effect=ValueError("mixed border colors")):
            with self.assertRaisesRegex(ValueError, "mixed border colors"):
                read(grid)
        with patch.object(tk, "_sample", return_value=dict(tk.decode_grid(grid, LABEL), code=58)):
            with self.assertRaisesRegex(ValueError, "calibrated reading disagrees"):
                read(grid)

    def test_cli_refuses_wrong_receipts_and_calibration_exit(self):
        with patch.object(cc, "raster", side_effect=AssertionError("unverified read")):
            for digest in ("", "0"*64):
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    reader.inspect(__file__, digest, QUAD)
        with patch.object(cc, "_input", return_value=((0, 0, None), "a"*64, 8)):
            with self.assertRaisesRegex(ValueError, "JPEG trailer"):
                reader.inspect("fake.jpg", "a"*64, QUAD)
        for status, expected in (("CALIBRATED", 0), ("BINARY_ONLY", 3)):
            with patch.object(reader, "inspect", return_value={"status": status}):
                out = StringIO()
                with redirect_stdout(out):
                    self.assertEqual(reader.main(["abc.jpg", "--sha256", "0"*64, "--quad",
                                                  *map(str, QUAD)]), expected)
                self.assertEqual(json.loads(out.getvalue())["status"], status)
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
            reader.main(["--trial-dir", "unused", "--sha256", "0"*64])
        self.assertEqual(error.exception.code, 2)


@unittest.skipUnless(TRIAL, "local owner-supplied trial archive required")
class TestTrial(unittest.TestCase):
    def test_static_originals_and_corrupt_receipts(self):
        root = Path(TRIAL)
        digest = os.environ["TAKEOVER_TRIAL_SHA256"]
        expected = int(os.environ["TAKEOVER_TRIAL_ID"], 0)
        with self.assertRaisesRegex(ValueError, "manifest digest mismatch"):
            reader.replay(root, "0"*64, expected)
        report = reader.replay(root, digest, expected)
        self.assertTrue(report["archive_records_match"])
        self.assertFalse(report["calibrated_pass"])
        self.assertEqual(report["status"], "BINARY_ONLY")
        self.assertEqual(report["return_daif"], 0x280)
        self.assertEqual(report["retained_daif"], 0x3c0)
        _, frames, previous = reader._archive(root, digest)
        for frame in frames["files"]:
            marker = frame["decoded"]["marker"]
            actual = report["frames"][marker]
            win = next(r for r in previous["evidence"]["windows_independent"]
                       if r["file"] == frame["source"]["file"])
            self.assertEqual(actual["calibrated_reader"]["error"], "uncertain border color")
            self.assertEqual(actual["crc16"], {"cyan": "b057", "orange": "aa8b"}[marker])
            self.assertEqual(actual["candidate"], hex(expected))
            with self.assertRaisesRegex(ValueError, "Windows record disagrees"):
                reader._compare(actual, frame, win | {"payload": "00"*24})
            copy = deepcopy(frame)
            copy["raw_rgb_9x9"]["samples"][-1]["trailer"] = "0000"
            with self.assertRaisesRegex(ValueError, "archived window disagrees"):
                reader._compare(actual, copy, win)
            with self.assertRaisesRegex(ValueError, "calibrated_reader"):
                reader._compare(actual, frame | {"calibrated_reader": {"accepted": True}}, win)
        with self.assertRaisesRegex(ValueError, "wrong candidate label"):
            reader.replay(root, digest, expected ^ 1)


if __name__ == "__main__":
    unittest.main()
