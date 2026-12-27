"""Failure observations cannot become boot evidence or an accepted interval."""
import unittest

from entry_optical import diagnose, sequence as seq
from entry_optical.test_sequence import PROFILE, QUAD, grid
from entry_telemetry.test_decode import encode
from telemetry_ladder import optical


def early(phase):
    image = encode(PROFILE.orange, header=0xc8, hz=19_200_000, tables=0x12345678, trailer=9)
    for row in image:
        for x, value in enumerate(row):
            if value == "yellow":
                row[x] = phase
    if phase in ("cyan", "violet"):
        word = 47 if phase == "cyan" else 24
        for i, bit in enumerate(f"{word:06b}"):
            for j, level in enumerate((int(bit), 1-int(bit)), 2*i+1):
                image[0][j] = image[15][j] = image[j][0] = image[j][15] = level
    return image


def raster(image, black=0):
    colors = {v:k for k,v in optical.EXACT.items()} | {"yellow": (255,255,0), 0: (black,)*3}
    return 384,384,lambda x,y: colors[image[y//24][x//24]]


class FrameDiagnostic(unittest.TestCase):
    def test_five_phases(self):
        for phase in ("green", "violet", "cyan", "orange", "yellow"):
            with self.subTest(phase=phase):
                view = raster(grid(phase) if phase in ("orange", "yellow") else early(phase))
                report = diagnose.observed(view, QUAD, PROFILE)
                self.assertEqual(report["status"], "FRAME_DIAGNOSTIC_ONLY")
                self.assertEqual(report["coarse_marker"], phase)
                self.assertFalse(report["boot_demonstrated"] or report["same_execution_verified"])
                self.assertIsNone(report["daif_at_exit_call"])
                self.assertEqual(report["payload_result"]["phase"], phase)
                self.assertEqual(report["payload_result"]["calibration"], "CALIBRATED")
                if phase in ("green", "violet", "cyan"):
                    self.assertEqual(report["payload_result"]["payload"]["stage"], 1)
                    with self.assertRaisesRegex(ValueError, "unrelated"):
                        seq.read_marker(*view, QUAD, PROFILE)

    def test_logical_halves(self):
        old, new = grid("orange"), grid("yellow")
        for a,b in ((old,new),(new,old)):
            split = [x[:8]+y[8:] for x,y in zip(a,b)]
            report = diagnose.observed(raster(split), QUAD, PROFILE)
            self.assertEqual(report["coarse_marker"], "transition")
            self.assertIsNone(report["payload_result"])
            counts = report["edge"]["raw_center_hues"]
            self.assertEqual(counts["left"].get("yellow", 0), 29 if a is new else 0)
            self.assertEqual(counts["right"].get("yellow", 0), 30 if b is new else 0)
            self.assertEqual(counts["left"].get("origin"), 1)

    def test_no_repair(self):
        for phase in ("orange", "cyan", "violet"):
            image = grid(phase) if phase == "orange" else early(phase)
            lifted = diagnose.observed(raster(image, 128), QUAD, PROFILE)
            self.assertEqual(lifted["payload_result"]["calibration"], "BINARY_ONLY")
            image[10][8] ^= 1
            damaged = diagnose.observed(raster(image), QUAD, PROFILE)
            self.assertIn("CRC", damaged["error"])
            self.assertIsNone(damaged["payload_result"])
        black = diagnose.observed((384,384,lambda x,y: (0,0,0)), QUAD, PROFILE)
        self.assertEqual(black["edge"]["raw_center_hues"]["left"], {"unknown":30})
        self.assertIsNone(black["payload_result"])


if __name__ == "__main__":
    unittest.main()
