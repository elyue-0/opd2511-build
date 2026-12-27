"""Check separate DRM, DSI, touch and backlight sources against the selected panel."""
import unittest

from . import android
from .snapshot import describe, load


class Android(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = describe(*load())
        cls.files = android.records()

    def test_real_observations(self):
        result = android.corroborate(self.record, self.files)
        display = result["display"]
        self.assertEqual(display["dpms"], "Off")
        self.assertFalse(display["use_edid_for_refresh"])
        self.assertEqual(sorted(display["listed_hz"]), [30, 48, 50, 60, 90, 120, 144])
        self.assertEqual([d["implied_millihz"] for d in display["detailed_timings"]], [45902, 51843, 42615])
        self.assertFalse(any(d["clock_matches_nominal"] for d in display["detailed_timings"]))
        self.assertEqual(result["clocks"]["panel_property_minus_eight_times_dsi0_byteclk"], 2)
        self.assertFalse(result["clocks"]["active_link_verified"])
        self.assertIsNone(result["inputs"]["finger_pressure_range"])
        self.assertEqual(result["inputs"]["pen"]["Pressure"], [0, 16383])
        self.assertFalse(result["inputs"]["pen_tilt_y_observed"])
        self.assertEqual(result["backlight"]["upstream_default"], 1417)
        self.assertFalse(result["backlight"]["default_matches"])

    def test_damaged_or_rechecksummed_edid(self):
        for source, replacement, message in (
            ("3392x2400x50vid", "3392x2400x60vid", "DRM mode"),
            ("30 b1 40 0c", "30 b1 41 0c", "EDID block"),
            ("30 b1 40 0c", "30 b1 41 0b", "EDID timing"),
            ("91 64 40", "91 65 3f", "porch mismatch"),
        ):
            lines = [s.replace(source, replacement) for s in self.files["drm-dsi-modes"]]
            with self.subTest(source=source, replacement=replacement), self.assertRaisesRegex(ValueError, message):
                android.display(lines, self.record["timings"])

    def test_other_device_data(self):
        for file, src, dst, msg in (
            ("dsi-clocks", "170504946", "170504947", "DSI0 clock"),
            ("touch-binding", "GICv3 888", "GICv3 889", "interrupt binding"),
            ("touch-binding", "msmgpio 158", "msmgpio 159", "interrupt binding"),
            ("touch-proc", "max=16383", "max=16384", "input ranges"),
            ("touch-proc", "Pressure: unknown range", "Pressure: min=0, max=255,", "input ranges"),
            ("backlight", "8u,  9u", "8u,  7u", "pad pairing"),
        ):
            old = self.files[file]
            value = old.replace(src, dst) if isinstance(old, str) else [s.replace(src, dst) for s in old]
            with self.subTest(file=file, src=src), self.assertRaisesRegex(ValueError, msg):
                android.corroborate(self.record, {**self.files, file: value})


if __name__ == "__main__":
    unittest.main()
