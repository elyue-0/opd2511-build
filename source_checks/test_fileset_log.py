"""Saved GOP evidence and console provenance."""
import os
import unittest

from .fileset_log import (BSD, GOP_LOG, IMAGE4, STRICT, TRUST, coverage, frame_map, locate,
                          run, serial)


class Portable(unittest.TestCase):
    def test_rom_warning_alone(self):
        stream = b"\n".join(GOP_LOG)+b"\n"
        serial(stream)
        for marker in (b"QemuRamfbDxe.efi", b"B28 GOP_OK", b"B28 BLT_READ_OK"):
            with self.assertRaisesRegex(ValueError, "GOP chronology"):
                serial(stream.replace(marker, b""))
        with self.assertRaisesRegex(ValueError, "boundaries"):
            serial(stream+GOP_LOG[-1]+b"\n")

    def test_ambiguous_or_empty(self):
        for choices in ([b"same"], [b""]):
            with self.assertRaises(ValueError):
                locate(b"same\nsame\n", choices)
        self.assertEqual(locate(b"same\nsame\n", [b"same", b"same"]), [(1, 0, 4), (2, 5, 9)])

    def test_contemporaneous_only(self):
        with self.assertRaisesRegex(ValueError, "unmatched"):
            frame_map(b"one\ntwo\n", [b"two"], 4)

    def test_wrapped_and_hidden(self):
        msg = b"one\ntwo123\nthree\n"
        self.assertEqual(coverage(msg, {"a": frame_map(msg, [b"two", b"123"], len(msg))}),
                         dict(distinct_visible=1, distinct_hidden=2, hidden_ranges=[[1, 1], [3, 3]],
                              visible_source_bytes=6))
        with self.assertRaisesRegex(ValueError, "partial"):
            coverage(msg, {"a": frame_map(msg, [b"two"], len(msg))})


@unittest.skipUnless(os.getenv("OPD_SOURCE_CHAIN"), "requires the pinned EL1 captures")
class Archives(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = run()
        cls.strict = cls.result["captures"][STRICT]

    def test_evidence_boundary(self):
        self.assertEqual(self.strict["snapshots"], 51)
        self.assertEqual(self.strict["bytes_summary"]["bytes"], 12016)
        self.assertFalse(self.strict["later_follow_present"])
        self.assertTrue(self.result["option_rom_warning_all"])
        self.assertFalse(self.result["rom_execution_proven"])
        self.assertFalse(self.result["pid1_observed_in_scope"])

    def test_visibility(self):
        self.assertEqual(self.strict["coverage"]["visible_source_bytes"], 3507)
        self.assertEqual(self.strict["coverage"]["distinct_hidden"], 100)
        frames = self.strict["frames"]
        self.assertFalse(frames[IMAGE4]["backing"])
        self.assertTrue(frames[TRUST]["backing"])
        self.assertTrue(frames[BSD]["backing"])
        self.assertEqual([(frames[s]["distinct_lines"], frames[s]["line_ids"][-1])
                          for s in (IMAGE4, TRUST, BSD)], [(26, 101), (34, 125), (35, 138)])

    def test_comparisons(self):
        runs = self.result["captures"]
        self.assertEqual(sum(r["snapshots"] for r in runs.values()), 246)
        for name, report in runs.items():
            if name == STRICT:
                continue
            self.assertEqual(report["changed_final_rows"], [1, 2])
            self.assertEqual(report["identical_stop_order"], name in ("7xf_yqz0", "y3uvt0dm"))
            self.assertNotEqual(report["adt_sha256"], self.strict["adt_sha256"])


if __name__ == "__main__":
    unittest.main()
