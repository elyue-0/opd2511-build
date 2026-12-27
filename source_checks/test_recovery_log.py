"""Keep truncated observations separate from completed historical evidence."""
import os
import unittest

from .recovery_log import (COMPLETE, FAILED, OLD, OLD_FAILURE, delta, interval, line_history, manifest, run)


class Portable(unittest.TestCase):
    def test_common_extent(self):
        left = [b"a", b"b"]
        right = [*left, b"additional"]
        d = delta(left, right)
        self.assertTrue(d["equal_multiset"])
        self.assertEqual(d["right_uncompared"], 1)
        self.assertIsNone(d["first_body_difference"])

    def test_sanitized_order(self):
        a, b = [b"one 8", b"two 0x123"], [b"two 0x456", b"one 9"]
        d = delta(a, b)
        self.assertTrue(d["equal_multiset"])
        self.assertEqual(d["different_template_positions"], 2)
        self.assertFalse(delta(a, [b"two 1"]*2)["equal_multiset"])
        d = delta([b"error 1"], [b"error 4"])
        self.assertEqual(d["first_body_difference"], 1)
        self.assertIsNone(d["first_template_difference"])

    def test_unprefixed_lines(self):
        lines, times, wide = line_history(b"[    8.1000047]: one\n\ncontinued\n[    9.000000]: two\n")
        self.assertEqual(lines, [b"one", b"", b"continued", b"two"])
        self.assertEqual(list(times), [1, 4])
        self.assertEqual(wide, 1)
        self.assertLess(*interval(times, 1, 4))
        with self.assertRaisesRegex(ValueError, "partial"):
            line_history(b"[    9.000000]: broken")
        with self.assertRaisesRegex(ValueError, "order"):
            line_history(b"[    9.000000]: one\n[    8.1000047]: two\n")

    def test_read_set(self):
        pinned = manifest({"b": "2", "a": "1"})
        self.assertEqual(pinned, manifest({"a": "1", "b": "2"}))
        self.assertNotEqual(pinned, manifest({"a": "1", "b": "3"}))
        self.assertNotEqual(pinned, manifest({"a": "1"}))


@unittest.skipUnless(os.getenv("OPD_SOURCE_CHAIN"), "requires local APFS observations")
class Archives(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run()

    def test_preserved_failure(self):
        row = self.report["runs"][FAILED]
        self.assertEqual(row["receipt_status"], "HOLD")
        self.assertTrue(row["failed_observer"])
        self.assertEqual(row["failure_reason"], OLD_FAILURE)
        self.assertFalse(row["panic_translation_present"])
        self.assertEqual(row["last_completed_root_stage"], "tc_mac_00_ret")
        self.assertFalse(self.report["runs"][OLD]["failed_observer"])

    def test_contiguous(self):
        row = self.report["runs"][FAILED]
        self.assertEqual(row["snapshots"], 124)
        self.assertEqual(row["bytes"], 21702)
        self.assertEqual(row["physical_lines"], 280)
        self.assertEqual(row["timed_lines"], 275)
        self.assertEqual(row["first_clip"], ["_IOFindBSDRoot", 1058])
        self.assertEqual(row["recovered_prefix"], 5318)
        self.assertEqual(row["msgbuf_sha256"],
                         "178dab9dfc8691212903642ac6d178e87fc09f2427d0c572dbb2575702c24431")

    def test_complete_control(self):
        row = self.report["runs"][COMPLETE]
        self.assertEqual(row["bytes"], 21697)
        self.assertEqual(row["physical_lines"], 280)
        self.assertEqual(row["snapshots"], 133)
        self.assertFalse(row["failed_observer"])
        self.assertTrue(row["panic_translation_present"])
        self.assertEqual(row["last_completed_root_stage"], "_panic")
        self.assertEqual(len(row["final_cursor_stops"]), 6)
        self.assertEqual(self.report["complete_comparison"]["common_body_sha256"],
                         self.report["comparison"]["common_body_sha256"])
        self.assertTrue(self.report["same_kernel"]["equal_multiset"])
        self.assertEqual(self.report["same_kernel"]["different_template_positions"], 13)
        self.assertEqual(self.report["complete_comparison"]["strict_launchd_elapsed_ticks"],
                         [854165, 854201])
        self.assertFalse(self.report["complete_comparison"]["strict_dyld_check_logged"])

    def test_matched_interval(self):
        d = self.report["comparison"]
        self.assertEqual(d["common_body_lines"], [226, 280])
        self.assertEqual(d["delta"]["different_template_positions"], 26)
        self.assertEqual(d["delta"]["right_uncompared"], 12)
        self.assertTrue(d["old_dyld_check_logged"])
        self.assertFalse(d["strict_dyld_check_logged"])
        self.assertFalse(d["dyld_execution_proven"])
        self.assertIsNone(d["strict_later_observation_duration"])
        self.assertEqual(d["strict_launchd_elapsed_ticks"], [848370, 848406])
        self.assertEqual(d["old_launchd_elapsed_ticks"], [848408, 848444])
        self.assertEqual(d["old_first_dyld_message_after_launchd_ticks"], [199748, 199784])


if __name__ == "__main__":
    unittest.main()
