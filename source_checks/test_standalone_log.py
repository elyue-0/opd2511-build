"""Boundary and archive cases for read-only standalone timelines."""
import os
import unittest

from .standalone_log import (EARLY, LIMITED, REASON, SHORT, STRICT, VIDEO, extend, run,
                             shapes, text, ticks)


class Boundaries(unittest.TestCase):
    def test_seven_digits(self):
        for hz in (62_500_000, 19_200_000):
            previous = ticks(hz, 8, 999999)
            current = ticks(hz, 8, 1000047)
            later = ticks(hz, 9, 0)
            self.assertLess(previous[1], current[0])
            self.assertLess(current[1], later[0])
        self.assertEqual(ticks(62_500_000, 8, 1000047), (562002914, 562002976))
        self.assertEqual(ticks(19_200_000, 0, 1010526), (19199994, 19200000))

    def test_bad_clock(self):
        for args in ((0, 1, 1), (62_500_000, 0, 1008065), (19_200_000, 8, 1010527)):
            with self.assertRaisesRegex(ValueError, "tick interval"):
                ticks(*args)
        with self.assertRaisesRegex(ValueError, "regression"):
            text(b"[    8.1000047]: first\n[    8.999999]: second\n", 62_500_000)
        with self.assertRaisesRegex(ValueError, "proximity"):
            text(b"[    8.1000047]: item [562000000]\n", 62_500_000)

    def test_old_tail_recovery(self):
        full = b"a"*3620+b"b"*4196
        self.assertEqual(extend(full[:4443], full[-4096:], len(full), 4096), full)
        self.assertEqual(extend(b"", full, len(full), 16384), full)
        with self.assertRaisesRegex(ValueError, "overlap"):
            extend(full[:3400], full[-4096:], len(full), 4096)
        with self.assertRaisesRegex(ValueError, "overlap"):
            extend(full[:4443], b"c"*4096, len(full), 4096)
        with self.assertRaisesRegex(ValueError, "wrap"):
            extend(full, b"c"*4096, 131072, 4096)

    def test_message_groups_retain_repetitions(self):
        a, b = b"setup 192\n", b"setup 202\n"
        self.assertEqual(shapes([a]), shapes([b]))
        self.assertNotEqual(shapes([a]), shapes([a, b]))
        self.assertNotEqual(shapes([a]), shapes([b"fail 192\n"]))


@unittest.skipUnless(os.getenv("OPD_SOURCE_CHAIN"), "requires the pinned standalone archives")
class Archives(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = run()
        cls.captures = cls.result["captures"]

    def test_stops(self):
        self.assertEqual(self.result["snapshots"], 117)
        self.assertEqual(self.captures[STRICT]["c_pc"], self.captures[EARLY]["c_pc"])
        for name in SHORT:
            self.assertIsNone(self.captures[name]["stop"])
            self.assertNotIn("vm_return", self.captures[name])
        for name in (STRICT, *LIMITED, *VIDEO):
            row = self.captures[name]
            self.assertEqual(row["stop"]["reason"], REASON)
            self.assertEqual(row["timeline"]["vm_return"], [333, 4])
            self.assertEqual(row["timeline"]["_panic"], row["timeline"]["_trust_cache_runtime_init"])
            self.assertEqual(row["timeline"]["_machine_init"][1], 22)
            self.assertEqual(row["saved_kdebug"], 21)

    def test_boundaries(self):
        for name in LIMITED:
            self.assertEqual(self.captures[name]["first_tail_clip"], ["_machine_init", 271])
            self.assertEqual(self.captures[name]["recovered_prefix"], 3720)
        for key in ("after_panic_observed", "firehose_ring_observed", "final_event_payload_observed"):
            self.assertFalse(self.result[key])

    def test_controls(self):
        self.assertEqual(self.captures["3e87e8l_"]["kernel"], self.captures["ncssr3aq"]["kernel"])
        self.assertEqual(self.result["extra_no_video_bytes"], 66)
        strict = self.captures[STRICT]
        self.assertEqual(strict["msgbuf"]["body_bytes"], 6212)
        self.assertEqual(strict["msgbuf"]["seven_digit_fields"], 5)
        self.assertEqual(strict["wired"], 7684)
        self.assertEqual(strict["free"], 57852)


if __name__ == "__main__":
    unittest.main()
