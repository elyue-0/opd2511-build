"""Read-only assertions over the two original launchd configuration sections."""
import os
from pathlib import Path
import unittest

from . import boot_config as b

A06 = os.getenv("OPD_TRUST_MATERIALS")
A07 = os.getenv("OPD_DESKTOP_MEDIA")


class Controls(unittest.TestCase):
    def test_task_shape(self):
        for item in ({"Block": "a", "Program": "/a"}, {"ProgramArguments": []},
                     {"Program": "a"}, {"Program": "/a", "RequireRun": 1}, {}):
            with self.subTest(item=item), self.assertRaises(ValueError):
                b.declarations({"Boot": {"x": item}})

    def test_unresolved_ancestor(self):
        result = b.os_entry("/etc/rc.server", {"/etc": dict(kind="link")}, {}, None)
        self.assertEqual(result, dict(kind="under_link", component="/etc", digest=None))

    def test_no_partial_task_match(self):
        lines = [b"com.apple.xpc.launchd|01 (x) <Notice>: Doing boot task[System Event]",
                 b"unrelated [Event: x] Doing boot task"]
        self.assertEqual(b.notices(lines, {"x"}), {})
        with self.assertRaises(ValueError):
            b.notices([b"com.apple.xpc.launchd|01 (other) <Notice>: Doing boot task"], {"x"})


@unittest.skipUnless(A06 and A07, "requires the pinned customer index and original APFS image")
class Originals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = b.review(Path(A06), Path(A07))

    def test_both_sections(self):
        records = self.data["source"]["slices"]
        self.assertEqual([(r["file_offset"], r["length"]) for r in records],
                         [(0x7b9fd, 15093), (0x11a9bd, 15093)])
        for row in records:
            self.assertEqual(row["literal_counts"][b.login.CONFIG], 1)
            self.assertEqual(row["literal_counts"][b.login.CONFIG+".sig"], 0)
            self.assertEqual(row["literal_counts"]["com.apple.WindowServer"], 1)
        self.assertIsNone(self.data["external_config_loaded"])

    def test_paths_and_markers(self):
        self.assertEqual({k: len(v) for k, v in self.data["paths"].items()},
                         dict(SystemRoots=9, Paths=5, UserPaths=7, SafeBootPaths=4, SafeBootUserPaths=5))
        for name in ("App", "OS"):
            prefix = "/System/Cryptexes/" + name + "/System/Library"
            self.assertIn(prefix, self.data["paths"]["SystemRoots"])
            self.assertIn(prefix+"/LaunchAgents", self.data["paths"]["UserPaths"])
        ref = self.data["opd2513"]
        self.assertEqual(b.Counter(k for m in ref["lines"].values() for k in m),
                         dict(announced=37, skipped=1, optional_absent=4))
        self.assertEqual(ref["lines"]["dirs_cleaner-usr"], {"skipped": [640]})
        self.assertEqual(ref["dirs_cleaner_lines"], dict(exec=611, warning=613, reported_exit=616))
        self.assertIsNone(ref["task_completion"])

    def test_scope_and_coverage(self):
        data = self.data
        self.assertEqual(len(data["tasks"]), 48)
        self.assertEqual(data["summary"]["task_sources"], {"Block": 10, "Program": 34,
                                                           "ProgramArguments[0]": 4})
        self.assertEqual(data["summary"]["distinct_programs"], 34)
        for side, counts, gaps in (
            ("os", dict(file=23, absent=7, link=1, under_link=3), []),
            ("recovery", dict(file=4, absent=27, under_link=3), ["dirs_cleaner", "dirs_cleaner-usr"])):
            self.assertEqual(data["summary"][side],
                             dict(program_paths=counts, require_run_without_regular_file=gaps))
        self.assertEqual(data["tasks"]["dirs_cleaner"]["flags"], dict(RequireRun=True, RequireSuccess=True))
        self.assertTrue(data["tasks"]["dirs_cleaner-usr"]["flags"]["PerformAfterUserspaceRebootOnly"])
        self.assertFalse(data["tasks"]["enable-swap"]["flags"]["PerformInBaseSystem"])
        self.assertIsNone(data["effective_boot_mode"])
        self.assertFalse(data["guest_tasks_observed"] or data["boot_demonstrated"])
        self.assertEqual(data["physical_handoff"], "HOLD")

    def test_program_comparison(self):
        probes = self.data["probes"]
        for name in (b.INIT, "/sbin/fsck", "/sbin/mount", "/usr/libexec/cc_fips_test"):
            self.assertTrue(probes[name]["os"]["digest"]["all_match"])
        tz = probes["/usr/libexec/tzinit"]["os"]["digest"]
        self.assertEqual((tz["matching_segments"], tz["compared_segments"]), (0, 17))
        self.assertFalse(tz["size_in_range"])
        self.assertEqual(probes[b.WORKLOAD]["os"]["kind"], "absent")


if __name__ == "__main__":
    unittest.main()
