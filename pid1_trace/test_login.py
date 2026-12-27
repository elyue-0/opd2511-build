"""Negative controls and optional replay over the original 26C5035r inputs."""
import os
from pathlib import Path
import unittest

from . import login as p

A06 = os.environ.get("OPD_TRUST_MATERIALS")
A07 = os.environ.get("OPD_DESKTOP_MEDIA")


class Controls(unittest.TestCase):
    def test_exact_names_and_disjoint_sets(self):
        roles = p.candidates()
        paths = [path for r in roles.values() for path in r["paths"].values()]
        self.assertEqual(len(paths), len(set(paths)))
        self.assertNotIn(p.FEATURE, paths)
        self.assertEqual(roles["WindowServer"]["paths"]["job_plist"],
                         "/System/Library/LaunchDaemons/com.apple.WindowServer.plist")
        self.assertEqual(roles["loginwindow"]["paths"]["program"],
                         "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow")
        self.assertEqual(roles["Finder"]["group"], "post_login")
        self.assertTrue(roles["Finder"]["paths"]["job_plist"].startswith(p.AGENTS + "/"))

    def test_absent_link_directory_and_no_digest(self):
        for row, why in ((None, "absent"),
                         (dict(kind="link", inode=3, stream=None), "link"),
                         (dict(kind="dir", inode=4, stream=None), "dir"),
                         (dict(kind="file", inode=5, stream=5), "no_digest")):
            with self.subTest(why=why):
                obs = p.os_path(row, {5: []})
                self.assertEqual(p.missing({"program": p.WS}, {p.WS: {"os": obs}}, "os"),
                                 {"program": why})

    def test_bogus_or_unexamined_stream(self):
        for kind, stream in (("file", None), ("file", 7), ("link", 7), ("dir", 7)):
            with self.subTest(kind=kind, stream=stream), self.assertRaises(ValueError):
                p.os_path(dict(kind=kind, inode=4, stream=stream), {})

    def test_feature_file_does_not_fill_job_gap(self):
        roles = p.candidates()
        feature = {"kind": "file"}
        files = {p.FEATURE: {"recovery": feature}}
        for path in roles["WindowServer"]["paths"].values():
            files[path] = {"recovery": {"kind": "absent"}}
        self.assertEqual(p.missing(roles["WindowServer"]["paths"], files, "recovery"),
                         dict(program="absent", job_plist="absent"))


@unittest.skipUnless(A06 and A07, "requires the original Image4, OS metadata, KC and recovery image")
class Originals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = p.review(Path(A06), Path(A07))

    def test_scope(self):
        d = self.data
        self.assertEqual(d["path_counts"], {
            "focus": dict(paths=9, os_with_digest=9, recovery_regular=3),
            "support": dict(paths=14, os_with_digest=14, recovery_regular=0),
            "post_login": dict(paths=8, os_with_digest=8, recovery_regular=0),
        })
        for role in d["nodes"].values():
            self.assertIsNone(role["running"])
            self.assertIsNone(role["os_job_program_binding"])
            self.assertIn(role["evidence_needed"], d["required_observations"])
            for source in role["sources"]:
                node = d
                for part in source.split("."):
                    node = node[part]
                self.assertTrue(node)
        self.assertEqual(d["physical_handoff"], "HOLD")
        self.assertFalse(any(d[key] for key in ("trust_policy_evaluated", "guest_acceptance",
                                                "boot_demonstrated", "desktop_demonstrated")))
        self.assertIsNone(d["os"]["configuration_signature_valid"])

    def test_three_shared_paths(self):
        files = self.data["files"]
        for path, count in ((p.INIT, 81), (p.PROXY, 21)):
            digest = files[path]["os"]["digest"]
            self.assertTrue(digest["all_match"])
            self.assertEqual(digest["primary_segments"], count)
        dyld = files[p.LOADER]["os"]["digest"]
        self.assertFalse(dyld["all_match"] or dyld["size_in_range"])
        self.assertEqual((dyld["compared_segments"], dyld["matching_segments"]), (183, 0))
        self.assertEqual((dyld["recovery_bytes"], dyld["padded_bytes"]), (2983104, 4149248))
        self.assertIsInstance(files[p.WS]["os"]["stream"], str)

    def test_declaration_scope(self):
        declarations = self.data["recovery"]["declarations"]
        self.assertEqual(len(declarations), 10)
        self.assertTrue(all(j["running"] is None for j in declarations.values()))
        self.assertEqual([k for k in declarations if k.startswith(p.AGENTS + "/")],
                         [p.AGENTS + "/com.apple.ReportCrash.plist"])
        km = declarations[p.DAEMONS + "/com.apple.kernelmanagerd.plist"]
        self.assertTrue(km["run_at_load"])
        self.assertEqual(km["hardware"], dict(use_kernelmanagerd=[1]))
        self.assertNotIn(p.FEATURE, declarations)
        self.assertEqual(self.data["files"][p.FEATURE]["recovery"]["kind"], "file")
        for key in ("WindowServer", "loginwindow"):
            self.assertEqual(self.data["nodes"][key]["recovery_gaps"],
                             dict(program="absent", job_plist="absent"))

    def test_aliases_stay_unresolved(self):
        for alias, loose in self.data["framework_probes"].values():
            self.assertEqual(self.data["files"][alias]["os"]["kind"], "link")
            self.assertEqual(self.data["files"][loose]["os"]["kind"], "absent")
        self.assertIsNone(self.data["framework_cache_resolution"])

    def test_independent_opd2513_observation(self):
        other = self.data["reference"]["opd2513"]
        self.assertTrue(other["matches_recovery_arm64e_uuid"])
        self.assertEqual(other["launchd_uuid"], "96360FC3-2FDE-3EEE-A403-7DFCA7B44AC3")
        self.assertEqual(other["cache_kind"], "development")
        self.assertEqual(other["window_submit_lines"], [1507, 1508])
        for name, pid, start, finish in (
                ("opendirectoryd", 136, 935, 1056), ("securityd", 142, 941, 1063),
                ("WindowServer", 166, 1099, 1112), ("loginwindow", 180, 1160, 1161),
                ("clocksyncd", 188, 1269, 1272), ("hidd", 215, 1363, 1368)):
            self.assertEqual(other["exec_records"][name],
                             dict(pid=pid, xpcproxy_line=start, exec_line=finish))
            self.assertIsNone(self.data["nodes"][name]["running"])
        for k in ("scanout_observed", "authenticated_session_observed", "job_bindings"):
            self.assertIsNone(other[k])

    def test_damaged_reference_records(self):
        log = p.login_log
        path = p.sources.WS / "upstream-references/iceland" / log.NAME
        raw = p.sources.trust.read(path, 128 << 10, log.PIN)
        lines = [line.strip(b"\r") for line in raw.split(b"\n")]
        for num, replacement in (
                (1099, b"exec: pid 54321 xpcproxy"), (1112, b"incomplete exec: pid 166 WindowServer"),
                (1100, lines[1111]), (1101, b"[opd2513] exit pid=166 name=xpcproxy status=1"),
                (1102, b"exit: pid 166 xpcproxy status 1")):
            changed = lines.copy()
            changed[num-1] = replacement
            with self.subTest(num=num), self.assertRaises(ValueError):
                log.pairs(changed)

    def test_profile_is_separate_from_fileset(self):
        r = self.data["reference"]
        self.assertEqual((r["profile_roots"], r["armvirt_fileset_entries"]), (77, 12))
        bundles = [item for role in r["selected"].values() for item in role.values()]
        self.assertEqual(len(bundles), 7)
        self.assertTrue(all(b["profile_root"] and not b["armvirt_fileset"] for b in bundles))
        self.assertIsNone(r["services_registered"])


if __name__ == "__main__":
    unittest.main()
