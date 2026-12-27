"""Synthetic metadata, independent of WSL artifacts and historical archives."""
from types import SimpleNamespace
import stat
import unittest
from unittest.mock import patch

from . import plan as p


def meta(mode=stat.S_IFREG, n=1):
    return SimpleNamespace(st_mode=mode, st_nlink=n, st_size=30)


class PlanTests(unittest.TestCase):
    def test_relative_paths(self):
        self.assertEqual(list(p.parse(["m1-work/entry\r\n", "a/b_0+1,2"])),
                         ["m1-work/entry", "a/b_0+1,2"])
        for name in ("", "a/", "/a", "a/../b", "./a", "a//b", "a/./b", "z:\\a",
                     "a\0b", "a\nb", "a b", "-C", "a/--flag", "a*b", "a/.git"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                list(p.parse([name]))

    def test_old_record_does_not_imply_substrings(self):
        self.assertEqual(p.parents("old/run-ab/x", {"old/run-a", "old"}), ["old"])
        self.assertEqual(p.parents(p.FIRST, {p.PARENT, p.SECOND}), [p.PARENT])

    def test_reject_prior_overlap(self):
        names = {"BOOTAA64.EFI": None}
        p.check_paths(p.ESP, names, {})
        for collision in (p.ESP, "build-ci/handoff", p.ESP + "/BOOTAA64.EFI"):
            with self.subTest(collision=collision), self.assertRaises(ValueError):
                p.check_paths(p.ESP, names, {collision})
        with self.assertRaises(ValueError):
            p.check_paths(p.ESP, {}, {})

    def test_guarded_parent_exception_is_explicit(self):
        names = {"a": None}
        with patch.dict(p.NAMES, {p.FIRST: p.names_digest(names)}):
            p.check_paths(p.FIRST, names, {p.PARENT})
            for groups in ({}, {p.PARENT, p.FIRST}, {p.PARENT, "m1-work"}):
                with self.assertRaises(ValueError):
                    p.check_paths(p.FIRST, names, groups)
            with self.assertRaises(ValueError):
                p.check_paths(p.FIRST, {"other": None}, {p.PARENT})

    def test_guarded_both_pe_pairs_and_only_primary_vm(self):
        for root in (p.FIRST, p.SECOND):
            for path in [*p.RUN, "Opd2511B22Pkg/Application/PayloadSource.bin",
                         "host-tests/Uefi.h", "tools/audit_stack.py"]:
                self.assertEqual(p.classify(root, path, meta()), "keep")
            for folder in ("DEBUG", "OUTPUT"):
                path = p.PE + "Opd2511B22Pkg/Application/Board/" + folder + "/BoardEntryLogger.efi"
                self.assertEqual(p.classify(root, path, meta()), "build_intermediate")
        path = p.VM + "/Qemu/after.bin"
        self.assertEqual(p.classify(p.FIRST, path, meta()), "keep")
        self.assertNotEqual(p.classify(p.SECOND, path, meta()), "keep")

    def test_link_map_is_required_only_for_the_recorded_vm(self):
        self.assertEqual(p.classify(p.FIRST, p.LINK_MAP, meta()), "keep")
        self.assertEqual(p.classify(p.SECOND, p.LINK_MAP, meta()), "build_intermediate")
        debug = p.LINK_MAP.replace("/OUTPUT/", "/DEBUG/")
        self.assertEqual(p.classify(p.FIRST, debug, meta()), "build_intermediate")
        self.assertEqual(p.classify(p.FIRST, p.LINK_MAP, meta(stat.S_IFLNK)), "link_or_special")

    def test_no_links_or_special_files(self):
        for info in (meta(n=2), meta(stat.S_IFLNK), meta(stat.S_IFIFO), meta(stat.S_IFSOCK),
                     meta(stat.S_IFBLK), meta(stat.S_IFCHR)):
            self.assertEqual(p.classify(p.ESP, "BOOTAA64.EFI", info), "link_or_special")

    def test_m3_data_scope(self):
        for path in ("_vfs_mountroot-msgbuf.bin", "audit.json", "qemu.adt", "virt.dtb"):
            self.assertEqual(p.classify(p.TRACE, path, meta()), "keep")
        for path in ("old/trace.bin", "root.dmg", "other", "script.sh", "key.pem", "result.tmp"):
            self.assertNotEqual(p.classify(p.TRACE, path, meta()), "keep")
        for path in ("identity.json", "identity-controls.json", "identity-volume-controls.json"):
            self.assertEqual(p.classify("round4/a08", path, meta()), "keep")
        for path in ("SystemVolume", "BaseSystemVolume", "141-22106-021.dmg"):
            self.assertNotEqual(p.classify("round4/a07", path, meta()), "keep")

    def test_only_fixed_public_marker_is_a_candidate(self):
        info = meta()
        info.st_size = 20
        self.assertEqual(p.classify(p.M3, "nonce", info), "keep")
        for root, name in ((p.M3, "other/nonce"), (p.ESP, "nonce"), (p.TRACE, "nonce"),
                           (p.FIRST, "host-tests/nonce")):
            self.assertNotEqual(p.classify(root, name, info), "keep")
        self.assertNotEqual(p.classify(p.M3, "nonce", meta()), "keep")

    def test_caches_restricted_names(self):
        for path in ("__pycache__/x.pyc", ".git/HEAD", "cache/e", "a.TMP", "a.part",
                     "private/hello", "nonce", "key.p12", "image.img", "backup.apfs"):
            self.assertNotEqual(p.classify(p.FIRST, "host-tests/" + path, meta()), "keep")

    def test_history_tracks_current_types_and_old_groups(self):
        observed = {"a": ["one", "two"], "a/b": ["two"], "c": ["three"], "e": ["one"]}
        with patch.object(p, "directory"), patch.object(p.os, "stat", side_effect=[
                meta(stat.S_IFDIR), meta(), meta(stat.S_IFLNK), FileNotFoundError()]):
            result = p.prior(5, observed)
        self.assertEqual(result["records"], 5)
        self.assertEqual(result["distinct"], 4)
        self.assertEqual(result["repeated"], {"a": ["one", "two"]})
        self.assertEqual(result["nested"], {"a/b": ["a"]})
        self.assertEqual(result["entries"]["a/b"]["current"], "regular")
        self.assertEqual(result["entries"]["c"]["current"], "link_or_special")
        self.assertEqual(result["entries"]["e"]["current"], "missing_or_linked_parent")

    def test_manifest_set_must_match(self):
        with patch.object(p.os, "listdir", return_value=["controls.paths"]):
            with self.assertRaises(ValueError):
                p.history(5)

    def test_manifest_links_rejected_before_read(self):
        with patch.object(p, "COUNTS", {"test": 1}), \
                patch.object(p.os, "listdir", return_value=["test.paths"]), \
                patch.object(p.os, "stat", return_value=meta(stat.S_IFLNK)), \
                patch.object(p.os, "open") as opener:
            with self.assertRaises(ValueError):
                p.history(5)
            opener.assert_not_called()

    def test_names_digest_is_order_independent_and_delimited(self):
        self.assertEqual(p.names_digest(["b", "a"]), p.names_digest(["a", "b"]))
        self.assertNotEqual(p.names_digest(["ab", "c"]), p.names_digest(["a", "bc"]))

    def test_live_change_prevents_partial_list(self):
        with patch.object(p, "snapshot", side_effect=[({}, {}, {}, {"a": 1}),
                                                       ({}, {}, {}, {"a": 2})]):
            with self.assertRaises(ValueError):
                p.plan()


if __name__ == "__main__":
    unittest.main()
