from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from archive_budget import failure_inventory as f


class FailureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.trace = self.root / f.TRACE
        self.trace.mkdir(parents=True)
        self.report = dict(status="HOLD", reason=f.REASON, physical_handoff="HOLD",
                           boot_demonstrated=False, uefi_used=True, kernel_sha256=f.bsd.RECOVERY.kernel,
                           ram_fixture=dict(sha256=f.bsd.RECOVERY.volume),
                           advance=dict(status="QEMU_BSD_INIT_ENTRY", stop="_bsd_init"))
        raw = json.dumps(self.report).encode()
        (self.trace / f.HEADER).write_bytes(raw)
        self.child = self.trace / "args.json"
        self.child.write_bytes(b"[]")
        self.members = {f.TRACE + "/" + f.HEADER: sha256(raw).hexdigest(),
                        f.TRACE + "/args.json": sha256(b"[]").hexdigest()}
        self.fake = patch.multiple(f, declarations=lambda: self.members, COUNT=2, TOTAL=len(raw) + 2,
                                   FAILURE=sha256(raw).hexdigest())

    def test_real_index_is_disjoint_from_replays(self):
        members = f.declarations()
        self.assertEqual(len(members), 686)
        self.assertEqual(len(set(members.values())), 587)
        self.assertEqual(f.bsd.sums(members), f.INDEX.read_bytes())
        self.assertEqual(members[f.TRACE + "/failure.json"], f.FAILURE)
        for path in members:
            self.assertEqual(str(Path(path).parent), f.TRACE)
            self.assertNotIn(Path(path).name, ("result.json", "nonce", "BOOTAA64.EFI"))

    def test_untrusted_index_never_selects_members(self):
        index = self.root / "tampered.sha256"
        index.write_bytes(f.INDEX.read_bytes().replace(b"failure.json", b"another.json"))
        with patch.object(f, "INDEX", index), self.assertRaisesRegex(ValueError, "digest"):
            f.declarations()

    def test_verified_failure_is_still_not_replayable(self):
        with self.fake, redirect_stdout(io.StringIO()) as out:
            f.main([str(self.root), "--isolated", "--check"])
        result = json.loads(out.getvalue())
        self.assertIs(result["replayable"], False)
        self.assertIs(result["boot_demonstrated"], False)
        self.assertEqual((result["status"], result["reason"]), ("HOLD", f.REASON))

    def test_refuse_complete_or_altered_scope_even_after_rehash(self):
        for changes in (dict(files={}), dict(status="PASS"), dict(boot_demonstrated=True),
                        dict(physical_handoff="PASS"), dict(reason="other"), dict(root_follow={})):
            raw = json.dumps(dict(self.report, **changes)).encode()
            with patch.object(f, "FAILURE", sha256(raw).hexdigest()), self.assertRaisesRegex(ValueError, "scope"):
                f.check_scope(raw)

    def test_extra_result_missing_record_and_alias_fail(self):
        with self.fake:
            extra = self.trace / "result.json"
            extra.write_bytes(b"{}")
            with self.assertRaises(ValueError):
                f.checked_failure(self.root)
            extra.unlink()
            self.child.unlink()
            with self.assertRaises(ValueError):
                f.checked_failure(self.root)
            self.child.symlink_to(self.trace / f.HEADER)
            with self.assertRaises(ValueError):
                f.checked_failure(self.root)

    def test_missing_scope_is_rejected_before_output(self):
        self.child.write_bytes(b"{}")
        with self.fake, redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit):
                f.main([str(self.root), "--failure-sums"])
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn(str(self.root), err.getvalue())

    def test_isolated_export_may_not_include_other_observations(self):
        with self.fake:
            (self.root / f.bsd.RECOVERY.trace).mkdir()
            self.assertEqual(f.checked_failure(self.root), self.members)
            with self.assertRaises(ValueError):
                f.checked_failure(self.root, isolated=True)

    @unittest.skipUnless(os.getenv("OPD_FAILURE_SOURCE"), "set OPD_FAILURE_SOURCE to the pinned workspace")
    def test_retained_original(self):
        members = f.checked_failure(os.environ["OPD_FAILURE_SOURCE"])
        self.assertEqual(f.bsd.sums(members), f.INDEX.read_bytes())


if __name__ == "__main__":
    unittest.main()
