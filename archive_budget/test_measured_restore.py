"""Only the explicitly configured fixture test needs local kernel or volume inputs."""
import os
from pathlib import Path
import tempfile
import unittest

from archive_budget import measured_restore as m


class Controls(unittest.TestCase):
    def test_explicit_full_revision(self):
        with tempfile.TemporaryDirectory() as d:
            for rev, tree in (("HEAD", m.TREE), (m.REVISION, "short"), (m.REVISION, "0"*40)):
                with self.subTest(rev=rev, tree=tree), self.assertRaises(ValueError):
                    m.sealed.export(Path(d), revision=rev, tree=tree)
                self.assertEqual(list(Path(d).iterdir()), [])

    def test_unrecognized_reviewer_untouched(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            target = root / "build-ci" / m.APERTURE
            target.parent.mkdir(parents=True)
            target.write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "digest drift"):
                m.install_reviewer(root)
            self.assertEqual(target.read_bytes(), b"other")

    def test_no_stale_proof(self):
        for label, (n, chunks, sha) in m.OUTPUTS.items():
            row = dict(snapshots=n, read_chunks=chunks, output_sha256=sha)
            m.check_output(label, row)
            for key in row:
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, "proof drift"):
                    m.check_output(label, dict(row, **{key: 0}))

    def test_missing_source_rejected_first(self):
        with tempfile.TemporaryDirectory() as d:
            current = Path(d)
            (current / "SHA256SUMS").write_bytes(b"not a checkpoint")
            with self.assertRaisesRegex(ValueError, "digest drift"):
                m.restore(None, current, None, None, None)

    @unittest.skipUnless("OPD_MEASURED_VOLUME" in os.environ, "requires authorized 01:33 inputs")
    def test_replay(self):
        cp = Path(os.environ["OPD_STRICT_CURRENT"])
        old = Path(os.getenv("OPD_STRICT_OLD", cp.parent / "checkpoint-20261227-2130"))
        result = m.restore(old, cp, Path(os.environ["OPD_ENFORCED_MAPPING"]),
                           Path(os.environ["OPD_MEASURED_TREE"]), Path(os.environ["OPD_MEASURED_VOLUME"]))
        self.assertEqual((result["measured_files"], result["shared_files"]), (1057, 5))
        self.assertEqual(result["physical_handoff"], "HOLD")
        self.assertFalse(result["boot_demonstrated"])
        for label, n, count in (("diskless", 14, 322), ("recovery", 15, 735)):
            row = result["results"][label]
            self.assertEqual((row["external_files"], row["evidence_files"]), (n, count))
            self.assertEqual(row["output_sha256"], m.OUTPUTS[label][2])


if __name__ == "__main__":
    unittest.main()
