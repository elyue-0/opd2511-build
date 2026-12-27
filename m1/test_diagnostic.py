"""Portable negative controls for the separately linked entry diagnostic."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import diagnostic as d


class EntrySourceTests(unittest.TestCase):
    def test_anchor(self):
        text = d.ANCHOR + "\n\n\tb\t\tcommon_start\n"
        out = d.instrument(text)
        self.assertEqual(out.replace(d.INCLUDE.read_text(), ""), text)
        self.assertLess(out.index("dsb\t\tish"), out.index("_opd_bootstrap_log:"))
        for invalid in ("", text*2, out, text.replace("dsb", "dmb")):
            with self.assertRaises(ValueError):
                d.instrument(invalid)

    def test_no_intervention_on_drift(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t)/"start.s"
            p.write_text("wrong file\n")
            with self.assertRaises(ValueError):
                d.prepare(p)
            self.assertEqual(p.read_text(), "wrong file\n")
            with patch.object(d, "INCLUDE", p), self.assertRaises(ValueError):
                d.instrument(d.ANCHOR + "\n\n\tb\t\tcommon_start\n")

    @patch("diagnostic.subprocess.run")
    def test_selective_relink(self, run):
        with patch.dict("os.environ", GITHUB_EVENT_NAME="workflow_dispatch"):
            self.assertFalse(d.requested())
            run.assert_not_called()
        with patch.dict("os.environ", GITHUB_EVENT_NAME="push"):
            for code, want in [(0, False), (1, True)]:
                run.return_value.returncode = code
                self.assertIs(d.requested(), want)
            run.return_value.returncode = 128
            with self.assertRaises(ValueError):
                d.requested()


if __name__ == "__main__":
    unittest.main()
