"""Exercise selection and process handling using synthetic output only."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from build_host import regress as r


class Selection(unittest.TestCase):
    @patch.object(r.subprocess,"run")
    def test_default_is_passive(self,launch):
        report = r.report(Path.cwd())
        names = [row["module"] for row in report["rows"]]
        self.assertEqual(len(set(names)),len(names))
        self.assertTrue(all(row["status"]=="listed" for row in report["rows"]))
        self.assertTrue(all("discover" not in row["command"] for row in report["rows"]))
        self.assertEqual(report["passed_cases"],0)
        self.assertEqual(set(report["groups"]),set(r.GROUPS))
        if report["quick"] is not None:
            self.assertFalse(report["quick"]["unmapped"])
        launch.assert_not_called()

    def test_quick_is_not_authority(self):
        script = """run_group hello python3 -B -m unittest -v build_replay.test_catalog new.test_unknown
run_group m1 m1_tests
run_group x python3 -B -m pid1_trace.test_reason"""
        self.assertEqual(r.quick_coverage(script),dict(explicit=3,unmapped=["new.test_unknown"]))
        self.assertNotIn("new.test_unknown",r.HOST)

    @patch.object(r.subprocess,"run")
    def test_manual_groups_never_run(self,launch):
        for group in r.LIST_ONLY:
            with self.assertRaises(ValueError):
                r.report(Path.cwd(),group=group,run=True)
        for name in ("pid1_trace.test_el0","entry_cpu.test_audit","build_replay.test_object_cache",
                     "build_replay.quick","unittest",";","../unknown"):
            with self.assertRaises(ValueError):
                r.execute(name,Path.cwd())
        launch.assert_not_called()

    def test_cwd_and_scripts(self):
        for name in ("m1.test_cache","graphics_stack.test_graphics"):
            folder,argv = r.command(name)
            self.assertEqual(folder,name.split(".")[0])
            self.assertEqual(argv,["python3","-B","-m","unittest","-v",name.split(".")[1]])
        self.assertEqual(r.command("pid1_trace.test_reason"),
                         (".",["python3","-B","-m","pid1_trace.test_reason"]))
        self.assertIn("handoff.test_modules",r.HOST)

    @patch.object(r.subprocess,"run")
    def test_changed_test_is_not_run(self,launch):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            p = root/"build_host/test_budget.py"
            self.assertEqual(r.execute("build_host.test_budget",root)["status"],"missing_or_redirected")
            p.parent.mkdir()
            p.write_text("pass\n")
            self.assertEqual(r.execute("build_host.test_budget",root)["status"],"review_required")
            p.unlink()
            p.symlink_to(Path(__file__).resolve())
            self.assertEqual(r.execute("build_host.test_budget",root)["status"],"missing_or_redirected")
        launch.assert_not_called()

    @patch.object(r,"execute")
    def test_independent_commands(self,launch):
        launch.side_effect = [dict(status="timeout")]+[dict(status="pass",cases=2)]*(len(r.HOST)-1)
        result = r.report(Path.cwd(),run=True)
        self.assertEqual([call.args[0] for call in launch.call_args_list],list(r.HOST))
        self.assertEqual(result["passed_cases"],2*(len(r.HOST)-1))
        self.assertEqual(result["groups"]["host"]["timeout"],1)

    def test_zero_and_skipped_counts(self):
        def status(text,rc=0):
            return r.outcome(subprocess.CompletedProcess([],rc,stdout=text))["status"]
        positive = "Ran 1 test in 0.01s\n\nOK\n"
        self.assertEqual(status(positive),"pass")
        for output in (positive.replace("1 test","0 tests"),positive*2,
                       positive.replace("OK","OK (skipped=1)"),"OK\n",""):
            self.assertEqual(status(output),"incomplete")
        self.assertEqual(status(positive,1),"incomplete")


if __name__=="__main__":
    unittest.main()
