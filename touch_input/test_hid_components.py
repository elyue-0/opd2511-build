"""Real arm64e compiler regressions for the public IOHIDFamily sources."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from . import hid_components as c


class ComponentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.out = Path(tmp.name)/"build"
        cls.result = c.run(cls.out)

    def test_concrete_classes(self):
        table = self.result["units"]
        event = table["IOHIDEventSource"]
        self.assertEqual((event["strong"],event["imports"],event["m1_symbols"],event["m1_any_kpi"]),
                         (23,83,83,43))
        self.assertEqual(event["object_sha256"],"289cab3a340733d81bf1e614222f399c4df668f96ea3dde0eceae156e7d4f8a8")
        self.assertEqual(table["IOHIDDebug"]["strong"],1)
        self.assertEqual(self.result["source_comparison"]["slots"],
                         dict(IOHIDEventSource=59,IOHIDAsyncReportQueue=61,IOHIDInterface=322))

    def test_counts_exclude_diagnostic(self):
        strict = self.result["strict"]
        self.assertEqual((strict["strong"],len(strict["required_matches"]),len(strict["required_absent"])),
                         (143,28,48))
        self.assertEqual(len(strict["unresolved_strong"]),98)
        self.assertEqual(strict["absent_from_old_family"],["___dso_handle"])
        self.assertEqual(self.result["with_diagnostic"]["strong"],167)
        self.assertFalse(self.result["linked"] or self.result["abi_qualified"] or
                         self.result["complete_device_built"] or self.result["complete_interface_built"])

    def test_generated_interface(self):
        self.assertTrue(self.result["interface_signature_checked"] and self.result["wrong_report_id_rejected"])
        generated = self.result["units"]["IOHIDInterface.iig"]
        self.assertTrue(generated["diagnostic_only"])
        self.assertEqual((generated["strong"],len(generated["warnings"])),(24,1))
        status = self.result["iig"]
        self.assertFalse(status["strict_success"])
        self.assertEqual(status["generated_required"],9)
        self.assertEqual([s.split("_Impl")[0] for s in status["missing"]],
            ["__ZN14IOHIDInterface21GetElementValues","__ZN14IOHIDInterface24GetSupportedCookies"])
        self.assertEqual(len(self.result["missing_properties"]),5)
        self.assertIn("IOKit/coreanalytics/CoreAnalyticsHub.h",self.result["missing_headers"])

    def test_inherited_order_and_wrong_overload(self):
        device = c.family.source_order((self.out/"DeviceMethods.o").read_bytes(),"IOHIDDevice")
        consumer = c.family.source_order((c.STAGE/"NativeHidInput.o").read_bytes())
        self.assertEqual(c.compare_order(device,consumer)["identical_inherited"],324)
        # Only swap two names in memory. The Mach-O and the public source stay untouched.
        i,j = [n for n,name in enumerate(device) if "IOHIDDevice9getReport" in name]
        device[i],device[j] = device[j],device[i]
        with self.assertRaisesRegex(ValueError,"inherited method ordering"):
            c.compare_order(device,consumer)

    def test_duplicate_provider_rejected(self):
        record = c.p.examine((self.out/"IOHIDDebug.o").read_bytes())[0]
        with self.assertRaisesRegex(ValueError,"nonunique"):
            c.review({"log":record,"duplicate":record},set(),record["defs"],set())


if __name__=="__main__":
    unittest.main()
