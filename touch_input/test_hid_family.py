"""Read-only public symbol and compile boundary tests for the pinned touch objects."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from . import hid_family as hid


class FamilyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stage = hid.SDK/"audit3"
        cls.report = hid.run(cls.stage)

    def test_real_provider(self):
        report = self.report
        provider = report["provider"]
        self.assertEqual((report["fileset_count"],provider["arch"],provider["version"]),(370,"arm64e","2.0.0"))
        self.assertEqual(provider["uuid"],"80a0d112-be32-37ac-a58e-70e2e290c596")
        self.assertEqual(len(provider["unique_strong_matches"]),76)
        self.assertEqual(report["admission"],"HOLD")
        self.assertFalse(report["linked"] or report["signature_checked"])

    def test_kpi_scope(self):
        dep = self.report["family_dependencies"]
        self.assertEqual((len(dep["versions"]),dep["distinct_strong"]),(19,745))
        self.assertEqual(dep["missing_declared_m1_kpi"],dep["missing_any_m1_kpi"])
        self.assertEqual(len(dep["missing_any_m1_kpi"]),196)
        self.assertTrue(all("_RESERVED" in name for name in dep["missing_any_m1_kpi"]))
        self.assertEqual((dep["m1_kpi_versions"],dep["stock_kpi_versions"]),(["25.5.0"],["27.3.0"]))
        for row in dep["modules"].values():
            self.assertFalse(row["absent_m1_external"])
            self.assertEqual(row["stock_declared"],row["strong"])
            self.assertLess(row["m1_declared"],row["strong"])

    def test_original_platform_selection(self):
        platform = self.report["platform_selection"]
        self.assertFalse(platform["applied_to_m1"])
        self.assertEqual(platform["absent_family"],[])
        self.assertEqual(platform["absent_direct"],self.report["six_objects"]["m1_gap_except_reserved"])
        by_type = platform["arm64_macos_only"]
        self.assertEqual(by_type["IOKit"],dict(family=152,direct=80))
        self.assertEqual(by_type["Libkern"],dict(family=40,direct=32))
        self.assertEqual(by_type["Private"],dict(family=4,direct=0))

    def test_distinct_symbol_scopes(self):
        group = self.report["six_objects"]
        self.assertEqual((group["distinct_strong"],group["m1_matched"],len(group["m1_unmatched"])),
                         (401,322,79))
        self.assertEqual(len(group["m1_missing_any_kpi"]),116)
        missing = hid.p.FW|{"__GLOBAL__sub_I_NativeHidInput.cpp"}
        self.assertEqual(set(group["projected_m1_plus_names_only"]),missing)
        self.assertEqual(len(group["m1_gap_except_reserved"]),4)
        self.assertEqual(set(group["projected_stock_kernel_plus_family_only"]),
                         missing|set(group["m1_gap_except_reserved"]))

    def test_order_not_inferred_from_span(self):
        table,slots = self.report["table"],self.report["source_slots"]
        self.assertEqual(table["extent_upper_bound"],2696)
        self.assertTrue(table["span_equal"])
        self.assertFalse(table["target_method_order_verified"] or table["target_instance_size_verified"])
        self.assertEqual((slots["total"],slots["family"],slots["m1"],slots["own"]),(334,72,252,10))
        self.assertEqual(self.report["source_order_sha256"],
                         "d3555455c27fcf1ab3b6b53a6c5fdce6146377dc58df33d4b2ccf1f5bdc7375c")

    def test_source_and_wrong_overload(self):
        # Swap two real local getReport overload names only in memory, never in the object.
        with TemporaryDirectory() as tmp:
            source,names,dump = hid.source_probe(self.stage,Path(tmp))
        indices = [i for i,n in enumerate(names) if "IOHIDDevice9getReport" in n]
        self.assertEqual(len(indices),2)
        a,b = indices
        names[a],names[b] = names[b],names[a]
        with self.assertRaisesRegex(ValueError,"overload order"):
            hid.compare_methods(names,dump)
        self.assertFalse(source["provider_object_built"])
        self.assertEqual(source["target_conditional_missing"],"IOKit/coreanalytics/CoreAnalyticsHub.h")
        self.assertEqual(source["source_order"]["family_name_and_arity"],72)


if __name__=="__main__":
    unittest.main()
