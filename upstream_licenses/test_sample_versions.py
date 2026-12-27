"""Offline version and sample binding controls. Mutations are in memory only."""
import json
import unittest

from upstream_licenses import sample_versions as sv

WORK = sv.HERE.parents[1]
CHAIN = WORK / "build-ci/chain"
HAVE_RECORDS = all((WORK / path).is_file() for path, _ in sv.FILES.values())
HAVE_SAMPLES = all((CHAIN / key / "result.json").is_file() for key in sv.SAMPLES)


@unittest.skipUnless(HAVE_RECORDS and HAVE_SAMPLES, "needs the archived five ADTs and six version receipts")
class SampleVersions(unittest.TestCase):
    def setUp(self):
        self.docs = {key: json.loads(sv.locked(WORK, *spec)) for key, spec in sv.FILES.items()}

    def test_report(self):
        result = sv.audit(WORK)
        self.assertEqual(result["status"], "HOLD")
        self.assertIsNone(result["adt_kpi_version"])
        self.assertFalse(result["same_launch_inputs"] or result["guest_abi_verified"])
        self.assertEqual(result["equal_properties"], 27)
        self.assertEqual(len(result["samples"]), 5)
        self.assertEqual(sum(s["ramdisk"] for s in result["samples"].values()), 4)
        self.assertFalse(result["samples"][sv.STRICT]["ramdisk"])
        self.assertEqual(result["versions"]["missing_touch_modules"], [sv.HID, sv.REPORT])

    def test_unsupported_kpi_change(self):
        self.docs["after"]["inputs"]["groups"][sv.PRIVATE]["native_version"] = "27.3.0"
        with self.assertRaisesRegex(ValueError, "version or dependency"):
            sv.contracts(**self.docs)

    def test_claim_hid_module_in_both_closures(self):
        for key in ("history", "strict"):
            names = self.docs[key]["inputs"]["apfs"]["closure"]
            names[names.index("com.apple.iokit.CoreAnalyticsFamily")] = sv.HID
        with self.assertRaisesRegex(ValueError, "HID comparison"):
            sv.contracts(**self.docs)

    def test_replace_touch_minimum_with_storage_minimum(self):
        for r in self.docs["touch"]["family_dependencies"]["versions"]:
            if r["consumer"] == sv.HID and r["provider"] == sv.PRIVATE:
                r["required"] = "18.0.0"
        with self.assertRaisesRegex(ValueError, "HID comparison"):
            sv.contracts(**self.docs)

    def test_consumer_sdk_not_recovery_build(self):
        self.docs["touch"]["provider"]["sdk_build"] = "26C5035r"
        with self.assertRaisesRegex(ValueError, "stock build"):
            sv.contracts(**self.docs)

    def test_unrelated_kc(self):
        self.docs["touch"]["kc_sha256"] = self.docs["after"]["fileset_sha256"]
        with self.assertRaisesRegex(ValueError, "receipt role"):
            sv.contracts(**self.docs)

    def test_swapped_fileset_binding(self):
        with self.assertRaisesRegex(ValueError, "sample identity"):
            sv.sample(CHAIN / sv.STRICT, sv.STRICT, self.docs["history"])

    def test_swapped_sample(self):
        with self.assertRaisesRegex(ValueError, "source changed"):
            sv.sample(CHAIN / "test-mcuwef85", sv.STRICT, self.docs["strict"])

    def test_unreported_clock_change(self):
        props = [sv.sample(CHAIN / key, key, self.docs["strict" if key == sv.STRICT else "history"])[0]
                 for key in sv.SAMPLES]
        props[0]["/cpus/cpu0", "timebase-frequency"] = (24000000).to_bytes(4, "little")
        with self.assertRaisesRegex(ValueError, "ADT delta"):
            sv.differences(props)
