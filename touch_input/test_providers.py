"""Regression checks on the symbol audit itself. No firmware, boot or KEXT calls."""
from pathlib import Path
import tempfile
import unittest

from . import providers as audit


class ProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.out=Path(cls.tmp.name)/"primary"
        cls.report=audit.run(cls.out)

    def test_provider_set(self):
        self.assertEqual(set(self.report["original"]["unmatched_strong"]),audit.FW|audit.HID|{audit.LOG})
        group=self.report["logger"]["group"]
        self.assertEqual(len(group["IcelandPlatformPower"]["unmatched_strong"]),14)
        self.assertEqual(set(group["IcelandPowerLog"]["unmatched_strong"]),audit.FW|audit.HID)
        self.assertEqual(group["IcelandPowerLog"]["providers"][audit.LOG],["IcelandPowerLog"])
        self.assertFalse(self.report["linked"] or self.report["hardware_exercised"])
        self.assertEqual(self.report["admission"],"HOLD")

    def test_archive_reproducible(self):
        replica=Path(self.tmp.name)/"replica"
        other=audit.run(replica)
        self.assertEqual(self.report,other)
        for name in ("IcelandPlatformPower.o","IcelandPowerLog.o","libOPDTouchLog.a","providers.json"):
            self.assertEqual((self.out/name).read_bytes(),(replica/name).read_bytes())
        trace=other["logger"]["implementation"]
        self.assertEqual((trace["instructions"],len(trace["relocations"])),(47,12))
        self.assertEqual(trace["code_sha256"],"ea4502fbd33165848bf880f1d34b378e33208ca9c0a6e8b9114759c64fb6a2e6")

    def test_no_duplicate_logger(self):
        both={name:audit.examine((self.out/(name+".o")).read_bytes())[0]
              for name in ("IcelandPlatformPower","IcelandPowerLog")}
        with self.assertRaisesRegex(ValueError,"duplicate strong definition: _iceland_power_log"):
            audit.dependencies(both,set(),"IcelandPowerLog")

    def test_firmware_metadata_boundary(self):
        meta=self.report["firmware"]
        self.assertEqual((meta["recipe_bytes"],meta["archived_payload_bytes"]),(258176,258048))
        self.assertEqual(meta["recipe_bytes"]-meta["archived_payload_bytes"],meta["unqualified_suffix_bytes"])
        self.assertFalse(meta["image_signed_qualified"] or meta["payload_read"] or meta["assembly_generated"])
        with self.assertRaisesRegex(ValueError,"firmware provider definition"):
            audit.firmware_contract("")

    def test_sdk_boundary(self):
        hid=self.report["hid"]
        self.assertEqual(set(hid["symbols"]),audit.HID)
        self.assertFalse(hid["target_family_checked"])
        if hid["status"]=="MISSING_HEADER":
            self.assertEqual(hid["first_missing"],"HIDDriverKit/IOHIDDevice.h")
            self.assertIn("IOHIDDevice.h:38:",(self.out/"preprocess.log").read_text())
            self.assertFalse(hid["object_built"] or hid["initializer_external_verified"])
        else:
            self.assertEqual(hid["status"],"OBJECT_ONLY")
            self.assertTrue(hid["object_built"])


if __name__=="__main__":
    unittest.main()
