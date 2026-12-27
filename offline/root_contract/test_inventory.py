"""Inventory controls use immutable local files and in-memory metadata variations."""
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import plistlib
import unittest
import zipfile

from offline.root_contract import inventory as inv

STOCK = inv.pid1.inputs.APPLE
RECEIPT = os.environ.get("OPD_RESTORE_RECEIPT")
DISK = os.environ.get("OPD_RESTORE_RAMDISK")


@unittest.skipUnless((STOCK / "BuildManifest.plist").is_file() and
                     (STOCK / "kernel.im4p").is_file(), "local reviewed manifest and kernel required")
class Inventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = inv.pid1.inputs.regular(STOCK / "BuildManifest.plist", 48 << 20)
        cls.doc = plistlib.loads(cls.raw)
        cls.spec = inv.roles(cls.doc)
        selected = inv.pid1.identity(cls.doc)
        cls.row, = (x for x in cls.doc["BuildIdentities"] if x["Manifest"] is selected)

    def test_variant_before_array_index(self):
        records = [r for r in reversed(self.doc["BuildIdentities"])
                   if r["Info"]["DeviceClass"] == "k114cap"]
        self.assertEqual(len(records), 3)
        self.assertEqual(inv.roles(self.doc | {"BuildIdentities": records}), self.spec)
        for seq in (records[:2], records + [self.row]):
            with self.assertRaisesRegex(ValueError, "identity"):
                inv.roles(self.doc | {"BuildIdentities": seq})
        for key, value in (("ProductVersion", "0"), ("SupportedProductTypes", [])):
            with self.assertRaisesRegex(ValueError, "product"):
                inv.roles(self.doc | {key: value})

    def test_missing_role_declarations(self):
        for role, key, value in (("RestoreKernelCache", "Img4PayloadType", "krnl"),
                                 ("RestoreTrustCache", "Img4PayloadType", None),
                                 ("RestoreTrustCache", "IsLoadedByiBoot", False),
                                 ("KernelCache", "Personalize", False)):
            row = deepcopy(self.row)
            row["Manifest"][role]["Info"][key] = value
            with self.subTest(role=role, key=key), self.assertRaises(ValueError):
                inv.roles(self.doc | {"BuildIdentities": [row]})

    def test_ordinary_kernel_cannot_fill_two_roles(self):
        kernel = STOCK / "kernel.im4p"
        with inv.regular(kernel, inv.LIMITS["KernelCache"]) as (stream, size):
            actual = inv.sample(stream, size, self.spec)
        self.assertEqual(actual["matching_originals"], ["KernelCache"])
        self.assertEqual(actual["header_hint"], {"marker": "IM4P", "type": "krnl"})
        self.assertEqual(self.spec["KernelCache"]["path"], self.spec["RestoreKernelCache"]["path"])
        self.assertNotEqual(self.spec["KernelCache"]["digest"], self.spec["RestoreKernelCache"]["digest"])
        with inv.regular(kernel, inv.LIMITS["KernelCache"]) as (stream, n):
            head = stream.read(24)
        self.assertIsNone(inv.header_hint(head, n - 1))
        self.assertIsNone(inv.header_hint(head[:4], n))
        with self.assertRaisesRegex(ValueError, "truncated"):
            inv.sample(io.BytesIO(head), size, self.spec)
        self.assertEqual(inv.sample(io.BytesIO(head), len(head), self.spec)["matching_originals"], [])

    def test_incomplete_local_archive(self):
        # No boot member is created, even as a test fixture.
        with zipfile.ZipFile(io.BytesIO(), "w") as archive:
            with self.assertRaisesRegex(ValueError, "missing or duplicate"):
                inv.zip_inventory(archive, self.spec)

    @unittest.skipUnless(RECEIPT and DISK, "set OPD_RESTORE_RECEIPT and OPD_RESTORE_RAMDISK for originals")
    def test_real_receipt_and_failures(self):
        path = Path(RECEIPT)
        result = inv.inventory(STOCK, ramdisk=Path(DISK), receipt=path)
        self.assertEqual(result["matching_originals"], ["KernelCache", "RestoreRamDisk", "RestoreTrustCache"])
        self.assertEqual(result["unconfirmed_roles"], ["RestoreKernelCache"])
        self.assertEqual(result["trust_cache_loaded"], "not assessed")
        self.assertEqual(set(result["code_directory_membership"].values()), {"not assessed"})
        for key in ("whole_ipsw_verified", "local_zip_members_checked", "im4m_verified",
                    "personalization_verified", "execution_authorized_by_inventory"):
            self.assertIs(result[key], False)
        record = json.loads(inv.pid1.inputs.regular(path, 1 << 20))
        for change in ("crc", "offset", "path", "identity", "sha384", "file"):
            fake = deepcopy(record)
            if change in ("identity", "sha384"):
                fake[change] = None
            elif change == "path":
                fake["items"][inv.COMPANION][change] = inv.RAMDISK
            elif change == "offset":
                fake["items"][inv.COMPANION][change] = fake["items"][inv.KERNEL]["offset"]
            else:
                fake["items"][inv.COMPANION][change] += 1
            with self.subTest(change=change), self.assertRaises(ValueError):
                inv.receipt_check(fake, self.raw, result["extracted_inputs"], self.spec,
                                  result["range_receipt"]["manifest_identity_index"])


if __name__ == "__main__":
    unittest.main()
