"""Manifest and role controls. No images, volumes or new components."""
from hashlib import sha256
import json
import os
from pathlib import Path
import unittest

from . import identity_roles as r

MEDIA = os.environ.get("OPD_DESKTOP_MEDIA")
MATERIALS = os.environ.get("OPD_TRUST_MATERIALS")
PIN = "018caee180c96b8971fa550cc33351d1c0a6e44df81d2d499f744027c2141519"


def entry(name):
    return dict(Digest=bytes(48), Info=dict(Path=name, Personalize=True), Trusted=True)


def triple():
    shared = dict(hardware=("board", 1, 2), normal=("cache", "A"),
                  common={k: (k, "digest") for k in r.IMAGES})
    return dict(erase=dict(shared, restore=("cache", "B"), RestoreRamDisk=("erase", "C"),
                           RestoreTrustCache=("erase.cache", "D")),
                update=dict(shared, restore=("cache", "B"), RestoreRamDisk=("update", "E"),
                            RestoreTrustCache=("update.cache", "F")), customer=shared)


class Controls(unittest.TestCase):
    def test_customer_without_ramdisk(self):
        row = dict(Info=dict(Variant="macOS Customer", RestoreBehavior="Erase"), Manifest={})
        self.assertEqual(r.install_set(row), "customer")
        for role in (r.DISK, r.CACHE, r.KERNEL):
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, "recovery role"):
                r.install_set(dict(row, Manifest={role: entry("file")}))

    def test_separate_update_pair(self):
        row = dict(Info=dict(Variant="Customer Upgrade Install (IPSW)", RestoreBehavior="Update"),
                   Manifest={r.DISK: entry("update.dmg"), r.KERNEL: entry("kernel"),
                             r.CACHE: entry("Firmware/update.dmg.trustcache")})
        self.assertEqual(r.install_set(row), "update")
        row["Manifest"][r.CACHE] = entry("Firmware/erase.dmg.trustcache")
        with self.assertRaisesRegex(ValueError, "pairing"):
            r.install_set(row)

    def test_same_name_is_insufficient(self):
        r.compare_triple(triple())
        for key, val in (("restore", ("cache", "A")), (r.DISK, ("update", "C")),
                         (r.CACHE, ("erase.cache", "F")), ("hardware", ("board", 2, 2))):
            group = triple()
            group["update"][key] = val
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.compare_triple(group)


@unittest.skipUnless(MEDIA and MATERIALS, "requires pinned archive and APFS receipts")
class Original(unittest.TestCase):
    def test_all_identities(self):
        report = r.review(Path(MEDIA), Path(MATERIALS))
        self.assertEqual(sha256((json.dumps(report, sort_keys=True, indent=2)+"\n").encode()).hexdigest(), PIN)
        self.assertEqual((report["identities"], report["products"]), (198, 66))
        images = report["images"]
        self.assertEqual(sum(len(i["companions"]) for i in images.values()), 18)
        update = images["141-22092-021.dmg"]
        self.assertEqual(update["variants"], dict(customer=0, update=66, erase=0))
        self.assertIsNone(update["measured_sha256"])
        self.assertIsNone(update["companions"][0]["measured_sha256"])
        self.assertFalse(report["new_media_verified"])
        self.assertFalse(report["archived_evidence"]["root_accepted"])


if __name__ == "__main__":
    unittest.main()
