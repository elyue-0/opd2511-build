"""Static registration checks. All negative controls are in-memory data only."""
from hashlib import sha256
import json
import os
from pathlib import Path
import unittest

from . import storage_contract as c

CAPTURES = os.environ.get("OPD_ROOT_PATH_CAPTURES")
RECEIPT = "31d4c5d94410ada8ad8f56126929a78bd7fe9fdc6acb56264ee3ead4436cd270"


def clients():
    meta = {k: dict(IOKitPersonalities={}) for k in c.SELECT}
    for bid, name, provider in c.CLIENTS:
        meta[bid]["IOKitPersonalities"][name] = dict(
            IOProviderClass=provider, IOResourceMatch="IOBSD", CFBundleIdentifier=bid)
    meta[c.ZLIB]["IOKitPersonalities"][c.ZLIB].update(
        {"com.apple.AppleFSCompression.providesType" + str(n): True for n in c.TYPES})
    return meta


class Controls(unittest.TestCase):
    def test_required_clients(self):
        c.resources(clients())
        for bid, name, _ in c.CLIENTS:
            for key in ("IOProviderClass", "IOResourceMatch", "CFBundleIdentifier"):
                meta = clients()
                meta[bid]["IOKitPersonalities"][name][key] = "Other"
                with self.subTest(name=name, key=key), self.assertRaisesRegex(ValueError, "IOBSD"):
                    c.resources(meta)

    def test_declared_types(self):
        for kind in c.TYPES:
            for bad in (False, 1):
                meta = clients()
                key = "com.apple.AppleFSCompression.providesType" + str(kind)
                meta[c.ZLIB]["IOKitPersonalities"][c.ZLIB][key] = bad
                with self.subTest(kind=kind, bad=bad), self.assertRaisesRegex(ValueError, "type"):
                    c.resources(meta)

    def test_relocations_keep_the_same_provider(self):
        def row(dest, owner=c.KERNEL, symbol="_vfs_fsadd", attrs=1):
            return {}, {8: (c.APFS, symbol, owner, "__TEXT_EXEC", True, attrs, dest)}, {}, {}

        self.assertEqual(c.compare(row(16), row(32)), 1)
        for other in (row(32, c.ZLIB), row(16, attrs=2), row(32, symbol="_vfs_fsremove")):
            with self.assertRaisesRegex(ValueError, "identities"):
                c.compare(row(16), other)
        with self.assertRaisesRegex(ValueError, "module target"):
            c.compare(row(16, c.STORAGE), row(32, c.STORAGE))


@unittest.skipUnless(CAPTURES, "requires pinned filesets and historical EL1 stops")
class Original(unittest.TestCase):
    def test_originals(self):
        result = c.review(Path(CAPTURES))
        self.assertEqual(sha256((json.dumps(result, indent=2, sort_keys=True)+"\n").encode()).hexdigest(),
                         RECEIPT)
        modules = result["storage_modules"]
        self.assertEqual(sum(sum(m["imports"].values()) for m in modules.values()), 894)
        self.assertEqual(sum(m["initializers"] for m in modules.values()), 17)
        self.assertEqual(result["relocated_xnu_targets"], 717)
        self.assertEqual(result["verified_kernel_calls"], 10)
        self.assertEqual(len(result["historical_observations"]), 4)
        self.assertIn("_vfstbllist", result["changed_entry_addresses"])
        self.assertNotIn("_decompressors", result["changed_entry_addresses"])
        for field in ("candidate_mount_return", "candidate_runtime_registration"):
            self.assertIsNone(result[field])

    def test_old_image_is_ineligible_as_new(self):
        with self.assertRaises(ValueError):
            c.inspect(c.OLD, c.CURRENT)


if __name__ == "__main__":
    unittest.main()
