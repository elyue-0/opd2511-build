"""Host-only boot-file selection and read-only media inventory tests."""
from hashlib import sha256
import json
import os
from pathlib import Path
import plistlib
import struct
import tempfile
import unittest

from . import boot_files as b, clear_inputs as c

MATERIALS = os.environ.get("OPD_TRUST_MATERIALS")
MEDIA = os.environ.get("OPD_DESKTOP_MEDIA")


def fixture(release=None):
    version = dict(zip(b.VERSION_KEYS, b.VERSION))
    if release is not None:
        version["ReleaseType"] = release
    data = {path: b"test" for path in b.SYSTEM}
    data[b.volume.VERSION] = plistlib.dumps(version)
    streams = {path: [(0, 4, sha256(blob.ljust(16384, b"\0")).digest())]
               for path, blob in data.items()}
    # Four full 4 KiB blocks to give each synthetic stream a single primary measurement.
    data = {p: value.ljust(16384, b"\0") if p != b.volume.VERSION else value for p, value in data.items()}
    v = data[b.volume.VERSION]
    streams[b.volume.VERSION] = [(pos, 1, sha256(v.ljust(4096 * (pos or 1), b"\0")).digest())
                                 for pos in (0, 2, 4)]
    return data, streams


class Unit(unittest.TestCase):
    def test_control_and_no_admission(self):
        data, streams = fixture()
        result = b.compare(streams, data.get)
        self.assertTrue(result["sample_matches"])
        self.assertFalse(result["system_seal_checked"] or result["exact_sizes_attested"]
                         or result["accepted_as_root"] or result["boot_authorized"])
        data, streams = fixture("Restore")
        result = b.compare(streams, data.get)
        self.assertTrue(result["version"]["declares_restore"])
        self.assertFalse(result["sample_matches"])

    def test_missing_and_changed(self):
        data, streams = fixture()
        del data[b.volume.LOADER]
        data[b.volume.INIT] = b"bad"
        result = b.compare(streams, data.get)
        self.assertEqual(result["absent"], [b.volume.LOADER])
        self.assertEqual(result["different"], [b.volume.INIT])
        self.assertFalse(result["sample_matches"])
        self.assertFalse(b.compare(streams, {}.get)["sample_matches"])

    def test_version(self):
        v = dict(zip(b.VERSION_KEYS, b.VERSION))
        v["ProductBuildVersion"] = "other"
        self.assertFalse(b.version(plistlib.dumps(v))["product_build_matches"])
        v["ReleaseType"] = 1
        with self.assertRaisesRegex(ValueError, "ReleaseType"):
            b.version(plistlib.dumps(v))

    def test_directory(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            file = root / "sbin" / "launchd"
            file.parent.mkdir()
            file.write_bytes(b"test")
            with b.directory(root) as fd:
                self.assertEqual(b.exported(fd, b.volume.INIT), b"test")
                self.assertIsNone(b.exported(fd, b.volume.LOADER))
                with self.assertRaisesRegex(ValueError, "outside"):
                    b.exported(fd, "/sbin/../launchd")
                file.write_bytes(b"AEA1 test")
                with self.assertRaisesRegex(ValueError, "encrypted"):
                    b.exported(fd, b.volume.INIT)

    def test_unsafe_entries(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            file = root / "sbin" / "launchd"
            file.parent.mkdir()
            other = root / "other"
            other.write_bytes(b"test")
            with b.directory(root) as fd:
                for make in (lambda: file.symlink_to(other), lambda: file.hardlink_to(other),
                             lambda: os.mkfifo(file)):
                    make()
                    with self.assertRaisesRegex(ValueError, "bounded"):
                        b.exported(fd, b.volume.INIT)
                    file.unlink()
                (root / "usr").symlink_to(file.parent, target_is_directory=True)
                with self.assertRaises(OSError):
                    b.exported(fd, b.volume.LOADER)
                with self.assertRaises(OSError), b.directory(root / "usr"):
                    self.fail("symlink entered")

    def test_header(self):
        h = bytes(32) + struct.pack("<4sIQ", b"NXSB", 4096, 1234)
        self.assertEqual(c.header(h, 4096 * 1234), "APFS/NXSB")
        for data in (b"AEA1", h[:36], h):
            with self.assertRaises(ValueError):
                c.header(data, 4096)


@unittest.skipUnless(MEDIA and MATERIALS, "requires original offline 26C5035r material")
class Original(unittest.TestCase):
    def test_input_receipt(self):
        result = c.review(Path(MATERIALS), Path(MEDIA))
        self.assertEqual(len(result["inputs"]), 22)
        self.assertFalse(result["whole_ipsw_verified"] or result["installed_system_verified"])
        # Unreviewed new filenames are advisory, independent of the locked fixture.
        result["unchecked_stock_names_present"] = []
        self.assertEqual(sha256((json.dumps(result, indent=2, sort_keys=True) + "\n").encode()).hexdigest(),
                         "fc9b02f57153f781c9abd152c1a3f79575107fc95a939a3a1d035925665506f7")

    def test_restore_negative(self):
        result = b.review(Path(MATERIALS), Path(MEDIA))
        files = result["boot_files"]
        self.assertTrue(files["version"]["product_build_matches"] and files["version"]["declares_restore"])
        self.assertEqual([len(files[k]) for k in ("measured_matches", "different", "absent")], [5, 5, 5])
        self.assertFalse(files["sample_matches"])
        self.assertEqual(sha256((json.dumps(result, indent=2, sort_keys=True) + "\n").encode()).hexdigest(),
                         "d46f663a47b47dc8476f223125b819ce8af6527da7c3679ee71f3b94b31e0f4b")


if __name__ == "__main__":
    unittest.main()
