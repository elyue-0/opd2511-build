"""Controls for the pinned Noble metadata and optional real snapshot."""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from archive_budget import noble_index as noble
from offline.apfs_fixture import packages as pkg


FOLDER = Path(os.environ.get(pkg.NOBLE_ENV, str(pkg.WORK.parent/noble.FOLDER)))


class Bounds(unittest.TestCase):
    def test_inventory(self):
        self.assertEqual(sum(n for n, _ in pkg.NOBLE_PINS.values()), 15297333)
        self.assertEqual(len(noble.manifest().splitlines()), 3)
        self.assertEqual(sha256(noble.manifest()).hexdigest(),
                         "24b67b84b64e373f1c07d3994861b1e17e982d35c50067550bed2f1ae34eceb3")

    def test_no_fallback_or_apt_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            for selected, offline in (("", True), ("relative", True), (tmp, False)):
                with patch.dict(os.environ, {pkg.NOBLE_ENV: selected}), self.assertRaises(ValueError):
                    pkg.unpack(work, offline)
            with patch.dict(os.environ, {pkg.NOBLE_ENV: tmp}), self.assertRaises(FileNotFoundError):
                pkg.unpack(work, True)

    def test_links_size_and_mutation_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"sample"
            expected = (3, sha256(b"abc").hexdigest())
            for contents in (b"abcd", b"abd", b"ab"):
                path.write_bytes(contents)
                with self.assertRaises(ValueError):
                    pkg.pinned_bytes(path, expected)
            path.write_bytes(b"abc")
            link = path.with_name("link")
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                pkg.pinned_bytes(link, expected)
            path.with_name("duplicate").hardlink_to(path)
            with self.assertRaises(ValueError):
                pkg.pinned_bytes(path, expected)


@unittest.skipUnless(FOLDER.is_dir(), "Noble snapshot unavailable")
class Receipt(unittest.TestCase):
    def test_exact_records_without_system_apt(self):
        with patch.object(pkg, "PREFIX", "/absent/apt/"), \
                patch.object(pkg, "KEYRING", Path("/absent/keyrings")/pkg.KEYRING.name):
            records = pkg.trusted_index(archive=FOLDER)
        self.assertEqual({k: v[1] for k, v in records.items()}, {
            "apfsprogs_0+git20231203+ds-1_amd64.deb": 85504,
            "libbfio1_20170123-6_amd64.deb": 306460,
            "libfsapfs1t64_20201107-1.1build2_amd64.deb": 500778,
            "python3-fsapfs_20201107-1.1build2_amd64.deb": 362310})

    def test_signed_message_is_checked_by_real_gpgv(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp)/"InRelease"
            raw = (FOLDER/"InRelease").read_bytes()
            self.assertEqual(raw.count(b"Suite: noble\n"), 1)
            release.write_bytes(raw.replace(b"Suite: noble\n", b"Suite: other\n"))
            with self.assertRaises(subprocess.CalledProcessError):
                pkg.signed_record(release, FOLDER/pkg.KEYRING.name)

    def test_changed_local_transport_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name in pkg.NOBLE_PINS:
                shutil.copyfile(FOLDER/name, folder/name)
            with (folder/pkg.LOCAL_XZ).open("r+b") as stream:
                first = stream.read(1)
                stream.seek(0)
                stream.write(bytes([first[0] ^ 1]))
            with self.assertRaisesRegex(ValueError, "Noble digest"):
                pkg.trusted_index(archive=folder)


if __name__ == "__main__":
    unittest.main()
