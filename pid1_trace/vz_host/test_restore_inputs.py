"""Input identity, role separation and bounded local archive reading."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import plistlib
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile
from zlib import crc32

from . import restore_inputs as probe


class ArchiveControls(unittest.TestCase):
    def test_member_directory_projection(self):
        stream = BytesIO()
        with ZipFile(stream, "w") as z:
            z.writestr("A/test.txt", b"abc")
        with ZipFile(stream) as z:
            raw = probe.index_bytes(z)
        self.assertEqual(raw, json.dumps([dict(name="A/test.txt", size=3, compressed=3,
                                              crc32=crc32(b"abc"), offset=0)]).encode())
        with self.assertRaisesRegex(ValueError, "directory mismatch"):
            probe.zip_inputs(stream)

    def test_reject_truncated_symlink_and_fifo(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            small = root / "small"
            small.write_bytes(b"abc")
            link = root / "link"
            link.symlink_to(small)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            self.assertEqual(probe.recorded(small, 3, sha256(b"abc").hexdigest()), b"abc")
            for path in (link, fifo, small, root):
                with self.subTest(path=path.name), self.assertRaises(ValueError):
                    probe.complete(path)
            with self.assertRaises(ValueError):
                probe.recorded(link, 3, sha256(b"abc").hexdigest())
            with self.assertRaisesRegex(ValueError, "input drift"):
                probe.recorded(small, 3, sha256(b"abd").hexdigest())

    def test_name_replaced_while_reading(self):
        with TemporaryDirectory() as folder:
            p = Path(folder) / "file"
            p.write_bytes(b"aaa")
            with self.assertRaisesRegex(ValueError, "changed during read"):
                with probe.regular(p, 3) as f:
                    p.rename(p.with_suffix(".old"))
                    p.write_bytes(b"aaa")
                    self.assertEqual(f.read(), b"aaa")

    def test_untrusted_bytes_do_not_reach_parsers(self):
        with self.assertRaisesRegex(ValueError, "input identity"):
            probe.review(b"{", b"bad plist")


@unittest.skipUnless(os.environ.get("OPD_VZ_MANIFEST") and os.environ.get("OPD_VZ_INDEX"),
                     "provide the saved index and manifest")
class SavedInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = probe.recorded(Path(os.environ["OPD_VZ_INDEX"]), probe.INDEX_BYTES, probe.INDEX)
        cls.data = probe.recorded(Path(os.environ["OPD_VZ_MANIFEST"]), probe.MANIFEST_BYTES, probe.MANIFEST)
        cls.entries = {row["name"]: row for row in json.loads(cls.raw)}
        cls.identities = plistlib.loads(cls.data)["BuildIdentities"]

    def test_saved_never_reports_a_file_measurement(self):
        row = probe.review(self.raw, self.data)
        self.assertEqual(row["mode"], "SAVED_INDEX_ONLY")
        self.assertIsNone(row["measured_ipsw_sha256"])
        self.assertFalse(row["apple_authorization_evaluated"])
        self.assertEqual((row["virtual_mac_roles"], row["virtual_mac_members"],
                          row["distinct_packed_bytes"]), (83, 30, 22787171099))
        self.assertEqual([e["index"] for e in row["variants"]], [65, 131, 197])
        self.assertIsNone(row["variants"][2]["restore_disk"])
        self.assertEqual(row["pid1"], "HOLD")

    def test_aliases_require_different_digests(self):
        for slot in (65, 131, 197):
            for normal, restore in probe.PAIRS:
                row = deepcopy(self.identities[slot])
                manifest = row["Manifest"]
                if restore not in manifest or normal not in manifest:
                    continue
                manifest[restore]["Digest"] = manifest[normal]["Digest"]
                with self.subTest(slot=slot, role=restore), self.assertRaisesRegex(ValueError, "distinct"):
                    probe.variant(row, slot, self.entries)

    def test_refuse_crossed_inputs(self):
        row = self.identities[65]
        for slot in (131, 197):
            with self.assertRaisesRegex(ValueError, "identity"):
                probe.variant(row, slot, self.entries)
        for field in ("Personalize", "Trusted"):
            swapped = deepcopy(row)
            role = swapped["Manifest"]["RestoreTrustCache"]
            (role if field == "Trusted" else role["Info"])[field] = False
            with self.assertRaisesRegex(ValueError, "personalization"):
                probe.variant(swapped, 65, self.entries)
        swapped = deepcopy(row)
        swapped["Manifest"]["RestoreTrustCache"] = self.identities[131]["Manifest"]["RestoreTrustCache"]
        with self.assertRaisesRegex(ValueError, "companion"):
            probe.variant(swapped, 65, self.entries)
        remaining = self.entries.copy()
        remaining.pop("kernelcache.release.vma2")
        with self.assertRaisesRegex(ValueError, "declaration"):
            probe.variant(row, 65, remaining)


if __name__ == "__main__":
    unittest.main()
