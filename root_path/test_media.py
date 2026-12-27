"""Read-only regression for the customer App cryptex and its manifest roles."""
from hashlib import sha384
import os
from pathlib import Path
import struct
import unittest
from zlib import crc32

from . import app_seal as seal, app_streams as streams, app_code as code

A07 = os.environ.get("OPD_DESKTOP_MEDIA")
A06 = os.environ.get("OPD_TRUST_MATERIALS")


class Unit(unittest.TestCase):
    def test_padded_tail(self):
        from hashlib import sha256
        h = sha256(b"x".ljust(seal.B, b"\0")).digest()
        self.assertEqual(streams.verify_hashes(b"x", [(0, 1, h)]), 1)
        for data, rows in ((b"z", [(0, 1, h)]), (b"x", []), (b"x", [(0, 1, h), (0, 1, h)]),
                           (b"x", [(1, 1, h)]), (b"x", [(0, 2, h)])):
            with self.assertRaises(ValueError):
                streams.verify_hashes(data, rows)

    def test_chunk_table(self):
        def no_calls(*args):
            self.fail("unexpected decode")
        for a, b in ((0, 9), (8, 8), (8, 10), (7, 9)):
            with self.assertRaisesRegex(ValueError, "chunk table"):
                streams.expand(struct.pack("<II", a, b) + b"x", 1, no_calls)
        with self.assertRaisesRegex(ValueError, "logical size"):
            streams.expand(b"", 6*1024**2 + 1, no_calls)

    def test_extent_overlap_and_holes(self):
        def block(_):
            return bytes(seal.B)
        with self.assertRaisesRegex(ValueError, "overlap"):
            streams.stored({(1, 0): (seal.B, 1), (2, 0): (seal.B, 1)}, block)
        with self.assertRaisesRegex(ValueError, "extent"):
            streams.stored({(1, 1): (seal.B, 1)}, block)

    def test_unpinned_source_and_app(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/"libzbitmap.c").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "source drift"):
                with streams.decoder(Path(tmp)):
                    self.fail("unexpected decoder")
        with self.assertRaisesRegex(ValueError, "whole-image"):
            seal.catalog(b"NXSB", bytes(32))

    def test_record_overlap(self):
        node = bytearray(seal.B)
        struct.pack_into("<HHIHH", node, 32, 6, 0, 1, 0, 4)
        struct.pack_into("<HH", node, 56, 0, seal.B - 68)
        with self.assertRaisesRegex(ValueError, "record bounds"):
            list(seal.pairs(node, 6, 0))


@unittest.skipUnless(A06 and A07, "set OPD_DESKTOP_MEDIA and OPD_TRUST_MATERIALS")
class Original(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from . import media
        cls.media = media
        cls.folder, cls.trust = Path(A07), Path(A06)
        cls.raw = media.inputs.regular(cls.folder/"Cryptex1,AppVolume", 229)
        cls.data = media.inputs.regular(cls.folder/seal.APP, seal.SIZE)
        cls.measure = media.root_measurement(cls.raw, "casy")
        cls.rows, cls.extents, block = seal.catalog(cls.data, cls.measure)
        cls.block = staticmethod(block)
        cls.files, cls.paths, _ = streams.verify(cls.rows, cls.extents, block)
        cls.entries = media.trust.cache_entries(media.inputs.regular(cls.trust/code.TRCA, 4096), code.TRCA)

    def test_report(self):
        report = self.media.review(self.trust, self.folder)
        app = report["app"]
        self.assertEqual(app["executable_signatures"]["cms_checked"], 87)
        self.assertEqual(app["signed_streams"]["data_hashes"], 4824)
        self.assertTrue(app["root_hash_matches_casy"])
        self.assertFalse(report["execution_authorized"] or report["boot_demonstrated"])
        self.assertEqual([key for window in report["media"].values()
                          for key, rec in window["objects"].items() if not rec["bytes_checked"]],
                         ["OS", "Ap,SystemVolumeCanonicalMetadata", "Cryptex1,SystemOS", "BaseSystem"])

    def test_wrong_role_and_receipt(self):
        with self.assertRaisesRegex(ValueError, "root envelope"):
            self.media.root_measurement(self.raw, "isys")
        with self.assertRaisesRegex(ValueError, "root hash"):
            seal.catalog(self.data, self.media.root_measurement(
                self.media.inputs.regular(self.folder/"SystemVolume", 229), "isys"))
        sys = self.media.inputs.regular(self.folder/"SystemVolume", 229)
        with self.assertRaisesRegex(ValueError, "signed identity"):
            self.media.observed(sys, dict(size=229, crc32=crc32(sys)), sha384(self.raw).digest())

    def test_tree_hash(self):
        def mutated(i):
            raw = self.block(i)
            return raw[:512]+bytes([raw[512] ^ 1])+raw[513:] if i == 3066 else raw
        with self.assertRaisesRegex(ValueError, "node hash"):
            seal.file_tree(mutated, 1371, {1371: 3066}, self.measure)

    def test_wrong_file_digest(self):
        rows = list(self.rows)
        index = next(i for i, (key, _) in enumerate(rows) if key[7] >> 4 == 13)
        key, value = rows[index]
        rows[index] = key, value[:-1] + bytes([value[-1] ^ 1])
        with self.assertRaisesRegex(ValueError, "App data hash"):
            streams.verify(rows, self.extents, self.block)

    def test_wrong_code_and_cache(self):
        with self.assertRaisesRegex(ValueError, "cache metadata"):
            code.verify(self.files, self.paths, self.entries[:-1])
        path = min(self.paths)
        data = self.files[path]
        start, = struct.unpack_from(">I", data, 16)
        at = start + 24
        changed = data[:at]+bytes([data[at] ^ 1])+data[at+1:]
        with self.assertRaisesRegex(ValueError, "page hash"):
            code.verify(self.files | {path: changed}, self.paths, self.entries)

    def test_external_metadata(self):
        plist = "/System/Applications/Safari.app/Contents/Info.plist"
        self.assertIn(plist, self.files)
        with self.assertRaisesRegex(ValueError, "metadata mismatch"):
            code.verify(self.files | {plist: b"changed"}, self.paths, self.entries)


if __name__ == "__main__":
    unittest.main()
