"""Host controls. Fixture tests read ambient pinned evidence when present."""
from hashlib import sha256
import os
from pathlib import Path
import struct
import tempfile
import unittest

from offline.apfs_fixture import inputs
from . import graph, macho, replay, volume
from .__main__ import inspect

CACHE = inputs.LAB / "restore-inputs-jMztvhRm/141-22079-021.dmg.trustcache"
CHAIN = Path(os.environ.get("OPD_ROOT_PATH_CAPTURES", replay.CHAIN))
REAL = CACHE.is_file() and volume.IMAGE.is_file()


class GraphControls(unittest.TestCase):
    def test_weak_then_required(self):
        rows = {"/a": {"imports": [("weak", "/b"), ("load", "/c")]},
                "/c": {"imports": [("upward", "/b")]}}
        with self.assertRaisesRegex(ValueError, "missing required dependency /b from /c"):
            graph.walk(["/a"], rows.get)

    def test_cycles_and_weak_paths(self):
        rows = {"/a": {"imports": [("reexport", "/b"), ("weak", "/c")]},
                "/b": {"imports": [("load", "/a")]}}
        self.assertEqual(graph.walk(["/a"], rows.get), (rows, ["/c"]))
        self.assertEqual(graph.walk(["/a"], rows.get, include_weak=False), (rows, []))
        with self.assertRaisesRegex(ValueError, "missing required dependency"):
            graph.walk(["/missing"], rows.get)

    def test_paths(self):
        for path in ("@rpath/a", "a", "/a/../b", "/a/.", "/a//b", "/a/\0", "/"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                volume.path_parts(path)

    def test_inline_metadata(self):
        sample = struct.pack("<4sIQB", b"fpmc", 9, 3, 0xcc) + b"abc"
        self.assertEqual(volume.decode_inline(sample, 3), b"abc")
        for other in (sample[1:], sample + b"d", sample.replace(b"\xcc", b"\0"),
                      sample.replace(b"\x09", b"\x04"), sample.replace(b"fpmc", b"cmpf")):
            with self.assertRaisesRegex(ValueError, "inline"):
                volume.decode_inline(other, 3)

    def test_weak_use_marker(self):
        body = struct.pack("<7I", 0x80000018, 32, 28, 0x1a741800, 0, 0, 1) + b"/a\0\0"
        self.assertEqual(macho.dependency(0x80000018, body), "/a")
        with self.assertRaisesRegex(ValueError, "dylib use flags"):
            macho.dependency(0xC, body)
        with self.assertRaisesRegex(ValueError, "padding"):
            macho.dependency(0x80000018, body[:-1] + b"x")

    def test_decoder_identity(self):
        raw = struct.pack("<13Q", *(int(k in (4, 9)) for k in range(13)))
        record = dict(raw=raw.hex(), sha256=sha256(raw).hexdigest())
        self.assertEqual(replay.decoder_ids(record), [4, 9])
        with self.assertRaisesRegex(ValueError, "sample"):
            replay.decoder_ids(record | {"sha256": "0"*64})

    def test_reject_symlink_and_pipe(self):
        with tempfile.TemporaryDirectory() as directory:
            pipe = Path(directory) / "pipe"
            alias = Path(directory) / "alias"
            os.mkfifo(pipe)
            alias.symlink_to(pipe)
            for path in (alias, pipe):
                with self.assertRaisesRegex(ValueError, "regular file"):
                    with volume.open_tree(path):
                        self.fail("nonregular input accepted")

    def test_boot_line(self):
        args = bytearray(0x480)
        cmd = b"-noprogress vc-text=1 -v use_contiguous_hint=0 offline-apfs-load=1 rd=md0"
        args[0x6c:0x6c+len(cmd)] = cmd
        self.assertEqual(replay.boot_command("native19", args), cmd.decode())
        for other in (args[:-1], args.replace(b"md0", b"md1"), args.replace(b"-v ", b"-s ")):
            with self.assertRaisesRegex(ValueError, "command line"):
                replay.boot_command("native19", other)
        with self.assertRaisesRegex(ValueError, "command line"):
            replay.boot_command("scaled24", args)


@unittest.skipUnless(REAL, "requires the pinned APFS and original RestoreTrustCache")
class SignedInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.caches = graph.cache_sets(CACHE)
        cls.path = "/usr/lib/libSystem.B.dylib"
        with volume.open_tree() as (tree, meta):
            cls.blob = tree.read(cls.path, tree.find(cls.path), binary=True)
            cls.meta = meta

    def test_original(self):
        self.assertEqual(self.meta["role"], 0)
        self.assertEqual(self.meta["volume_uuid"], volume.UUID)
        result = macho.analyze(self.blob, self.path, 6, {}, self.caches)
        self.assertEqual(len(result["slices"]), 2)
        self.assertEqual(len(result["imports"]), 39)

    def test_page_drift(self):
        damaged = bytearray(self.blob)
        off, = struct.unpack_from(">I", damaged, 16)
        damaged[off + 16384] ^= 1
        with self.assertRaisesRegex(ValueError, "code page hash"):
            macho.analyze(damaged, self.path, 6, {}, self.caches)

    def test_reject_unrecognized_directory(self):
        with self.assertRaisesRegex(ValueError, "absent from original"):
            macho.analyze(self.blob, self.path, 6, {}, {})

    def test_wrong_kind_or_slice(self):
        with self.assertRaisesRegex(ValueError, "unexpected Mach-O"):
            macho.analyze(self.blob, self.path, 2, {}, self.caches)
        with self.assertRaisesRegex(ValueError, "fat slice bounds"):
            macho.analyze(self.blob[:-1], self.path, 6, {}, self.caches)

    @unittest.skipUnless((CHAIN / "test-mcuwef85").is_dir(), "requires captured ArmVirt runs")
    def test_wrong_method(self):
        with self.assertRaisesRegex(ValueError, "required decompressor slot"):
            replay.capture(CHAIN, "native19", self.meta, [4, 5])

    @unittest.skipUnless((CHAIN / "test-mcuwef85").is_dir(), "requires captured ArmVirt runs")
    def test_real_closures(self):
        output = inspect(CACHE, captures=CHAIN)
        self.assertEqual(output["decmpfs_files"], {4: 216, 9: 77})
        for label, counts in (("pid1_strong", (57, 114, 3133, 0, 114)),
                              ("pid1", (60, 120, 3482, 1, 120)),
                              ("with_services", (215, 430, 37144, 65, 432))):
            row = output["scenarios"][label]
            self.assertEqual((row["mach_o_files"], row["primary_cms_verified"],
                              row["primary_code_pages"], len(row["weak_paths_absent"]),
                              row["all_cache_matches"]["RestoreTrustCache"]), counts)
            self.assertIsNone(row["primary_in_any_compared_customer_role"])
        self.assertEqual(output["scenarios"]["pid1_strong"]["unresolved_external_slots"], {})
        self.assertEqual(output["scenarios"]["pid1"]["unresolved_external_slots"],
                         {"_CodeSignature/CodeResources": 2})
        self.assertFalse(output["boot_demonstrated"])
        for run in output["runs"].values():
            self.assertEqual(run["terminal"], "_panic")
            self.assertFalse(run["el0_observed"])


if __name__ == "__main__":
    unittest.main()
