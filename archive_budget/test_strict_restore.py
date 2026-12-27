"""Synthetic archive controls and an optional four-checkpoint recovery test."""
import gzip
from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import tarfile
import tempfile
import unittest

from archive_budget import strict_restore as restore


def digest(data):
    return sha256(data).hexdigest()


def tar(items):
    output = BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as bundle:
        for name, value in items:
            item = tarfile.TarInfo(name)
            if isinstance(value, bytes):
                item.size = len(value)
                bundle.addfile(item, BytesIO(value))
            else:
                item.type, item.linkname = value
                bundle.addfile(item)
    return output.getvalue()


class Controls(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.source = self.root / "current"
        self.source.mkdir()
        self.view = self.root / "view"
        self.view.mkdir()

    def test_exactly_one_archive_path(self):
        for name in (restore.ARCHIVE, "archives/" + restore.ARCHIVE):
            self.assertEqual(restore.current_member({name: "hash"}), name)
        for names in ([], ["other"], [restore.ARCHIVE, "archives/" + restore.ARCHIVE]):
            with self.subTest(names=names), self.assertRaises(ValueError):
                restore.current_member(dict.fromkeys(names))

    def test_manifest_spellings_and_duplicate_rejection(self):
        h = digest(b"one")
        for name in ("./file", "file"):
            self.assertEqual(restore.manifest(f"{h}  {name}\n".encode()), {"file": h})
        for name in ("../x", "/file", "./", "a/./x", "a//x", "a\\b", "a\x00b", "x\nx"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                restore.manifest(f"{h}  {name}\n".encode())
        with self.assertRaises(ValueError):
            restore.manifest(f"{h}  ./file\n{h}  file\n".encode())

    def test_manifest_hash_and_link_identity(self):
        data = b"0"*64 + b"  a\n"
        file = self.source / "SHA256SUMS"
        file.write_bytes(data)
        self.assertEqual(restore.checkpoint(self.source, digest(data))[0]["a"], "0"*64)
        with self.assertRaises(ValueError):
            restore.checkpoint(self.source, digest(data+b"\n"))
        (self.source / "alias").hardlink_to(file)
        with self.assertRaises(ValueError):
            restore.checkpoint(self.source, digest(data))

    def test_member_set_contents_and_regular_files(self):
        records = [("a", b"first"), ("dir/b", b"second")]
        expected = {k: digest(v) for k, v in records}
        pin = digest(restore.strict.sums(expected))
        def check(items):
            with tarfile.open(fileobj=BytesIO(tar(items)), mode="r:gz") as t:
                return restore.audit_tar(t, 2, pin)
        self.assertEqual(check(records[::-1]), expected)
        for items in (records[:1], records+records[:1], records[:1]*2, [("a", b"other"), records[1]],
                      [("../a", b"first"), records[1]], [("/a", b"first"), records[1]],
                      [("a", (tarfile.SYMTYPE, "dir/b")), records[1]],
                      [("a", (tarfile.LNKTYPE, "dir/b")), records[1]]):
            with self.subTest(items=items), self.assertRaises(ValueError):
                check(items)

    def test_bad_outer_or_inner_hash_never_creates_a_member(self):
        name = restore.ARCHIVE
        raw = tar([(str(i), b"x") for i in range(181)])
        (self.source / name).write_bytes(raw)
        for pin in (digest(b"other"), digest(raw)):
            with self.subTest(pin=pin), self.assertRaises(ValueError):
                restore.load_pair(self.view, self.source, {name: pin})
            self.assertEqual(list(self.view.iterdir()), [])

    def test_expansion_limit(self):
        raw = gzip.compress(b"\0" * ((8 << 20) + 1), compresslevel=1)
        (self.source / restore.ARCHIVE).write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "expansion"):
            restore.load_pair(self.view, self.source, {restore.ARCHIVE: digest(raw)})
        self.assertEqual(list(self.view.iterdir()), [])

    def test_missing_bundle_refused_before_kernel_access(self):
        (self.source / "SHA256SUMS").write_bytes(b"0"*64 + b"  a\n")
        with self.assertRaisesRegex(ValueError, "missing checkpoint bundle"):
            restore.restore(None, None, None, self.source, None, bundle="absent.bundle")


@unittest.skipUnless(os.environ.get("OPD_STRICT_CURRENT"), "requires four private checkpoints")
class Recovery(unittest.TestCase):
    def test_real_recordings(self):
        source = Path(os.environ["OPD_STRICT_CURRENT"])
        old = Path(os.getenv("OPD_STRICT_HISTORY", source.parent))
        result = restore.restore(Path(os.getenv("OPD_STRICT_OLD", old / "checkpoint-20261227-2130")),
                                 old / "checkpoint-20261227-2350", old / "checkpoint-20261228-0022",
                                 source, Path(os.environ["OPD_ENFORCED_KERNEL"]),
                                 current_sha256=os.getenv("OPD_STRICT_SUMS"),
                                 bundle=os.getenv("OPD_STRICT_BUNDLE"))
        self.assertEqual((result["early"], result["advance"], result["shared"]), (59, 122, 5))
        self.assertEqual(result["standalone_bytes"], 6809533)
        self.assertEqual(result["replay_sha256"], restore.RESULTS)
        self.assertFalse(result["boot_demonstrated"])


if __name__ == "__main__":
    unittest.main()
