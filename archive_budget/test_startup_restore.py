"""Synthetic, local-only controls for the incremental M3 recovery path."""
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from archive_budget import startup_restore as restore
from pid1_trace import trace_pair as pair


def digest(raw):
    return sha256(raw).hexdigest()


class RestoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bundle = self.root/"items.tar.gz"

    def archive(self, items):
        with tarfile.open(self.bundle, "w:gz") as out:
            for name, value in items:
                item = tarfile.TarInfo(name)
                if isinstance(value, tuple):
                    item.type, item.linkname = value
                    out.addfile(item)
                else:
                    item.size = len(value)
                    item.mode = 0o7777
                    out.addfile(item, BytesIO(value))

    def test_source_manifest_is_fixed_and_inputs_are_disjoint(self):
        self.assertEqual(digest(restore.sums(restore.EXTRA)),
                         "d486f0515217a043180d5556ad44ba3bc16a5eb9b5843666691beca3fad49974")
        names = [n for _, group in restore.GROUPS.values() for n in group]
        self.assertEqual(len(names), 15)
        self.assertEqual(set(names), set(restore.COMMON))
        self.assertTrue(set(names).isdisjoint(restore.EXTRA))
        self.assertEqual((len(restore.EXTRA), len(restore.DEBS)), (4, 4))

    def test_extract_only_selected_regular_files(self):
        data = {restore.m3.VOLUME: b"volume", restore.CHECK: b"tool", "other": b"ignored"}
        self.archive(data.items())
        wanted = {k: digest(v) for k, v in data.items() if k != "other"}
        restore.extract(self.root, self.bundle, wanted)
        self.assertFalse((self.root/"other").exists())
        for path, mode in ((restore.m3.VOLUME, 0o400), (restore.CHECK, 0o700)):
            self.assertEqual((self.root/path).read_bytes(), data[path])
            self.assertEqual((self.root/path).stat().st_nlink, 1)
            self.assertEqual(stat.S_IMODE((self.root/path).stat().st_mode), mode)

    def test_refuse_missing_duplicate_link_or_changed_input(self):
        for i, values in enumerate(([], [b"abc", b"abc"], [(tarfile.SYMTYPE, "absent")],
                                    [(tarfile.LNKTYPE, "elsewhere")], [b"drift"])):
            name = f"member-{i}"
            self.archive((name, value) for value in values)
            with self.subTest(index=i), self.assertRaises(ValueError):
                restore.extract(self.root, self.bundle, {name: digest(b"abc")})
            if len(values) <= 1:
                self.assertFalse((self.root/name).exists())

    def test_never_replace_existing_input_or_follow_links(self):
        original = self.root/"pin"
        original.write_bytes(b"original")
        self.archive([("pin", b"new")])
        with self.assertRaises(ValueError):
            restore.extract(self.root, self.bundle, {"pin": digest(b"new")})
        self.assertEqual(original.read_bytes(), b"original")
        (self.root/"alias").symlink_to(self.root, target_is_directory=True)
        for name in ("../unsafe", "/unsafe", "alias/output"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                restore.target(self.root, name)
        self.assertFalse((self.root/"output").exists())

    def test_archive_pair_reads_only_local_efi(self):
        run = restore.m3.capture(True)
        image = self.root/run.efi
        image.parent.mkdir(parents=True)
        image.write_bytes(b"local")
        folder = self.root/run.trace
        folder.mkdir(parents=True)
        report = {"files": {}, "efi_image": restore.m3.OLD+"/"+run.efi, "efi_sha256": digest(b"local")}
        raw = json.dumps(report).encode()
        (folder/"result.json").write_bytes(raw)
        pin = (folder.name, digest(raw), 0, 0, 0)
        fixture = replace(run, report=digest(raw), pins={run.efi: digest(b"local")})
        with (patch.object(pair, "LAB", self.root/"build-ci"),
              patch.object(pair, "PINS", (pair.PINS[0], pin)),
              patch.object(restore.m3, "capture", return_value=fixture)):
            view = pair.load(pin, archive=True)
            self.assertEqual(view.efi, b"local")
            self.assertEqual(view.folder, folder)
            self.assertEqual(view.recorded_folder, Path(restore.m3.OLD)/run.trace)
            image.unlink()
            with self.assertRaises(FileNotFoundError):
                pair.load(pin, archive=True)
            altered = dict(report, efi_image=restore.m3.OLD+"/"+restore.m3.EFI)
            raw = json.dumps(altered).encode()
            (folder/"result.json").write_bytes(raw)
            wrong = (folder.name, digest(raw), 0, 0, 0)
            with (patch.object(pair, "PINS", (pair.PINS[0], wrong)),
                  patch.object(restore.m3, "capture", return_value=replace(fixture, report=digest(raw))),
                  self.assertRaisesRegex(ValueError, "archive EFI binding")):
                pair.load(wrong, archive=True)


if __name__ == "__main__":
    unittest.main()
