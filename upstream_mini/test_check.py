"""Unit controls plus optional integration against the archived public metadata."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from upstream_mini import check as c


class TextControls(unittest.TestCase):
    def test_duplicate_json_field(self):
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            c.parse(b'{"min_updater_version":"2.1.0","min_updater_version":"2.0.0"}')

    def test_modified_bytes_even_when_length_matches(self):
        digest = hashlib.sha256(b"1234").hexdigest()
        assets = {"manifest.json": {"size": 4, "digest": "sha256:" + digest}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "v0.5.3-manifest.json").write_bytes(b"1235")
            with self.assertRaisesRegex(ValueError, "bytes"):
                c.read_text(path, c.LATEST, "manifest.json", assets, digest)

    def test_checksum_controls(self):
        assets = {"LICENSE": {"digest": "sha256:" + "a" * 64}}
        line = b"a" * 64 + b"  LICENSE\n"
        for raw, failure in [(line, "missing checksum"), (line + line, "duplicate"),
                             (line.replace(b"LICENSE", b"../LICENSE"), "unknown"),
                             (line.replace(b"a", b"b"), "checksum LICENSE")]:
            with self.subTest(failure=failure), self.assertRaisesRegex(ValueError, failure):
                c.checksums(raw, assets)

    def test_main_history_and_dependency_pins(self):
        snap = c.parse((c.HERE / "tracking.json").read_bytes())
        ids = [snap["tracks"]["main"]["commit"], "1", "2", "3", snap["tracks"][c.LATEST]["commit"]]
        commits = [{"sha": sha, "parents": [{"sha": parent}]} for sha, parent in zip(ids, ids[1:] + [""])]
        result = c.track(snap, commits)
        self.assertEqual(result["main"]["changed_gitlinks"], ["drivers/AdrenoMetal"])
        self.assertEqual(result[c.LATEST]["changed_gitlinks"], ["drivers/ArmCpu", "drivers/RamBlock"])
        commits[2]["parents"][0]["sha"] = "wrong"
        with self.assertRaisesRegex(ValueError, "ancestry"):
            c.track(snap, commits)


@unittest.skipUnless((c.META / "releases.json").is_file() and c.TEXT.is_dir(), "public capture unavailable")
class PublicCapture(unittest.TestCase):
    def setUp(self):
        self.r = c.parse((c.META / "releases.json").read_bytes())[0]
        self.m = c.parse((c.TEXT / "v0.5.3-manifest.json").read_bytes())
        self.pin = c.parse((c.HERE / "tracking.json").read_bytes())["tracks"][c.LATEST]

    def validate(self):
        return c.manifest(c.LATEST, self.pin, self.m, c.index_assets(self.r, c.LATEST))

    def test_replay(self):
        report = c.audit()
        stats = report["latest_assets"]
        self.assertEqual((stats["total"], stats["manifest"], stats["sums"], len(stats["both"])),
                         (21, 8, 11, 2))
        self.assertFalse(report["signature_verified"])
        self.assertFalse(report["binaries_downloaded_or_verified"])

    def test_companion_collision(self):
        self.m["companions"].append(self.m["companions"][0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.validate()

    def test_missing_companion(self):
        self.m["companions"].pop()
        with self.assertRaisesRegex(ValueError, "component set"):
            self.validate()

    def test_component_size(self):
        self.m["companions"][0]["size"] += 1
        with self.assertRaisesRegex(ValueError, "size or digest"):
            self.validate()

    def test_asset_digest(self):
        src = self.m["source_build"]
        asset = next(a for a in self.r["assets"] if a["name"] == src["source_tarball_asset"])
        asset["digest"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(ValueError, "size or digest"):
            self.validate()

    def test_stale_docs_pin(self):
        self.m["source_build"]["unixnu_commit"] = "ec9c337"
        with self.assertRaisesRegex(ValueError, "source pin"):
            self.validate()

    def test_older_updater(self):
        self.m["min_updater_version"] = "2.0.0"
        with self.assertRaisesRegex(ValueError, "min_updater_version"):
            self.validate()

    def test_root_contents(self):
        self.m["required_root_content_sha256"] = ""
        with self.assertRaisesRegex(ValueError, "root_content"):
            self.validate()

    def test_local_pin_declarations(self):
        self.m["source_build"]["requires_local_firmware_pins"] = []
        with self.assertRaisesRegex(ValueError, "local pin"):
            self.validate()

    def test_release_origin(self):
        self.r["assets"][0]["browser_download_url"] = "https://example.invalid/not-an-asset"
        with self.assertRaisesRegex(ValueError, "asset"):
            self.validate()


if __name__ == "__main__":
    unittest.main()
