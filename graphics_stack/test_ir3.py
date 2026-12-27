"""Offline IR3 staging controls, independent of a source mirror and Apple tooling."""
from pathlib import Path
import os
import subprocess
import tarfile
import tempfile
import unittest

import ir3_apple
from ir3_build import digest, freeze
from ir3_source import git_tree, prepare
from ir3_compile import grid_layout, verify_words
from ir3_pass import extract, PATCHES


class CompilerInputs(unittest.TestCase):
    def test_source_order_modes_and_links_match_git(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            src = root / "src"
            (src / "mesa").mkdir(parents=True)
            (src / "mesa" / "a").write_text("entry")
            (src / "mesa.txt").write_text("record")
            (src / "mesax").write_text("tool")
            (src / "mesax").chmod(0o755)
            (src / "link").symlink_to("mesa/a")
            env = {"PATH": "/usr/bin:/bin", "HOME": str(root), "GIT_CONFIG_NOSYSTEM": "1"}
            def git(*args):
                return subprocess.check_output(["git", "--git-dir=" + str(root / "index"),
                                                "--work-tree=" + str(src), *args], cwd=src, env=env)
            git("init", "-q")
            git("add", "--all")
            stats = dict(files=0, bytes=0)
            measured = git_tree(src, stats).hex()
            self.assertEqual(measured, git("write-tree").strip().decode())
            self.assertEqual(stats["files"], 4)
            (src / "mesax").chmod(0o644)
            self.assertNotEqual(measured, git_tree(src, stats).hex())

    def test_bad_source_header_never_staged(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            archive = root / "test.tar.gz"
            with tarfile.open(archive, "w:gz") as stream:
                stream.addfile(tarfile.TarInfo("wrong-root"))
            with self.assertRaisesRegex(ValueError, "archive source"):
                prepare(archive, root / "mesa")
            self.assertEqual(list(root.iterdir()), [archive])

    def test_cache_key_and_staged_content(self):
        self.assertEqual(digest({"a": 1, "b": 2}), digest({"b": 2, "a": 1}))
        self.assertNotEqual(digest({"options": ["a", "b"]}), digest({"options": ["b", "a"]}))
        with tempfile.TemporaryDirectory() as name:
            dest = Path(name) / "recipe.json"
            freeze(dest, b"before")
            freeze(dest, b"before")
            with self.assertRaisesRegex(ValueError, "cache drift"):
                freeze(dest, b"after")
            self.assertEqual(dest.read_bytes(), b"before")


class WordControls(unittest.TestCase):
    def test_patch_drift(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / next(iter(PATCHES))).write_bytes(b"unexpected patch")
            with self.assertRaisesRegex(ValueError, "digest drift"):
                extract(Path(d))

    def test_guarded_crop(self):
        limits = [65535, 65535, 65535, 1024]
        words = [0, 3391, 2399, 3392, 0x3fffffff]
        dim = (3391, 2399)
        grid = grid_layout(dim, limits, words)
        self.assertEqual(grid["groups"], [212, 150, 1])
        self.assertEqual(grid["skipped"], 5791)
        for bad in ([0, 3391, 2399, 3391, words[-1]], [1, *words[1:]], words[:-1]):
            with self.assertRaises(ValueError):
                grid_layout(dim, limits, bad)
        for i, too_small in enumerate([211, 149, 0, 255]):
            with self.assertRaises(ValueError):
                grid_layout(dim, limits[:i] + [too_small] + limits[i+1:], words)

    def test_decoder_labels_preserve_every_word(self):
        raw = bytes.fromhex("01000000000000000000000000000003") + bytes(8)
        lines = ["0[00000000_00000001] jump #l1", "1[03000000_00000000] l1:",
                 "1[03000000_00000000] end", "2[00000000_00000000] nop"]
        valid = "\n".join(lines)
        self.assertEqual(verify_words(raw, valid),
                         dict(instructions=3, end=1, labels=[1], padding=1))
        for bad in (valid.replace("l1:", "l2:"), valid.replace("#l1", "#l2"),
                    valid.replace("03000000", "03000001", 1), valid.replace("nop", "end"),
                    valid.replace("end", "invalid"), valid.replace(lines[1], lines[1] + "\n" + lines[1]),
                    valid.replace(lines[2] + "\n", ""), "\n".join(lines[:-1]), valid + "\nextra"):
            with self.assertRaises(ValueError):
                verify_words(raw, bad)


class AppleFixture(unittest.TestCase):
    def test_digest_before_opening_zip(self):
        with tempfile.TemporaryDirectory() as name:
            p = Path(name) / "wrong.zip"
            p.write_bytes(bytes(4860))
            with self.assertRaisesRegex(ValueError, "digest drift"):
                ir3_apple.stage(p, p.parent)
            self.assertEqual(list(p.parent.iterdir()), [p])

    def test_grid_shape_matrix(self):
        limits, constants = [65535] * 3 + [1024], [0, 3392, 2400, 0x3fffffff, 0]
        for tile, groups in ((8, [424, 300, 1]), (16, [212, 150, 1])):
            row = grid_layout((3392, 2400), limits, constants, tile=tile)
            self.assertEqual(row["groups"], groups)
            self.assertEqual((row["covered"], row["skipped"], row["last_exclusive_byte"]),
                             (8140800, 0, 32563200))
        for tile in (0, 1, 17, 32):
            with self.assertRaisesRegex(ValueError, "unreviewed local size"):
                grid_layout((3392, 2400), limits, constants, tile=tile)

    @unittest.skipUnless("OPD_SDK_ARTIFACT" in os.environ, "requires the original Apple SDK CI receipt")
    def test_apple_compiler_input(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            row = ir3_apple.stage(Path(os.environ["OPD_SDK_ARTIFACT"]), root)
            self.assertEqual(row["run"], 52151065547)
            data = (root / "apple.mtlb").read_bytes()
            self.assertEqual(ir3_apple.air(data), (root / "apple.bc").read_bytes())
            for offset in (0, 16, 72, 80, 118, 124, 318, 341, 1000, 4003):
                changed = bytearray(data)
                changed[offset] ^= 1
                with self.subTest(offset=offset), self.assertRaises(ValueError):
                    ir3_apple.air(bytes(changed))


if __name__ == "__main__":
    unittest.main()
