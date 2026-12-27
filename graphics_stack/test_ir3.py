"""Offline IR3 staging controls, independent of a source mirror and Apple tooling."""
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
