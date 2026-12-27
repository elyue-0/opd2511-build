"""Offline controls with synthetic metadata only."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from . import m3_replay as replay
from . import plan


def digest(data):
    return sha256(data).hexdigest()


def metadata():
    tmp = replay.OLD + "/" + replay.TRACE + "/tmpjcqa69su"
    fw = replay.OLD + "/" + replay.FW
    args = replay.encode(["qemu-system-aarch64", "-bios", fw, "-drive",
                          f"if=none,format=raw,file={tmp}/esp.raw,id=e,readonly=on",
                          "-qmp", f"unix:{tmp}/q,server=on,wait=off",
                          "-gdb", f"unix:{tmp}/g,server=on,wait=off"])
    platform = replay.encode({"options": ["-bios", fw]})
    result = replay.encode({
        "files": {"args.json": digest(args), "platform.json": digest(platform)},
        "efi_image": replay.OLD + "/" + replay.EFI,
        "efi_sha256": replay.PINS[replay.EFI], "kernel_sha256": replay.PINS[replay.KERNEL],
        "firmware_sha256": replay.PINS[replay.FW], "boot_demonstrated": False,
    })
    return result, args, platform


class RelocationTests(unittest.TestCase):
    def test_projection_is_narrow_and_reversible(self):
        original = metadata()
        root = Path("/var/tmp/new-archive")
        with patch.object(replay, "REPORT", digest(original[0])):
            projected = replay.project(*original, root)
        self.assertEqual(set(projected), {"result.json", "args.json", "platform.json"})
        self.assertNotIn(replay.OLD.encode(), b"".join(projected.values()))
        report = json.loads(projected["result.json"])
        self.assertEqual(report["efi_image"], str(root / replay.EFI))
        self.assertFalse(report["boot_demonstrated"])
        for name, expected in report["files"].items():
            self.assertEqual(digest(projected[name]), expected)
        self.assertEqual(metadata(), original)

    def test_changes_to_any_original_are_rejected(self):
        original = metadata()
        with patch.object(replay, "REPORT", digest(original[0])):
            for index in range(3):
                changed = list(original)
                changed[index] += b" "
                with self.subTest(index=index), self.assertRaises(ValueError):
                    replay.project(*changed, Path("/var/tmp/new-archive"))

    def test_path_mismatch_is_rejected_even_with_consistent_hashes(self):
        raw, cmd, config = metadata()
        cmd = cmd.replace(b"readonly=on", b"readonly=off")
        report = json.loads(raw)
        report["files"]["args.json"] = digest(cmd)
        raw = replay.encode(report)
        with patch.object(replay, "REPORT", digest(raw)), self.assertRaises(ValueError):
            replay.project(raw, cmd, config, Path("/var/tmp/new-archive"))

    def test_public_marker_must_be_same_decimal_bytes(self):
        n = 10**19 + 1
        replay.public_marker(str(n).encode(), {"nonce": hex(n)})
        for other in (str(n+1).encode(), str(n).encode()+b"\n", b"", b"x" * 20):
            with self.assertRaises(ValueError):
                replay.public_marker(other, {"nonce": hex(n)})

    def test_exact_dependency_names_match_plan(self):
        listed = {k + "/" + item for k, names in plan.AUX.items()
                  if k == plan.M3 or k.startswith(plan.M3 + "/") for item in names}
        self.assertEqual(listed, {name for name in replay.PINS if name.startswith(replay.HANDOFF + "/")})
        self.assertEqual(len(listed), 4)
        self.assertEqual(plan.TRACE, replay.TRACE)

    def test_replay_cannot_use_original_root(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(replay, "OLD", folder):
            with self.assertRaises(ValueError):
                replay.checked_root(folder)

    def test_no_missing_efi_fallback_or_linked_efi(self):
        with tempfile.TemporaryDirectory() as folder:
            local = Path(folder)
            with self.assertRaises(FileNotFoundError):
                replay.pinned(local, replay.EFI, replay.PINS[replay.EFI])
            other = local / "other"
            other.write_bytes(b"sample")
            image = local / replay.EFI
            image.parent.mkdir(parents=True)
            image.symlink_to(other)
            with self.assertRaises(ValueError):
                replay.pinned(local, replay.EFI, digest(b"sample"))

    def test_observer_requires_a_local_open_and_rejects_old_file(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            old = root / "old"
            old.mkdir()
            local = root / "local"
            script = root / "probe.py"
            local.write_bytes(b"local")
            (old / "efi").write_bytes(b"old")
            for code, success in (("open('local','rb').read()", True),
                                  ("pass", False), ("open('old/efi','rb').read()", False)):
                script.write_text(code)
                cmd = [sys.executable, "-I", "-B", "-c", replay._OBSERVE, str(old), str(local), str(script)]
                proc = subprocess.run(cmd, cwd=root, capture_output=True)
                self.assertEqual(proc.returncode == 0, success)


if __name__ == "__main__":
    unittest.main()
