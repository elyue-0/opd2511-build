"""Offline controls with synthetic metadata only."""
from dataclasses import replace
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


def metadata(*, startup=False):
    run = replay.capture(startup)
    tmp = f"{replay.OLD}/{run.trace}/{run.temporary}"
    fw = replay.OLD + "/" + replay.FW
    args = replay.encode(["qemu-system-aarch64", "-bios", fw, "-drive",
                          f"if=none,format=raw,file={tmp}/esp.raw,id=e,readonly=on",
                          "-qmp", f"unix:{tmp}/q,server=on,wait=off",
                          "-gdb", f"unix:{tmp}/g,server=on,wait=off"])
    platform = replay.encode({"options": ["-bios", fw]})
    result = replay.encode({
        "files": {"args.json": digest(args), "platform.json": digest(platform)},
        "efi_image": replay.OLD + "/" + run.efi,
        "efi_sha256": run.pins[run.efi], "kernel_sha256": replay.PINS[replay.KERNEL],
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


class StartupTests(unittest.TestCase):
    def test_independent_profiles_with_ten_shared_dependencies(self):
        legacy, new = replay.capture(False), replay.capture(True)
        self.assertEqual((legacy.trace_files, new.trace_files), (669, 716))
        self.assertEqual((len(legacy.pins), len(new.pins)), (14, 14))
        common = legacy.pins.keys() & new.pins.keys()
        self.assertEqual(len(common), 10)
        self.assertTrue(all(legacy.pins[k] == new.pins[k] for k in common))
        self.assertEqual({k.removeprefix(new.handoff) for k in new.pins.keys()-common},
                         {replay.EFI_SUFFIX, replay.SOURCE_SUFFIX, replay.MAP_SUFFIX, "/nonce"})
        self.assertNotEqual(legacy.pins[legacy.efi], new.pins[new.efi])
        self.assertNotEqual(legacy.report, new.report)

    def test_only_selected_efi_and_scratch_are_rebound(self):
        raw, argv, platform = metadata(startup=True)
        root = Path("/var/tmp/startup")
        run = replay.capture(True)
        with patch.object(replay, "STARTUP_REPORT", digest(raw)):
            moved = replay.project(raw, argv, platform, root, startup=True)
            self.assertEqual(json.loads(moved["result.json"])["efi_image"], str(root/run.efi))
            self.assertIn(str(root/run.trace/run.temporary).encode(), moved["args.json"])
            self.assertNotIn(replay.OLD.encode(), b"".join(moved.values()))
            with self.assertRaises(ValueError):
                replay.project(raw, argv, platform, root)
        legacy, old_args, _ = metadata()
        for name in ("efi_image", "efi_sha256", "args.json"):
            report = json.loads(raw)
            args = argv
            if name == "args.json":
                args = old_args
                report["files"][name] = digest(args)
            else:
                report[name] = json.loads(legacy)[name]
            mixed = replay.encode(report)
            with (self.subTest(name=name), patch.object(replay, "STARTUP_REPORT", digest(mixed)),
                  self.assertRaises(ValueError)):
                replay.project(mixed, args, platform, root, startup=True)

    def test_small_inventory_no_fallback_or_glob(self):
        run = replay.capture(True)
        marker = 10**19 + 7
        trace = {"files": {"stage.bin": digest(b"sample")}, "nonce": hex(marker),
                 "startup_trace": {"stops": dict.fromkeys(range(15)), "device_tree_changed": False,
                                   "supplied_cache": False}}
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            folder = root/run.trace
            folder.mkdir(parents=True)
            (folder/"stage.bin").write_bytes(b"sample")
            data = replay.encode(trace)
            (folder/"result.json").write_bytes(data)
            pins = {}
            for path in run.pins:
                if path.startswith(run.handoff + "/"):
                    content = str(marker).encode() if path.endswith("/nonce") else path.encode()
                    (root/path).parent.mkdir(parents=True, exist_ok=True)
                    (root/path).write_bytes(content)
                    pins[path] = digest(content)
            (root/run.handoff/"unrelated").write_bytes(b"excluded")
            small = replace(run, trace_files=2, pins=pins, report=digest(data))
            with patch.object(replay, "capture", return_value=small):
                _, got = replay.checked_delta(root, startup=True)
                self.assertEqual(set(got), set(pins) | {run.trace+"/stage.bin", run.trace+"/result.json"})
                extra = folder/"unknown.bin"
                extra.write_bytes(b"extra")
                with self.assertRaisesRegex(ValueError, "inventory"):
                    replay.checked_delta(root, startup=True)
                extra.unlink()
                (root/run.efi).write_bytes(b"wrong image")
                with self.assertRaisesRegex(ValueError, "input drift"):
                    replay.checked_delta(root, startup=True)
                (root/run.efi).unlink()
                with self.assertRaises(FileNotFoundError):
                    replay.checked_delta(root, startup=True)
            trace["startup_trace"]["device_tree_changed"] = True
            changed = replay.encode(trace)
            (folder/"result.json").write_bytes(changed)
            with patch.object(replay, "capture", return_value=replace(small, report=digest(changed))):
                with self.assertRaisesRegex(ValueError, "startup observation"):
                    replay.checked_delta(root, startup=True)


if __name__ == "__main__":
    unittest.main()
