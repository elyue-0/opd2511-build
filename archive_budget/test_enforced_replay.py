"""Run synthetic checks by default and opt into the real relocated recording."""
from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from archive_budget import enforced_replay as replay


class BoundaryTests(unittest.TestCase):
    def test_no_live_replay_or_implicit_archived_kernel(self):
        with self.assertRaisesRegex(ValueError, "separate"):
            replay.replay(replay.m3.OLD, Path("unused"))
        with tempfile.TemporaryDirectory() as private:
            root = Path(private).resolve()
            with self.assertRaisesRegex(ValueError, "outside the archive"):
                replay.kernel_input(root, root / "mach.opd2511.standalone")

    def test_inherited_set_has_no_storage_or_kernel_artifacts(self):
        self.assertEqual(len(replay.INHERITED), 5)
        self.assertEqual(sha256(replay.sums(replay.INHERITED)).hexdigest(), replay.DEPENDENCY_SUMS)
        self.assertFalse(any(name.startswith("m1-work/") for name in replay.INHERITED))

    def test_changes_to_any_of_the_three_bound_files_are_refused(self):
        old = replay.m3.OLD + "/"
        files = {"args.json": replay.m3.encode([old + n for n in ("fw", "esp", "q", "g")]),
                 "platform.json": replay.m3.encode([old + "fw"])}
        digests = {name: sha256(data).hexdigest() for name, data in files.items()}
        files["result.json"] = replay.m3.encode(dict(efi_image=old + replay.EFI, files=digests))
        pin = sha256(files["result.json"]).hexdigest()
        folder = Path("/tmp/restored standalone")
        with patch.object(replay, "REPORT", pin):
            moved = replay.project(folder, files)
            self.assertEqual(json.loads(moved["result.json"])["efi_image"], str(folder / replay.EFI))
            self.assertNotIn(old.encode(), b"".join(moved.values()))
            for name, data in files.items():
                with self.subTest(name=name), self.assertRaises(ValueError):
                    replay.project(folder, files | {name: data + b"\n"})

    def test_independent_recordings(self):
        early, late = replay.capture(False), replay.capture(True)
        self.assertNotEqual(early.trace, late.trace)
        self.assertNotEqual(early.report, late.report)
        self.assertTrue(early.pins.keys().isdisjoint(late.pins))
        self.assertEqual((early.trace_files, late.trace_files), (57, 120))


class RecordingBase(unittest.TestCase):
    advance = False
    source = "OPD_ENFORCED_ARCHIVE"

    @classmethod
    def setUpClass(cls):
        cls.root = replay.m3.checked_root(os.environ[cls.source])
        cls.kernel = replay.kernel_input(cls.root, os.environ["OPD_ENFORCED_KERNEL"])
        cls.delta = replay.checked_delta(cls.root, advance=cls.advance)
        replay.inherited(cls.root)

    @classmethod
    def tearDownClass(cls):
        if (replay.checked_delta(cls.root, advance=cls.advance) != cls.delta or
                replay.kernel_input(cls.root, cls.kernel) != cls.kernel):
            raise AssertionError("source changed during tests")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(tmp.cleanup)
        self.view = replay.make_view(self.root, Path(tmp.name), self.delta, advance=self.advance)
        self.result = self.view / "result.json"
        self.report = json.loads(self.result.read_bytes())

    def rejected(self, report, reason):
        self.result.write_bytes(replay.m3.encode(report))
        proc = replay.run_verifier(self.root, self.view, self.kernel, advance=self.advance)
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertTrue(proc.stderr.strip().endswith("ValueError: " + reason), proc.stderr)


@unittest.skipUnless(os.environ.get("OPD_ENFORCED_ARCHIVE"), "requires a separate trusted export")
class RecordingTests(RecordingBase):
    def test_positive_replay_reads_local_efi_firmware_and_public_marker(self):
        data = replay.replay(self.root, self.kernel)
        self.assertEqual((data["delta_files"], data["inherited_files"]), (59, 5))
        self.assertTrue(all(data[key] for key in ("local_efi_read", "local_firmware_read", "local_marker_read")))
        observed = data["early_enforcement"]
        self.assertEqual((observed["reads"], observed["bytes"]), (12, 48))
        self.assertEqual([row["value"] for row in observed["words"]], [1, 1, 1])
        self.assertFalse(observed["effective_policy_observed"])
        self.assertEqual(observed["runtime_trust"], "UNVERIFIED")

    def test_missing_declaration(self):
        del self.report["early_enforcement"]
        self.rejected(self.report, "missing required early enforcement observation")

    def test_modified_declaration(self):
        self.report["early_enforcement"]["reads"] = 11
        self.rejected(self.report, "enforcement summary changed")

    def test_missing_duplicate_or_reordered_stage(self):
        stages = self.report["c_stages"]
        for order in (stages[:4] + stages[5:], stages + stages[-1:], stages[1::-1] + stages[2:]):
            with self.subTest(order=order):
                self.rejected(self.report | {"c_stages": order}, "unexpected enforcement profile")

    def test_second_stop_mmu_even_when_local_file_hash_matches(self):
        path = self.view / "arm_vm_init.json"
        registers = json.loads(path.read_bytes())
        for field in ("TTBR0_EL1", "TTBR1_EL1", "TCR_EL1", "SCTLR"):
            with self.subTest(register=field):
                changed = replay.m3.encode(registers | {field: "0x0"})
                path.write_bytes(changed)
                self.report["files"][path.name] = sha256(changed).hexdigest()
                reason = ("disabled MMU or caches at arm_vm_init" if field == "SCTLR"
                          else "early translation changed")
                self.rejected(self.report, reason)

    def test_hardlink_alias_despite_identical_hashes(self):
        virt = self.view / "enforcement-arm_vm_init-0-virtual.bin"
        phys = self.view / "enforcement-arm_vm_init-0-physical.bin"
        self.assertEqual(self.report["files"][virt.name], self.report["files"][phys.name])
        virt.unlink()
        virt.hardlink_to(phys)
        self.rejected(self.report, "enforcement evidence drift")

    def test_original_absolute_efi_binding_refused(self):
        self.rejected(self.report | {"efi_image": replay.m3.OLD + "/" + replay.EFI}, "EFI drift")


@unittest.skipUnless(os.environ.get("OPD_ENFORCED_ADVANCE_ARCHIVE"), "requires the headless recording")
class AdvanceTests(RecordingBase):
    advance = True
    source = "OPD_ENFORCED_ADVANCE_ARCHIVE"

    def test_vm_return_to_image4_stop(self):
        data = replay.replay(self.root, self.kernel, advance=True)
        self.assertEqual((data["delta_files"], data["inherited_files"]), (122, 5))
        self.assertNotIn("early_enforcement", data)
        self.assertEqual(data["status"], "HOLD")
        late = data["advance"]
        self.assertTrue(late["vm_return_verified"])
        self.assertEqual(late["reason"], replay.PANIC)
        self.assertEqual(late["stages"][0], "vm_return")
        self.assertEqual(late["stages"][-2:], ["_trust_cache_runtime_init", "_panic"])
        for stage in late["stages"][-2:]:
            self.assertEqual(late["interfaces"][stage], {"_img4if": "0x0", "_amfi": "0x0"})

    def test_no_early_profile_substitution(self):
        with self.assertRaisesRegex(ValueError, "result drift"):
            raw = (self.root / replay.ADVANCE_TRACE / "result.json").read_bytes()
            replay.project(self.root, {"result.json": raw})
        self.rejected(self.report | {"efi_sha256": replay.HANDOFF_PINS[replay.EFI]}, "EFI drift")

    def test_return_and_panic_with_consistent_outer_reports(self):
        original = self.report["advance"]
        for changed, reason in (
                (original | {"vm_return_verified": False}, "arm_vm_init call"),
                (original | {"panic": original["panic"] | {"line": 593}}, "panic stack disagrees")):
            with self.subTest(check=reason):
                raw = replay.m3.encode(changed)
                (self.view / "advance.json").write_bytes(raw)
                self.report["files"]["advance.json"] = sha256(raw).hexdigest()
                self.rejected(self.report | {"advance": changed}, reason)
