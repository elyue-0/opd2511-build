"""Small synthetic fixtures and an opt-in, read-only real capture check."""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from archive_budget import bsd_inventory as bsd


def digest(data):
    return sha256(data).hexdigest()


class InventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base / "workspace"
        self.listing = self.base / "bsd.sha256"
        self.trace = self.root / bsd.BSD.trace
        self.handoff = self.root / bsd.BSD.handoff
        self.efi = self.handoff / bsd.EFI
        self.nonce = self.handoff / "nonce"
        self.trace.mkdir(parents=True)
        self.efi.parent.mkdir(parents=True)
        self.efi.write_bytes(b"QEMU fixture")
        self.nonce.write_bytes(b"42")
        for name in ("args.json", "partial.json"):
            (self.trace / name).write_bytes(b"{}")
        self.report = dict(
            uefi_used=True, synthetic_fixture=False, fileset=True, kernel_sha256=digest(b"external"),
            efi_sha256=digest(self.efi.read_bytes()), efi_image="/old/" + bsd.BSD.handoff + "/" + bsd.EFI,
            nonce="0x2a", status=bsd.BSD.status, boot_demonstrated=False, physical_handoff="HOLD",
            strict_measurement=dict(scope="ARMVIRT_STRICT_MEASUREMENT_ONLY", user_space_authorized=False,
                                    physical_handoff="HOLD"),
            advance=dict(stop=bsd.BSD.stop, status=bsd.BSD.status,
                         boot_demonstrated=False, physical_handoff="HOLD"),
            files={"partial.json": digest(b"{}"), "args.json": digest(b"{}")})
        raw = json.dumps(self.report).encode()
        (self.trace / "result.json").write_bytes(raw)
        self.inputs = sorted([*self.trace.iterdir(), self.efi, self.nonce])
        self.output = b"".join(
            f"{digest(p.read_bytes())}  {p.relative_to(self.root)}\n".encode() for p in self.inputs)
        self.listing.write_bytes(self.output)
        self.run = replace(bsd.BSD, result=digest(raw), kernel=self.report["kernel_sha256"],
                           efi=self.report["efi_sha256"], count=len(self.inputs),
                           total=sum(p.stat().st_size for p in self.inputs), manifest=digest(self.output))

    def delta(self, *, isolated=False):
        return bsd.checked_delta(self.root, isolated=isolated, run=self.run)

    def test_canonical_and_cli(self):
        members = self.delta(isolated=True)
        self.assertEqual(bsd.sums(members), self.output)
        bsd.check_manifest(self.listing, members)
        with redirect_stdout(io.TextIOWrapper(io.BytesIO())) as stdout:
            bsd.main([str(self.root), "--isolated", "--delta-sums"], run=self.run)
            self.assertEqual(stdout.buffer.getvalue(), self.output)
        with redirect_stdout(io.StringIO()) as stdout:
            bsd.main([str(self.root), "--check", str(self.listing)], run=self.run)
            self.assertIn(self.run.manifest, stdout.getvalue())

    def test_check_list_is_not_a_source_of_paths(self):
        members = self.delta()
        lines = self.output.splitlines(keepends=True)
        for damaged in [self.output.rstrip(), self.output.replace(b"\n", b"\r\n"),
                        b"".join(reversed(lines)), self.output + lines[0],
                        self.output.replace(b"build-ci", b"../alias")]:
            self.listing.write_bytes(damaged)
            with self.assertRaises(ValueError):
                bsd.check_manifest(self.listing, members)
        self.listing.write_bytes(self.output)
        alias = self.base / "alias"
        alias.symlink_to(self.listing)
        with self.assertRaises((ValueError, OSError)):
            bsd.check_manifest(alias, members)

    def test_every_member_is_read_independently(self):
        for target in self.inputs:
            with self.subTest(name=target.name):
                data = target.read_bytes()
                target.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
                with self.assertRaisesRegex(ValueError, "digest mismatch"):
                    self.delta()
                target.unlink()
                with self.assertRaises((ValueError, OSError)):
                    self.delta()
                target.write_bytes(data)

    def test_reject_symlink_in_each_directory(self):
        for parent in [self.root, self.root / "build-ci", self.trace.parent, self.trace,
                       self.handoff.parent, self.handoff, self.efi.parent]:
            with self.subTest(parent=parent.name):
                old = parent.rename(self.base / "original")
                parent.symlink_to(old, target_is_directory=True)
                with self.assertRaises((ValueError, OSError)):
                    self.delta()
                parent.unlink()
                old.rename(parent)

    def test_no_aliases_or_special_files(self):
        for item in [self.trace / "args.json", self.efi, self.nonce]:
            data = item.read_bytes()
            outside = self.base / "outside"
            item.rename(outside)
            item.symlink_to(outside)
            with self.assertRaises(ValueError):
                self.delta()
            item.unlink()
            item.hardlink_to(outside)
            with self.assertRaises(ValueError):
                self.delta()
            outside.unlink()
            item.unlink()
            os.mkfifo(item)
            with self.assertRaises(ValueError):
                self.delta()
            item.unlink()
            item.write_bytes(data)
        twin = self.trace / "partial.json"
        twin.unlink()
        twin.hardlink_to(self.trace / "args.json")
        with self.assertRaises(ValueError):
            self.delta()

    def test_unlisted_files_directories_and_build_products(self):
        for folder in [self.trace, self.handoff, self.handoff.parent,
                       self.handoff / "esp", self.efi.parent]:
            extra = folder / ".extra"
            extra.write_bytes(b"")
            with self.assertRaises(ValueError):
                self.delta()
            extra.unlink()
            extra.mkdir()
            with self.assertRaises(ValueError):
                self.delta()
            extra.rmdir()
        for sibling in ("workspace", "Opd2511B22Pkg"):
            (self.handoff / sibling).mkdir()
        (self.handoff / "build.log").write_bytes(b"ignored")
        self.assertEqual(bsd.sums(self.delta()), self.output)
        with self.assertRaises(ValueError):
            self.delta(isolated=True)
        (self.handoff / "build.log").unlink()
        (self.handoff / "build.log").symlink_to(self.nonce)
        with self.assertRaises(ValueError):
            self.delta()

    def test_isolated_refuses_unrelated_workspace_files(self):
        for parent in (self.root, self.root / "build-ci", self.trace.parent, self.handoff.parent.parent):
            extra = parent / "unrelated"
            extra.write_bytes(b"excluded from source selection")
            self.assertEqual(bsd.sums(self.delta()), self.output)
            with self.assertRaises(ValueError):
                self.delta(isolated=True)
            extra.unlink()

    def test_pinned_declarations_need_safe_names_and_expected_scope(self):
        for name in ("../nonce", "/root", "foreign.key", "volume.apfs", "kernel.macho",
                     "unexpected.bin", "result.json", "one\ntwo.txt"):
            headers = {name: digest(b""), "args.json": digest(b"{}")}
            raw = json.dumps(dict(self.report, files=headers)).encode()
            with self.assertRaisesRegex(ValueError, "record declaration"):
                bsd._declarations(raw, replace(self.run, result=digest(raw)))
        for key, value in [("physical_handoff", "PASS"), ("boot_demonstrated", True),
                           ("kernel_sha256", digest(b"other")), ("efi_image", "/other"),
                           ("status", "OTHER"), ("synthetic_fixture", True)]:
            raw = json.dumps(dict(self.report, **{key: value})).encode()
            with self.assertRaisesRegex(ValueError, "scope"):
                bsd._declarations(raw, replace(self.run, result=digest(raw)))

    def test_distinguish_recovery_from_entry_and_reject_scope_drift(self):
        data = dict(self.report, ram_fixture={"sha256": bsd.RECOVERY.volume},
                    startup_trace=dict(device_tree_changed=False, supplied_cache=False,
                                       stops={str(k): None for k in range(17)}),
                    root_follow=dict(physical_handoff="HOLD", boot_demonstrated=False,
                                     root_mounted=True, stop="_panic", stages=["_panic"],
                                     trust_trace=dict(el0_observed=False, guest_memory_modified_by_observer=False,
                                                      counts={"mac": 1, "query": 3})))
        raw = json.dumps(data).encode()
        entry = replace(self.run, result=digest(raw))
        inventory = self.output.replace(self.run.result.encode(), digest(raw).encode())
        recovery = replace(entry, manifest=digest(inventory), volume=bsd.RECOVERY.volume)
        self.assertEqual(bsd.sums(bsd._declarations(raw, recovery)[0]), inventory)
        with self.assertRaisesRegex(ValueError, "unexpected recovery"):
            bsd._declarations(raw, entry)
        for section, key, replacement in [
                ("root_follow", "root_mounted", False), ("root_follow", "stop", "_bsd_init"),
                ("root_follow", "boot_demonstrated", True), ("startup_trace", "supplied_cache", True),
                ("ram_fixture", "sha256", digest(b"other")),
                ("trust_trace", "el0_observed", True), ("trust_trace", "counts", {"mac": 2, "query": 6})]:
            mutated = json.loads(raw)
            target = mutated["root_follow"] if section == "trust_trace" else mutated
            target[section][key] = replacement
            damaged = json.dumps(mutated).encode()
            with self.assertRaisesRegex(ValueError, "recovery measurement"):
                bsd._declarations(damaged, replace(recovery, result=digest(damaged)))

    def test_refuse_digest_or_nonce_drift_without_partial_list(self):
        for change, reason in [({"manifest": digest(b"other")}, "manifest"),
                               ({"total": self.run.total + 1}, "total")]:
            with self.assertRaisesRegex(ValueError, reason):
                bsd.checked_delta(self.root, run=replace(self.run, **change))
        self.nonce.write_bytes(b"41")
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as failure:
                bsd.main([str(self.root), "--delta-sums"], run=self.run)
        self.assertEqual(failure.exception.code, 1)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn(str(self.base), err.getvalue())


@unittest.skipUnless(os.getenv("OPD_BSD_SOURCE"), "set OPD_BSD_SOURCE to the pinned workspace root")
class RecordingTests(unittest.TestCase):
    def test_original_only(self):
        members = bsd.checked_delta(os.environ["OPD_BSD_SOURCE"])
        evidence = bsd.sums(members)
        self.assertEqual((len(members), len(evidence), digest(evidence)), (320, 38539, bsd.BSD.manifest))
        self.assertEqual({k for k in members if not k.startswith(bsd.BSD.trace + "/")},
                         {bsd.BSD.handoff + "/" + bsd.EFI, bsd.BSD.handoff + "/nonce"})
        self.assertNotIn(bsd.BSD.kernel, members.values())

    def test_recovery_only(self):
        selected = bsd.checked_delta(os.environ["OPD_BSD_SOURCE"], run=bsd.RECOVERY)
        evidence = bsd.sums(selected)
        self.assertEqual((len(selected), len(evidence), digest(evidence)), (733, 87800, bsd.RECOVERY.manifest))
        self.assertEqual({k for k in selected if not k.startswith(bsd.RECOVERY.trace + "/")},
                         {bsd.RECOVERY.handoff + "/" + bsd.EFI, bsd.RECOVERY.handoff + "/nonce"})
        self.assertFalse({bsd.RECOVERY.volume, bsd.RECOVERY.kernel} & set(selected.values()))


if __name__ == "__main__":
    unittest.main()
