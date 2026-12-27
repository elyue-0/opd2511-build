import contextlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import cache
from link import invalidate


class CacheTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "work"
        self.uni = self.root / "unixnu"
        self.obj = self.uni / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
        self.obj.mkdir(parents=True)
        paths = ["fixture.o"] + [str(i)+".o" for i in range(1085)]
        listing = self.obj / "link.filelist"
        listing.write_text("\n".join(paths) + "\n")
        for name in paths:
            (self.obj / name).touch()
        fire = self.uni / ".cache/fakeroot/usr/local/lib/kernel/libfirehose_kernel.a"
        fire.parent.mkdir(parents=True)
        fire.write_bytes(b"fixture")
        (self.uni / "pointer").symlink_to("example")
        p = self.uni / "fixture"
        p.write_bytes(b"fixture")
        item = dict(path=p.name, sha256=cache.digest(p), status="PASS")
        report = dict(baseline=dict(link_objects=1086, link_missing=0, macos_target=True),
                      providers=dict.fromkeys(("ArmCpu", "libpthread", "ArmDTPlatform"), item))
        report["baseline"].update(link_sha256=cache.digest(listing),
                                  firehose=dict(archs="arm64e", sha256=cache.digest(fire)))
        report["providers"]["corecrypto-namespace"] = dict(item, path=cache.PROVIDER, arch="arm64e")
        (self.root / "b36-result.json").write_text(json.dumps(report))
        storage = dict(archive=p.name, sha256=item["sha256"])
        (self.root / "b37-storage-result.json").write_text(json.dumps(storage))

    def op(self, cmd="verify", key="opd-base-v2-test"):
        with contextlib.redirect_stdout(io.StringIO()):
            cache.main(cmd, str(self.root), key)

    def test_content_and_key(self):
        self.op("seal")
        self.op()
        with self.assertRaises(RuntimeError):
            self.op(key="wrong")
        (self.obj / "fixture.o").write_bytes(b"tampered")
        with self.assertRaises(RuntimeError):
            self.op()

    def test_missing_and_stale(self):
        self.op("seal")
        (self.obj / "mach.development.bcm2837.unstripped").touch()
        with self.assertRaisesRegex(RuntimeError, "stale"):
            self.op()
        (self.obj / "fixture.o").unlink()
        with self.assertRaisesRegex(RuntimeError, "incomplete"):
            self.op()

    def test_provider_failure(self):
        p = self.root / "b36-result.json"
        report = json.loads(p.read_text())
        report["providers"]["corecrypto-namespace"] = {"status": "HOLD"}
        p.write_text(json.dumps(report))
        with self.assertRaisesRegex(RuntimeError, "unqualified"):
            self.op("seal")

    def test_bad_list(self):
        p = self.obj / "link.filelist"
        paths = p.read_text().splitlines()
        p.write_text("fixture.o\n" * 1086)
        with self.assertRaisesRegex(RuntimeError, "incomplete"):
            self.op("seal")
        p.write_text("\n".join(reversed(paths)) + "\n")
        with self.assertRaisesRegex(RuntimeError, "changed"):
            self.op("seal")

    def test_provider_excluded(self):
        (self.uni / "refer/corecrypto-2023").mkdir(parents=True)
        with self.assertRaisesRegex(RuntimeError, "detached"):
            self.op("seal")

    def test_symbolic_link(self):
        self.op("seal")
        (self.uni / "pointer").unlink()
        (self.uni / "pointer").symlink_to("different")
        with self.assertRaises(RuntimeError):
            self.op()

    def test_invalidate(self):
        changed = ["bsd/kern/bsd_init.c", "bsd/kern/kern_exec.c", "pexpert/arm/pe_kprintf.c"]
        directory = self.obj / "bsd/DEVELOPMENT"
        directory.mkdir(parents=True)
        files = ["bsd_init.o", "kern_exec.o", "pe_kprintf.o", "IOUserClient.cpo",
                 "KernelConfigTables.cpo", "IOKitBSDInit.cpo"]
        for name in files + ["IOUserClient.cpo.json", "untouched.o"]:
            (directory / name).touch()
        self.assertEqual(invalidate(self.obj, changed), sorted(files))
        self.assertEqual(sorted(p.name for p in directory.iterdir()), ["IOUserClient.cpo.json", "untouched.o"])
