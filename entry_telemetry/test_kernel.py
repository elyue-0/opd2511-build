"""Admission and offline corruption controls. No QEMU launch or physical I/O."""
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from entry_telemetry import decode, fixture, kernel, tcg
from telemetry_ladder import takeover


class Admission(unittest.TestCase):
    def test_digest_before_parse_and_no_placement_fallback(self):
        with self.assertRaisesRegex(ValueError, "changed evidence"):
            kernel.admit(Path(__file__), "0"*64)
        for pa, size in ((tcg.probe.BASE_PA, tcg.probe.LOW_DRAM),
                         (tcg.probe.HIGH_PA, tcg.probe.HIGH_DRAM)):
            base = {"pa": pa+0x4000}
            self.assertIn("none", tcg.command(base, tcg.FRAME, size))
            for bad, plane, ram in ((base, tcg.FRAME+1, size), ({"pa": pa}, tcg.FRAME, size),
                                    (base, tcg.FRAME, tcg.probe.SPARSE_DRAM)):
                with self.assertRaisesRegex(ValueError, "unexpected TCG window"):
                    tcg.command(bad, plane, ram)
        for labels in ([0x50000001]*4, list(range(0x50000000, 0x50000004)),
                       list(range(0xb0000001, 0xb0000005))):
            with self.assertRaisesRegex(ValueError, "trial labels"):
                kernel.observe(None, None, None, labels)

    @unittest.skipUnless(kernel.memory.KERNEL.is_file(), "local uninstrumented M1 artifact")
    def test_plain_standalone_is_not_the_logger(self):
        with self.assertRaisesRegex(ValueError, "missing diagnostic symbols"):
            kernel.admit(kernel.memory.KERNEL, kernel.memory.KERNEL_SHA)

    @unittest.skipUnless((fixture.SLICE/"startup.macho").is_file(), "local startup slice")
    def test_slice_is_not_a_kernel(self):
        path = fixture.SLICE/"startup.macho"
        with self.assertRaisesRegex(ValueError, "MH_EXECUTE"):
            kernel.admit(path, tcg.probe.digest(path.read_bytes()))

    @unittest.skipUnless((kernel.memory.THIRD/"Qemu/post.bgrx").is_file(), "local takeover VM capture")
    def test_archived_orange_is_not_a_bootstrap_result(self):
        path = kernel.memory.THIRD/"Qemu/post.bgrx"
        digest = "796e2dfd51ac437487e8033ab46d3dbd5d1114a441d64188902b6cc631af298f"
        kernel.memory.sealed(path, digest)
        self.assertEqual(takeover.inspect(path, 0x48bc638a)["marker"], "orange")
        with self.assertRaisesRegex(ValueError, "unknown entry color"):
            decode.inspect(path, 0x58bc638a, digest=digest)


@unittest.skipUnless(os.getenv("OPD_ENTRY_FIXTURE"), "optional saved slice trace")
class ReplayDamage(unittest.TestCase):
    """All damage is restricted to disposable copies of one pinned slice capture."""
    def test_no_source_edits_or_relaunch(self):
        source = Path(os.environ["OPD_ENTRY_FIXTURE"]).resolve()
        self.assertEqual(source.parent, tcg.WORK)
        self.assertTrue(source.name.startswith("optics-entry-"))
        report = json.loads(kernel.memory.sealed(source/"result.json", os.environ["OPD_ENTRY_FIXTURE_SHA256"]))
        self.assertTrue(report["synthetic_fixture"])
        self.assertEqual(report["status"], "TCG_STARTUP_SLICE_ONLY")
        temp = TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(temp.cleanup)
        saved = Path(temp.name)
        for name, digest in report["files"].items():
            if Path(name).parent == Path("lower"):
                (saved/Path(name).name).write_bytes(kernel.memory.sealed(source/name, digest))
        if report["files"]["startup.macho"] == fixture.OLD_SLICE:
            with self.assertRaisesRegex(ValueError, "unrecognized startup fixture"):
                fixture.load(source)
        r, buf = fixture.load(source, replay=True)
        image, pixels = fixture.inputs(r, buf, tcg.FRAME)

        def validate():
            return tcg.verify_case(saved, r, tcg.FRAME, image, pixels, True, label=fixture.LABEL)

        self.assertEqual(validate(), report["cases"]["lower"])
        table = r["root"] - r["pa"]
        scratch = r["args"] - r["pa"] + tcg.RECORD
        for filename, position, why in (
                ("at_log.bin", table, "L1 table|mapping drift"),
                ("after.bin", scratch+25, "stray image write"),
                ("after.bin", scratch+1, "payload scratch"),
                ("after.bgrx", tcg.OFFSET+3, "changed X"),
                ("after.bgrx", 0, "outside pixels"),
                ("loaded.bin", 0, "loaded image")):
            target = saved/filename
            original = target.read_bytes()
            corrupted = bytearray(original)
            corrupted[position] ^= 1
            target.write_bytes(corrupted)
            with self.subTest(name=filename, offset=position), self.assertRaisesRegex(ValueError, why):
                validate()
            target.write_bytes(original)
        # A real nonempty L1 table pointer in an extra otherwise unused slot
        # must fail even though every intended translation still works.
        target = saved/"at_log.bin"
        original = target.read_bytes()
        extra = bytearray(original)
        alias = (r["pa"] >> 30) & 511
        self.assertNotEqual(alias, 0)
        pointer, = struct.unpack_from("<Q", extra, table+8*alias)
        struct.pack_into("<Q", extra, table, pointer)
        target.write_bytes(extra)
        with self.assertRaisesRegex(ValueError, "mapping drift"):
            validate()
        target.write_bytes(original)
        for filename, field, replacement, why in (
                ("sampled.json", "x3", 0x80000001, "MRS observations"),
                ("before_log.json", "x25", "0x1000", "register drift"),
                ("command.json", 0, "unexpected", "unexpected VM command")):
            target = saved/filename
            original = target.read_bytes()
            obj = json.loads(original)
            obj[field] = replacement
            target.write_text(json.dumps(obj))
            with self.subTest(name=filename), self.assertRaisesRegex(ValueError, why):
                validate()
            target.write_bytes(original)
        self.assertEqual(validate(), report["cases"]["lower"])


if __name__ == "__main__":
    unittest.main()
