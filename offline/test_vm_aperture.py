"""Boundary tests for vm_aperture.py. Optional --chain uses a local scanout record."""
import argparse
import json
from pathlib import Path
import unittest

if __package__:
    from . import vm_aperture as vm
else:
    import vm_aperture as vm

chain = None
P = vm.PAGE


def chunk(va, pa, tables):
    # Extent inputs only. Descriptor replay is covered by adt/verify_advance.py.
    return dict(va=hex(va), pa=hex(pa), size=32,
                path=[(hex(page), None) for page in tables])


class Bounds(unittest.TestCase):
    def setUp(self):
        self.base = 0x886000000
        self.top = self.base + 0x8800000
        pa = self.base + 4 * P
        self.end = pa + vm.WINDOW
        self.win = vm.Window(pa, self.top - 4 * P, self.top, 0x46ca0000,
                             0x46ca0000 + 3200 * 600, ((pa + 3 * vm.BLOCK, pa + 4 * vm.BLOCK),))
        self.roots = {"TTBR0_EL1": self.top, "TTBR1_EL1": self.top + P}
        self.tables = [self.top + i * P for i in (1, 2, 3)]

    def test_ramfb(self):
        line = b"Ramfb: Framebuffer at 0x46CA0000, 3072 kB, 768 pages\r\n"
        self.assertEqual(vm.ramfb(self.win, line), 3 << 20)
        for bad in (line*2, b"", line.replace(b"CA",b"CB"), line.replace(b"3072",b"3071"),
                    line.replace(b"3072",b"1872").replace(b"768",b"468")):
            with self.assertRaises(ValueError):
                vm.ramfb(self.win, bad)

    def test_table_tail(self):
        self.win.table("vm_return", self.win.mapped_end - P)
        self.win.table("_panic", self.end - P)
        for stage, pa in (("vm_return", self.win.mapped_end), ("_panic", self.end),
                          ("_panic", self.top), ("_panic", self.win.pa)):
            with self.subTest(stage=stage, pa=pa), self.assertRaisesRegex(ValueError, "table outside"):
                self.win.table(stage, pa)

    def test_entire_block_matters(self):
        # A single sample at physBase is owned, but the full L2 descriptor
        # also covers the 16 KiB prefix excluded from kernel-managed memory.
        for offset, reason in ((0, "outside managed"), (4 * vm.BLOCK, "overlaps KC gap")):
            va, pa = vm.LINK + offset, self.win.pa + offset
            self.win.leaf("vm_return", "pc", chunk(va, pa, self.tables))
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, reason):
                self.win.leaf("vm_return", "pc", chunk(va, pa, self.tables[:2]))

    def test_static_and_dynamic(self):
        va = 0xfffffff4b89ef000
        self.win.leaf("_panic", "varargs", chunk(va, self.end - P, self.tables))
        for key, kva, pa, reason in (
            ("pc", vm.LINK, self.win.pa + P, "static image"),
            ("varargs", va, self.end, "outside managed"),
            ("varargs", va, self.top, "aliases image"),
            ("varargs", vm.LINK, self.top + 2 * P, "aliases image"),
        ):
            with self.subTest(pa=pa), self.assertRaisesRegex(ValueError, reason):
                self.win.leaf("_panic", key, chunk(kva, pa, self.tables))

    def test_relative_roots_and_alias(self):
        part = chunk(0xfffffff4b89ef000, self.top + 4 * P, self.tables)
        paths = dict(root=hex(self.top + P), reads={"varargs": {"pages": [part]}})
        vm.sample(self.win, "_panic", self.roots, paths)
        for name in self.roots:
            bad = dict(self.roots, **{name: self.roots[name] + P})
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "VM roots"):
                vm.sample(self.win, "_panic", bad, paths)
        part["pa"] = hex(self.tables[-1])
        with self.assertRaisesRegex(ValueError, "sampled data"):
            vm.sample(self.win, "_panic", self.roots, paths)
        part["path"][-1] = part["path"][0]
        with self.assertRaisesRegex(ValueError, "subtrees"):
            vm.sample(self.win, "_panic", self.roots, paths)

    def test_measured_loader_requires_stable_el1t_task(self):
        from platform_lab.loader_trace import EXPECTED
        task = (1 << 48) | (self.top + 6 * P)
        regs = dict(self.roots, TTBR0_EL1=task, cpsr=4)
        part = chunk(0xfffffff4b89ef000, self.top + 4 * P, self.tables)
        paths = dict(root=hex(self.top + P), reads={"tc.cdhash": {"pages": [dict(part, size=20)]}})
        empty = dict(root=hex(self.top + P), reads={})
        for label in EXPECTED:
            vm.sample(self.win, label, regs, empty, task_ttbr=task, measured=EXPECTED)
        for name, state, stages in [
            ("tc_load", regs, ()), ("tc_load", dict(regs, cpsr=0), EXPECTED),
            ("tc_query_00", dict(regs, cpsr=5), EXPECTED),
            ("tc_query_00", dict(regs, TTBR0_EL1=task+P), EXPECTED),
            ("tc_signature_again", regs, EXPECTED), ("tc_process", regs, EXPECTED),
        ]:
            with self.subTest(label=name), self.assertRaisesRegex(ValueError, "BSD task root"):
                vm.sample(self.win, name, state, empty, task_ttbr=task, measured=stages)
        vm.sample(self.win, "tc_query_00", regs, paths, task_ttbr=task, measured=EXPECTED)
        for base in (self.tables[-1], self.top + 4 * P):
            alias = (1 << 48) | base
            with self.assertRaisesRegex(ValueError, "aliases sampled kernel"):
                vm.sample(self.win, "tc_query_00", dict(regs, TTBR0_EL1=alias), paths,
                          task_ttbr=alias, measured=EXPECTED)
        self.assertEqual(vm.measured_task_stages({"root_follow": {}}), ())
        self.assertEqual(vm.measured_task_stages({"strict_measurement": {}}), ())

    def test_video_exception_is_narrow(self):
        lo, hi = self.win.video, self.win.pixels_end
        for label, pa in (("vc.first", lo), ("vc.last", hi - 32)):
            self.win.leaf("_panic", label, chunk(0xfffffff051600000 + pa - lo, pa, self.tables))
        for stage, key, pa, depth in (("_panic", "pc", lo, 3), ("vm_return", "vc.first", lo, 3),
                                      ("_panic", "vc.first", lo, 2), ("_panic", "vc.last", hi, 3)):
            with self.subTest(stage=stage, key=key, depth=depth), self.assertRaises(ValueError):
                self.win.leaf(stage, key, chunk(vm.LINK, pa, self.tables[:depth]))

    def test_archive_inputs(self):
        if chain is None:
            self.skipTest("supply --chain for boot arguments")

        def read(name):
            return json.loads((chain / (name + ".json")).read_bytes())

        boot = (chain / "boot_args.bin").read_bytes()
        tree = vm.parse_adt((chain / "qemu.adt").read_bytes())
        report, syms = read("result"), read("symbols")
        regs = {name: {k: int(v, 16) for k, v in read(name).items()}
                for name in ("arm_init_target", "PE_init_platform", "SecureDTInit", "arm_vm_init")}

        def check():
            vm.check_boot(boot, tree, report, syms, regs, ())

        check()
        for prop in ("darwinboot-memory-outside", "darwinboot-memory-excluded"):
            tree["/chosen"][prop] = bytes(16)
            with self.subTest(prop=prop), self.assertRaisesRegex(ValueError, "chosen memory"):
                check()
            del tree["/chosen"][prop]
        for name, reg, reason in (("arm_vm_init", "x0", "maxmem"), ("arm_vm_init", "x1", "copy"),
                                  ("PE_init_platform", "x1", "copy"), ("SecureDTInit", "x0", "tree"),
                                  ("arm_vm_init", "TTBR1_EL1", "translation regime")):
            regs[name][reg] += P
            with self.subTest(name=name, reg=reg), self.assertRaisesRegex(ValueError, reason):
                check()
            regs[name][reg] -= P
        tree["/chosen"]["darwinboot-memory-size"] = (vm.WINDOW + P).to_bytes(8, "little")
        with self.assertRaisesRegex(ValueError, "managed size"):
            check()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chain", type=Path)
    chain = parser.parse_args().chain
    unittest.main(argv=["test_vm_aperture"], verbosity=2)
