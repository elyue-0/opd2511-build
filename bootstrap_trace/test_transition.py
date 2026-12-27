"""Replay originals and mutate copies only. No QEMU or hardware operation."""
from copy import deepcopy
import json
import os
from pathlib import Path
import unittest

from . import transition as t
from .transition import mem, sparse, digest

HISTORY = Path(os.getenv("OPD_TRANSITION", mem.ROOT.parent/"round4/main/solo-8659820/transition/batch1"))
REGISTERS = {
    "ordinary-carry": "b172101df57118a0781c35af882b770aa7e1588f4dad51f7cbd76d194ec43fae",
    "ordinary-high": "92630cab368de947fcc89a979f3a3e8c5888b47616d3582927446e3160efaeb8",
    "strict-carry": "e66ba42fa2d673c767daceaa46a9d0abb9a528071eb0193b87adaa61cf4dd509",
    "strict-high": "237bd4a169a8a05ed80ced74a2b6fd74ca342c8f673b1d9cf8f2c922212e6cc7",
}


class Metadata(unittest.TestCase):
    def test_command(self):
        for base in t.BASES.values():
            cmd = t.command(dict(pa=base+mem.PREFIX))
            self.assertEqual(cmd[cmd.index("-nic")+1], "none")
            self.assertEqual(cmd[cmd.index("-cpu")+1], "max,lpa2=off")
            self.assertEqual(cmd.count("-device"), 1)
            self.assertFalse(set(cmd) & {"-drive", "-cdrom", "-bios", "-kernel", "-initrd", "-net"})
            self.assertNotIn("plane.bgrx", " ".join(cmd))
            self.assertIn("reserve=off", cmd[-1])

    def test_bootstrap_aliases(self):
        for base in t.BASES.values():
            pa = base+mem.PREFIX
            r = dict(pa=pa, root=base+0x1b7000)
            table = sparse.tables(r)
            areas = {"carry": (mem.BLOCK-mem.PREFIX-16, 32)}
            result = t.mappings(r, areas, table)
            self.assertEqual(result["carry"]["pa"], base+mem.BLOCK-16)
            with self.assertRaisesRegex(ValueError, "generated descriptors"):
                bad = bytearray(table)
                bad[-8] = 1
                t.mappings(r, areas, bad)
            with self.assertRaisesRegex(ValueError, "L2 mapping|L1 table"):
                t.mappings(r, {"too_far": (mem.WINDOW-mem.PREFIX, 8)}, table)


@unittest.skipUnless(HISTORY.is_dir() and all(f.is_file() for f, _ in t.KERNELS.values()),
                     "requires archived observations and original two standalone images")
class Actual(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan, cls.r, cls.image, cls.areas, cls.pcs = t.prepare("strict", "carry")
        cls.regs = json.loads((HISTORY/"strict-carry/registers.json").read_bytes())

    def test_four_profiles(self):
        all_reports = {}
        for label, sha in REGISTERS.items():
            folder = HISTORY/label
            self.assertEqual(digest((folder/"registers.json").read_bytes()), sha)
            report = t.replay(folder, *label.split("-"))
            all_reports[label] = report
            self.assertEqual(report["stops"], 16)
            self.assertTrue(report["high_vectors_while_mmu_off"] and report["high_stacks_while_mmu_off"])
            self.assertFalse(report["arm_init_instruction_executed"] or report["exception_recovery_proven"])
            self.assertEqual(report["physical_handoff"], "HOLD")
        raw = (json.dumps(all_reports, sort_keys=True, indent=2)+"\n").encode()
        self.assertEqual(digest(raw), "199529fd12e43dc019d24a4dabb090eb43c3fc38ae86623aa8d72d22ca096ffa")

    def test_stale_or_crossed_registers(self):
        for label, key, mask in (
                ("exception_sp", "sp", 16384), ("interrupt_sp", "SP_EL1", 16384),
                ("before_tcr", "VBAR", 1 << 32), ("after_tcr", "TCR_EL1", 1),
                ("before_high", "TTBR1_EL1", 4096), ("high_synced", "VBAR", 2048),
                ("before_enable", "SCTLR", 1), ("before_enable", "x0", 1),
                ("after_enable", "SCTLR", 1), ("enabled_synced", "pc", 1 << 32),
                ("before_ret", "x30", 4), ("arm_init", "x0", 4096), ("arm_init", "ESR_EL1", 1)):
            with self.subTest(label=label, key=key), self.assertRaises(ValueError):
                changed = deepcopy(self.regs)
                changed[label][key] ^= mask
                t.validate(self.plan, self.r, self.pcs, changed)
        altered = self.regs.copy()
        altered.pop("high_synced")
        with self.assertRaisesRegex(ValueError, "stop set"):
            t.validate(self.plan, self.r, self.pcs, altered)

    def test_synchronization_site_and_alias_controls(self):
        image = bytearray(self.image)
        image[self.pcs["before_sync"]-self.r["pa"]] ^= 1
        with self.assertRaisesRegex(ValueError, "instruction identity"):
            t.stops(self.plan, self.r["pa"], image)
        pa, original = self.r["pa"], self.image
        bad = mem.LINK+self.areas["_excepstack"][0]+4096
        class ChangedAlias:
            def memory(self, at, count):
                off = at-(mem.LINK if at >= mem.LINK else pa)
                out = bytearray(original[off:off+count])
                if at == bad:
                    out[0] ^= 1
                return out
        with self.assertRaisesRegex(ValueError, "translated read _excepstack"):
            t.aliases(ChangedAlias(), self.r, self.image, self.areas)


if __name__ == "__main__":
    unittest.main()
