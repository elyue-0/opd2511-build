"""Read-only arithmetic and mutation tests for the standalone call observer."""
from copy import deepcopy
import json
import struct
import unittest

from board_entry_memory import check as mem
from bootstrap_trace import early
from entry_board import checkpoint as pin
from entry_board.replay import registers

HISTORY = early.HISTORY
if not HISTORY.exists():
    HISTORY = mem.ROOT.parent / "build-ci/chain/test-gsws3hdj"


class Boundaries(unittest.TestCase):
    def test_delta_table(self):
        self.assertEqual(early.functions(bytes((4, 0x80, 1, 0, 0)), 0x1000, 0x100), [0x1004, 0x1084])
        for raw in (bytes([0]), bytes([2, 0]), bytes([4, 0, 4]), bytes([4]),
                    bytes([0x80]*10), bytes([0x80, 2, 0]), bytes([4, 0x80, 0])):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                early.functions(raw, 0x1000, 0x100)


@unittest.skipUnless(mem.KERNEL.is_file() and (HISTORY/"result.json").is_file(),
                     "local standalone capture required")
class EarlyCallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = early.plan()
        result = json.loads(mem.sealed(HISTORY/"result.json", early.RECEIPT))
        regs = {}
        for name in ("before_tcr", "after_tcr", "arm_init_target", *early.CALLS, "vm_return"):
            regs[name] = registers(HISTORY, name.lstrip("_"))
        cls.regs = regs
        boot = mem.sealed(HISTORY/"boot_args.bin", result["files"]["boot_args.bin"])
        _, pa, _, top = struct.unpack_from("<4Q", boot, 8)
        length, = struct.unpack_from("<I", boot, 0x68)
        cls.inputs = (pa, int(result["args_pa"], 16), top, length)

    def test_normal(self):
        state = early.transitions(self.plan, self.regs, *self.inputs)
        self.assertEqual(state["stack_samples_below_top"], [208, 288])
        self.assertTrue(self.plan["startup_writes_oslar"])

    @unittest.skipUnless(pin.MACH.is_file(), "local linked logger required")
    def test_terminal_link_refused(self):
        with self.assertRaisesRegex(ValueError, "terminal logger"):
            early.plan(pin.MACH, pin.KERNEL)

    def test_late_pe_call(self):
        regs = deepcopy(self.regs)
        regs["_PE_init_platform"]["x30"] = self.plan["late_pe_call"]+4
        with self.assertRaisesRegex(ValueError, "wrong BL edge"):
            early.transitions(self.plan, regs, *self.inputs)

    def test_call_and_stack_mutations(self):
        for stage, reg in (
                ("before_tcr", "x25"), ("after_tcr", "pc"), ("arm_init_target", "x0"),
                ("_cpu_data_init", "x0"), ("_PE_init_platform", "x1"),
                ("_pe_identify_machine", "sp"), ("_ml_parse_cpu_topology", "x30"),
                ("_SecureDTInit", "x0"), ("_kernel_startup_bootstrap", "TTBR0_EL1"),
                ("_arm_vm_init", "VBAR"), ("vm_return", "TTBR1_EL1"), ("vm_return", "pc")):
            changed = deepcopy(self.regs)
            changed[stage][reg] ^= 0x10
            with self.subTest(stage=stage, reg=reg), self.assertRaises(ValueError):
                early.transitions(self.plan, changed, *self.inputs)


if __name__ == "__main__":
    unittest.main()
