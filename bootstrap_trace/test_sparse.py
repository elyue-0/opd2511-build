"""No QEMU. Exercise high address guards and reject edited copies of saved data."""
from pathlib import Path
import json
import shutil
import tempfile
import unittest

from board_entry_memory import check as mem, prelog
from bootstrap_trace import sparse as s
from entry_board import checkpoint as pin


HERE = mem.ROOT.parent / "round4/a04/sparse-02"
RECEIPT = "fa912612981a3270554dad549795c797cab3639f5c02c367616e61bc8eb8f42f"
CARRY = HERE.parent / "sparse-carry-01"
CARRY_RECEIPT = "0d92350196c13bb80ea9af10521739732224c1ca1832e695e807a750d443bbf1"


class Model(unittest.TestCase):
    def test_pa32_carry(self):
        r = dict(pa=s.CROSSING+mem.PREFIX, root=0x8fffb7000)
        tables = s.tables(r)
        inj = s.fault("lost_carry", r, tables)
        self.assertEqual(inj["address"], 0x8fffba000)
        self.assertEqual(inj["old"], 0x900000000 | prelog.LEAF)
        self.assertEqual(inj["new"], 0x800000000 | prelog.LEAF)
        with self.assertRaisesRegex(ValueError, "unsupported direct guest PA"):
            s.command(dict(pa=r["pa"]+mem.BLOCK))
        with self.assertRaisesRegex(ValueError, "unexpected case"):
            s.fault("truncated_leaf", r, tables)

    def test_bounds(self):
        good = dict(peak_bytes=1, max_bytes=s.LIMIT, swap_max=0, events=dict(max=0, oom=0, oom_kill=0))
        s.budget_check(good)
        for key, value in (("peak_bytes", -1), ("peak_bytes", s.LIMIT+1), ("max_bytes", 4*s.LIMIT),
                           ("swap_max", 1), ("events", good["events"] | dict(oom=1))):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "memory limit"):
                s.budget_check(good | {key: value})

    def test_faults_preserve_flags(self):
        r = dict(pa=s.BASE+mem.PREFIX, root=0x8861b7000, args=0x887a24000)
        tables = s.tables(r)
        root = s.fault("truncated_root", r, tables)
        self.assertEqual(root["new"], 0x861b7000)
        leaf = s.fault("truncated_leaf", r, tables)
        self.assertEqual(leaf["new"], 0x95e00000 | prelog.LEAF)
        self.assertEqual(leaf["old"] ^ leaf["new"], 1 << 35)
        self.assertIsNone(s.fault("control", r, tables))
        with self.assertRaisesRegex(ValueError, "unexpected case"):
            s.fault("unknown", r, tables)


@unittest.skipUnless(pin.MACH.is_file() and (HERE/"result.json").is_file(),
                     "local linked logger and high PA records required")
class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = s.prepare()
        cls.result = json.loads(mem.sealed(HERE/"result.json", RECEIPT))

    def test_review(self):
        self.assertEqual(s.receipt(HERE, self.inputs), self.result)

    @unittest.skipUnless((CARRY/"result.json").is_file(), "carry record required")
    def test_carry_capture(self):
        pinned = json.loads(mem.sealed(CARRY/"result.json", CARRY_RECEIPT))
        crossing = s.prepare(crossing=True)
        result = s.receipt(CARRY, crossing)
        self.assertEqual(result, pinned)
        for part in ("entry", "cold"):
            self.assertEqual(result["loaded_range_hashes"][part], self.result["loaded_range_hashes"][part])
        with self.assertRaisesRegex(ValueError, "command drift"):
            s.receipt(CARRY, self.inputs)
        with self.assertRaisesRegex(ValueError, "command drift"):
            s.receipt(HERE, crossing)

    def test_mutations(self):
        for case, name, index, reason in (
                ("control", "generated.bin", -1, "table initialization"),
                ("control", "args.bin", -1, "record differs"),
                ("control", "terminal.bgrx", 3, "terminal frame"),
                ("control", "terminal.bgrx", s.tcg.OFFSET+3, "terminal frame"),
                ("truncated_leaf", "final.bin", 16, "table or record"),
                ("truncated_root", "terminal.bgrx", s.tcg.OFFSET, "terminal frame")):
            with self.subTest(case=case, name=name, byte=index), tempfile.TemporaryDirectory() as temp:
                d = Path(temp)/case
                shutil.copytree(HERE/case, d)
                b = bytearray((d/name).read_bytes())
                b[index] ^= 1
                (d/name).write_bytes(b)
                with self.assertRaisesRegex(ValueError, reason):
                    s.verify_case(d, case, self.inputs)


if __name__ == "__main__":
    unittest.main()
