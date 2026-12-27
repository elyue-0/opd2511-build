"""Regression for the source experiment and detached TCG observations. No guest launch."""
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import unittest

from . import cold_guest as g
from .cold_guest import src, t

HISTORY = Path(os.getenv("OPD_COLD_GUEST", t.mem.ROOT.parent/
                         "round4/main/solo-8659820/transition-source/direct2"))


def encoded(obj):
    return (json.dumps(obj, indent=2, sort_keys=True)+"\n").encode()


class Guards(unittest.TestCase):
    def test_refuse_unreviewed_source(self):
        with self.assertRaisesRegex(ValueError, "pinned start.s"):
            src.staged(b"unreviewed")

    def test_sites_and_branch_steps(self):
        self.assertEqual(list(g.POINTS.values()), sorted(set(g.POINTS.values())))
        self.assertEqual(len(g.POINTS), 17)
        for dest, origin in g.STEP.items():
            self.assertEqual(list(g.POINTS).index(dest), list(g.POINTS).index(origin)+1)


@unittest.skipUnless(HISTORY.is_dir() and src.source.M1.is_dir() and all(k.is_file() for k, _ in t.KERNELS.values()),
                     "local source, linked kernels and fragment captures required")
class Actual(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as temp:
            cls.normal, cls.trial = src.objects(Path(temp))
        cls.p, cls.r, _, _, cls.pcs = g.fixture(cls.normal, cls.trial, "strict", "carry")
        cls.regs = json.loads((HISTORY/"strict-carry/registers.json").read_bytes())

    def test_source_guard_and_preexisting_path(self):
        raw = (src.source.M1/src.source.SOURCES[0]).read_bytes()
        changed = src.staged(raw)
        self.assertEqual(raw.decode().split(src.WARM)[1], changed.split(src.WARM)[1])
        self.assertEqual(changed.count("Lopd_keep_identity_vector"), 2)
        self.assertEqual(changed.count(src.SWITCH), 1)
        self.assertNotIn("OSLAR_EL1", changed.split(src.diagnostic.FIRST)[1].split(src.COMMON)[0])
        self.assertEqual(t.digest(encoded(src.review(self.normal, self.trial))),
                         "3d51165b3ad0073c7fe5b290002fc6e91f526814cc0e11c16886f87ea21afdbf")

    def test_mutated_object_control(self):
        start = self.trial.sections[src.TEXT].offset
        for offset in (0x1c, 0x2d0, 0x3b8, 0x3ec, 0x3f4, 0x408, 0x40c, 0x418):
            raw = bytearray(self.trial.raw)
            raw[start+offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                src.verify_objects(self.normal, src.Image(bytes(raw)))

    def test_early_alias_and_warm_contamination(self):
        for label, key, mask in (("low_synced", "VBAR", 2048), ("exception_pa", "sp", 1 << 32),
                                 ("select_vector", "x21", 1), ("kept_low", "TTBR1_EL1", 4096),
                                 ("before_mmu", "SCTLR", 1), ("mmu_synced", "VBAR", 2048),
                                 ("mmu_synced", "SP_EL1", 1 << 32), ("exception_kva", "SP_EL0", 4096),
                                 ("exception_kva", "sp", 16384), ("stacks_kva", "sp", 4096),
                                 ("install_high", "x0", 16), ("high_synced", "VBAR", 16),
                                 ("ret", "x0", 4), ("arm_init", "x30", 4), ("arm_init", "ESR_EL1", 1)):
            with self.subTest(label=label, key=key), self.assertRaises(ValueError):
                regs = deepcopy(self.regs)
                regs[label][key] ^= mask
                g.validate(self.p, self.r, self.pcs, regs)
        for label in ("kept_low", "before_mmu", "mmu_synced", "install_high"):
            with self.assertRaisesRegex(ValueError, "vector base"):
                regs = deepcopy(self.regs)
                regs[label]["VBAR"] = regs["arm_init"]["VBAR"]
                g.validate(self.p, self.r, self.pcs, regs)

    def test_archived_72_stops(self):
        report = g.review(HISTORY)
        self.assertEqual(t.digest(encoded(report)),
                         "2b27b00ee0d37d245bd0e17a466677aabe15e6117d6d10406e81fad5632ab526")
        self.assertEqual(sum(row["stops"] for row in report["cases"].values()), 72)
        for row in report["cases"].values():
            self.assertTrue(row["low_through_mmu_sync"] and row["high_after_stacks"])
            self.assertFalse(row["arm_init_executed"])
            self.assertEqual(row["physical_handoff"], "HOLD")
        self.assertFalse(report["experiment"]["full_link"] or report["experiment"]["warm_path_exercised"])


if __name__ == "__main__":
    unittest.main()
