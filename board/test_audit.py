"""Negative controls use generated reference data, never target observations."""
import os
from pathlib import Path
import struct
import tempfile
import unittest

import audit


class BoardAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ws = audit.WORKSPACE
        child = ws / "m1-work/board-audit"
        child.mkdir(exist_ok=True, parents=True)
        os.environ["TMPDIR"] = str(child)
        cls.derived = ws / "m1-work/check4"
        cls.dt, board, _ = audit.sources(ws, cls.derived)
        cls.device, cls.ids, cls.pairs, _, _ = audit.evidence(ws)
        cls.hz = cls.device["generic_timer"]["android_dt_hz"]
        cls.gic = cls.device["gic"]
        with tempfile.TemporaryDirectory(dir=child) as d:
            cls.blob, cls.ref = audit.reference(cls.dt, board, Path(d))

    def setUp(self):
        self.tree = audit.parse_adt(self.blob)
        self.boot = self.tree["/cpus/cpu0"]
        self.intc = self.tree["/arm-io/intc"]

    def topology(self, mpidr=None):
        return audit.check_topology(self.tree, self.ids, self.hz, mpidr)

    def mapping(self):
        return audit.check_gic(self.tree, self.gic, len(self.ids))

    def test_reference_is_not_hardware_validation(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as d:
            report = audit.audit(audit.WORKSPACE, self.derived, Path(d))
        self.assertEqual(report["physical_handoff"], "HOLD")
        self.assertIn("boot MPIDR_EL1", report["unknown"])
        self.assertEqual(report["opd2511_captures"]["nonempty_merged_ranges"], 18)
        self.assertIn("division by zero", report["blockers"]["host_pe_probe"]["reference_ubsan"])
        self.assertEqual(self.mapping()["possible_frames"], 8)
        self.assertIsNone(self.mapping()["observed_frames"])
        self.assertFalse(self.ref["smp_requested"])

    def test_unrelated_memory_failure_is_not_success(self):
        with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as d:
            with self.assertRaisesRegex(ValueError, "unexpected generator error"):
                audit.reject_memory(self.dt, Path(d), self.pairs[:1])

    def test_adt_truncation(self):
        with self.assertRaisesRegex(ValueError, "truncated"):
            audit.parse_adt(self.blob[:-1])

    def test_state_required(self):
        self.tree["/cpus/cpu5"].pop("state")
        with self.assertRaisesRegex(ValueError, "state"):
            self.topology()

    def test_running_must_be_unique(self):
        self.tree["/cpus/cpu1"]["state"] = b"running\0"
        with self.assertRaisesRegex(ValueError, "one running"):
            self.topology()

    def test_unknown_boot_affinity_cannot_be_inferred_from_midr(self):
        self.assertNotIn("MPIDR_EL1", self.device["cpu"]["registers"])
        self.assertEqual(self.topology(0x81000000)["running_reg"], "0x0")
        for mpidr in (0x80000100, 0x80010000, 0x180000000):
            with self.subTest(mpidr=mpidr), self.assertRaisesRegex(ValueError, "conflicts"):
                self.topology(mpidr)

    def test_aff2_survives_and_cannot_alias(self):
        self.assertEqual(self.topology()["ids"][-2:], ["0x10000", "0x10100"])
        self.tree["/cpus/cpu6"]["reg"] = struct.pack("<I", self.ids[6] & 0xffff)
        with self.assertRaisesRegex(ValueError, "alias"):
            self.topology()

    def test_wrong_cpu_endian(self):
        self.tree["/cpus/cpu1"]["reg"] = struct.pack(">I", 0x100)
        with self.assertRaisesRegex(ValueError, "alias"):
            self.topology()

    def test_bad_cpu_reg_size(self):
        self.boot["reg"] = bytes(2)
        with self.assertRaisesRegex(ValueError, "reg"):
            self.topology()

    def test_default_cluster_metadata_collides(self):
        status = audit.cluster_defaults(self.tree)
        self.assertFalse(status["coherent"])
        for key, last_id in (("E", 5), ("P", 1)):
            group = status["groups"][key]
            self.assertEqual(group["first_die_cluster_id"], 0)
            self.assertEqual(group["last_die_cluster_id"], last_id)
            self.assertFalse(group["distinct_cluster_core_ids"])

    def test_explicit_synthetic_cluster_indices(self):
        for i, reg in enumerate(self.ids):
            cpu = self.tree[f"/cpus/cpu{i}"]
            cpu["die-cluster-id"] = struct.pack("<I", reg >> 16)
            cpu["cluster-core-id"] = struct.pack("<I", (reg >> 8) & 255)
        self.assertTrue(audit.cluster_defaults(self.tree)["coherent"])

    def test_wrong_cluster_policy(self):
        self.tree["/cpus/cpu7"]["cluster-type"] = struct.pack("<I", ord("E"))
        with self.assertRaisesRegex(ValueError, "cluster"):
            self.topology()

    def test_do_not_substitute_virtual_timebase_for_hardware(self):
        self.boot["timebase-frequency"] = struct.pack("<I", self.ref["target_hz"])
        with self.assertRaisesRegex(ValueError, "timebase-frequency"):
            self.topology()

    def test_zero_bus_frequency(self):
        self.boot["bus-frequency"] = bytes(8)
        with self.assertRaisesRegex(ValueError, "bus-frequency"):
            self.topology()

    def test_gic_maintenance_is_not_virtual_timer(self):
        cells = self.gic["interrupt_cells"]
        for irq in (cells, [1, 13, 0xff08, 1, 14, 0xff08, *cells, 1, 10, 0xff08]):
            with self.subTest(irq=irq), self.assertRaisesRegex(ValueError, "timer interrupt"):
                audit.virtual_timer(irq)

    def test_gic_compatible_is_exact(self):
        for compat in (b"apple,aic\0", b"arm,gic-v3", b"arm,gic-v3\0arm,gic\0"):
            self.intc["compatible"] = compat
            with self.subTest(compat=compat), self.assertRaisesRegex(ValueError, "compatible"):
                self.mapping()

    def test_gic_relative_reg_required(self):
        self.intc["reg"] = struct.pack("<4Q", *self.gic["reg"][0], *self.gic["reg"][1])
        with self.assertRaisesRegex(ValueError, "outside arm-io"):
            self.mapping()

    def test_gic_redistributor_capacity(self):
        self.intc["reg"] = self.intc["reg"][:24] + struct.pack("<Q", 7 * self.gic["stride"])
        with self.assertRaisesRegex(ValueError, "short GIC"):
            self.mapping()

    def test_never_guess_stride_from_unobserved_vlpis(self):
        for raw in (b"", struct.pack("<I", 0x40000), struct.pack("<Q", 0x20000)):
            self.intc["redistributor-stride"] = raw
            with self.subTest(stride=raw), self.assertRaisesRegex(ValueError, "stride"):
                self.mapping()


if __name__ == "__main__":
    unittest.main()
