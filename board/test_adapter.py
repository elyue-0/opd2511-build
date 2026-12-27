"""Host-only regression against the archived QEMU window and explicit test CPU data."""
import os
from pathlib import Path
import tempfile
import unittest

import adapter as a
import audit
from pe_probe import compile_pe

CPUS = a.REFERENCE
RATES = a.Clocks(19200000, 96000000, 384000000)
CHAIN = audit.HERE.parent / "chain"


class Adapter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ws = audit.WORKSPACE
        derived = ws / "m1-work/check4"
        cls.dt, _, _ = audit.sources(ws, derived)
        cls.device, ids, *_ = audit.evidence(ws)
        if ids != [c.reg for c in CPUS]:
            raise ValueError("input CPU list drift")
        scratch = ws / "m1-work/board-audit"
        scratch.mkdir(parents=True, exist_ok=True)
        os.environ["TMPDIR"] = str(scratch)
        work = tempfile.TemporaryDirectory(dir=scratch)
        cls.addClassCleanup(work.cleanup)
        cls.host = compile_pe(derived / "xnu/pexpert", Path(work.name))

    def simulate(self, **changes):
        params = dict(chain=CHAIN / "test-3lps1kvb", gic=self.device["gic"], cpus=CPUS,
                      mpidr=0x81010100, clocks=RATES, single=False, psci="smc")
        return a.exercise(self.host, self.dt, **(params | changes))

    def test_each_cpu_can_be_selected_without_reordering(self):
        for c in CPUS:
            with self.subTest(cpu=c.reg):
                report = self.simulate(mpidr=0x81000000 | c.reg)
                self.assertEqual(report["running_reg"], hex(c.reg))
                self.assertEqual(len(set(report["die_cluster_core"])), 8)
                self.assertEqual(report["guest_reservation_bytes"], 0x10004000)
                self.assertEqual(report["guest_window_bytes"], 0x10000000)

    def test_single_nonzero_affinity_without_psci(self):
        result = self.simulate(single=True, cpus=[CPUS[-1]], psci=None)
        self.assertEqual(result["cpu_count"], 1)
        self.assertEqual(result["running_reg"], "0x10100")
        self.assertEqual(result["die_cluster_core"], [(0, 1, 1)])

    def test_order_independent_and_64bit_cpu_rate(self):
        result = self.simulate(cpus=CPUS[::-1], clocks=RATES._replace(cpu=4800000000))
        self.assertEqual(result["pe_bus_cpu_counter_hz"], (RATES.bus, 0xffffffff, RATES.counter))
        self.assertEqual(result["running_reg"], "0x10100")

    def test_no_physical_claim_from_gaps(self):
        cpu = self.device["cpu"]["registers"]
        with self.assertRaisesRegex(ValueError, "MPIDR"):
            self.simulate(mpidr=cpu.get("MPIDR_EL1"))
        with self.assertRaisesRegex(ValueError, "clocks"):
            self.simulate(clocks=a.Clocks(cpu.get("CNTFRQ_EL0"), None, None))

    def test_missing_or_invalid_clock(self):
        for bad in (None, RATES._replace(counter=0), RATES._replace(bus=None),
                    RATES._replace(cpu=False), RATES._replace(cpu=0), RATES._replace(counter=1 << 32)):
            with self.subTest(clocks=bad), self.assertRaisesRegex(ValueError, "clocks"):
                self.simulate(clocks=bad)

    def test_bus_precheck_uses_effective_pe_timebase(self):
        for kwargs, threshold, scale in (({}, 24_000_000, (5, 4)),
                                         ({"target_hz": 0}, RATES.counter, (1, 1)),
                                         ({"target_hz": RATES.counter}, RATES.counter, (1, 1)),
                                         ({"target_hz": 12_000_000}, 12_000_000, (5, 8)),
                                         # Fraction exceeds PE's limit. The native clock survives.
                                         ({"target_hz": 24_000_001}, RATES.counter, (1, 1))):
            with self.subTest(target=kwargs):
                with self.assertRaisesRegex(ValueError, "clocks"):
                    self.simulate(clocks=RATES._replace(bus=None), **kwargs)
                with self.assertRaisesRegex(ValueError, "bus_to_dec_rate_den"):
                    self.simulate(clocks=RATES._replace(bus=threshold-1), **kwargs)
                report = self.simulate(clocks=RATES._replace(bus=threshold), **kwargs)
                self.assertEqual(report["pe_effective_timebase_hz"], threshold)
                self.assertEqual(report["pe_scale"], scale)
                self.assertEqual(report["pe_bus_cpu_counter_hz"], (threshold, RATES.cpu, RATES.counter))
        with self.assertRaisesRegex(ValueError, "bus_to_dec_rate_den"):
            self.simulate(clocks=RATES._replace(bus=RATES.counter))

    def test_bare_tree_is_native_before_a_host_selects_its_target(self):
        params = dict(mpidr=0x80000000, clocks=RATES._replace(bus=RATES.counter), single=True)
        args = self.dt, CHAIN / "test-3lps1kvb", self.device["gic"], CPUS
        blob, *_ = a.build(*args, **params)
        props = audit.parse_adt(blob)["/cpus/cpu0"]
        self.assertEqual(audit.unpack(props, "timebase-frequency", "I"), (RATES.counter,))
        with self.assertRaisesRegex(ValueError, "bus_to_dec_rate_den"):
            a.build(*args, **params, target_hz=a.REFERENCE_TIMEBASE_HZ)

    def test_saturated_rates_and_uint32_target(self):
        for hz in (0xffffffff, 1 << 32, (1 << 32) + 1, (1 << 64) - 1):
            with self.subTest(hz=hz):
                report = self.simulate(clocks=a.Clocks(0xffffffff, hz, hz), target_hz=0)
                self.assertEqual(report["pe_bus_cpu_counter_hz"], (0xffffffff,) * 3)
                self.assertEqual(report["pe_effective_timebase_hz"], 0xffffffff)
        for target in (None, True, -1, 1 << 32):
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "timebase target"):
                self.simulate(target_hz=target)
        for field in ("bus", "cpu"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "clocks"):
                self.simulate(clocks=RATES._replace(**{field: 1 << 64}))

    def test_unrepresented_mpidrs(self):
        for value in (None, 0, 0x80000201, 0x180000000, 0x512f0021):
            with self.subTest(mpidr=value), self.assertRaisesRegex(ValueError, "MPIDR"):
                self.simulate(mpidr=value)

    def test_duplicate_cpu_tuple_or_affinity(self):
        for bad in (CPUS[7]._replace(core=0), CPUS[7]._replace(reg=0x10000)):
            with self.subTest(cpu=bad), self.assertRaisesRegex(ValueError, "duplicate"):
                self.simulate(cpus=CPUS[:-1] + (bad,))

    def test_no_assumed_psci(self):
        with self.assertRaisesRegex(ValueError, "PSCI"):
            self.simulate(psci=None)

    def test_older_archive_has_no_window_proof(self):
        older = CHAIN / "test-tcqsiu_y"
        self.assertEqual(a.gate.simulated(older)[2]["prefix_reservation"], "NOT_RECORDED")
        for missing in (older, None, True, (0x886000000, 0x10004000)):
            with self.subTest(chain=missing), self.assertRaisesRegex(ValueError, "ownership unknown"):
                self.simulate(chain=missing)


if __name__ == "__main__":
    unittest.main()
