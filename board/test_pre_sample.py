"""Synthetic negative controls. No photograph, decoded private record or device required."""
import subprocess
import unittest

import pre_sample as s


class SampledCPU(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ctx = s.probes()
        cls.inputs = ctx.__enter__()
        cls.addClassCleanup(ctx.__exit__, None, None, None)

    def setUp(self):
        self.label = 0xd0000304
        self.pre = dict(stage=1, tile_id=self.label, daif=0x40, map_hash=17,
                        mpidr=0x81010000, hz=self.inputs[0]["android_timer_hz"])
        self.controls = dict(bus=120000000, cpu=720000000, psci="smc",
                             chain=s.HERE.parent / "chain/test-3lps1kvb")

    def exercise(self, **options):
        return s.run(self.inputs, {"pre": self.pre}, self.label, "operator-OPD2511", **options)

    def test_aff2_identity_without_clock_or_memory_assumptions(self):
        r = self.exercise()
        self.assertIsNone(r["pe_controls"])
        self.assertEqual(r["physical_clocks_hz"], dict(bus=None, cpu=None))
        self.assertEqual(r["cpu_lookup"]["single"]["logical_index"], 0)
        self.assertEqual(r["cpu_lookup"]["historical_6_plus_2"]["logical_index"], 6)
        for row in r["cpu_lookup"].values():
            self.assertEqual((row["reg"], row["hz"]), ("0x10000", self.pre["hz"]))

    def test_cpu_fragment_has_no_unobserved_properties(self):
        _, dt, ids, *_ = self.inputs
        tree = s.audit.parse_adt(s.cpu_fragment(dt, ids, 0x10000, self.pre["hz"]))
        self.assertEqual(set(tree), {"", "/cpus"} | {f"/cpus/cpu{i}" for i in range(8)})
        for i in range(8):
            props = {"reg", "state"} | ({"timebase-frequency"} if i == 6 else set())
            self.assertEqual(set(tree[f"/cpus/cpu{i}"]), props)

    def test_xnu_consumer_rejects_wrong_cpu_and_rate(self):
        _, dt, ids, _, lookup, _ = self.inputs
        hz = self.pre["hz"]
        for selected, rate, status in ((0, hz, 8), (0x10000, hz+1, 4)):
            with self.subTest(selected=selected, rate=rate):
                result = subprocess.run([str(lookup), str(self.pre["mpidr"]), str(hz)],
                                        input=s.cpu_fragment(dt, ids, selected, rate),
                                        capture_output=True, timeout=5)
                self.assertEqual(result.returncode, status)
                self.assertFalse(result.stdout)

    def test_no_matching_by_label_alone(self):
        for bad in (dict(stage=2), dict(tile_id=0x40000304), dict(tile_id=self.label+1),
                    dict(mpidr=0x80000900), dict(hz=62500000), dict(hz=24000000), dict(daif=3)):
            with self.subTest(changes=bad), self.assertRaises(ValueError):
                s.checked_sample(self.inputs[0], {"pre": self.pre | bad}, self.label, "operator-OPD2511")
        with self.assertRaisesRegex(ValueError, "only stage 1"):
            s.checked_sample(self.inputs[0], {"pre": self.pre, "post": {}}, self.label, "operator-OPD2511")
        with self.assertRaisesRegex(ValueError, "provenance"):
            s.checked_sample(self.inputs[0], {"pre": self.pre}, self.label, "QEMU")

    def test_explicit_clocks_never_become_physical(self):
        r = self.exercise(**self.controls)
        self.assertFalse(r["ebs_verified"] or r["owned_physical_window_verified"])
        self.assertEqual(r["physical_handoff"], "HOLD")
        self.assertEqual(r["physical_clocks_hz"], dict(bus=None, cpu=None))
        for name in ("single", "reference_6_plus_2"):
            row = r["pe_controls"][name]
            self.assertEqual(row["running_reg"], "0x10000")
            self.assertEqual(row["pe_bus_cpu_counter_hz"], (120000000, 720000000, self.pre["hz"]))

    def test_partial_host_options_rejected(self):
        for key in self.controls:
            with self.subTest(missing=key), self.assertRaisesRegex(ValueError, "incomplete"):
                self.exercise(**(self.controls | {key: None}))

    def test_unverified_guest_window_rejected(self):
        with self.assertRaisesRegex(ValueError, "ownership unknown"):
            self.exercise(**(self.controls | {"chain": s.HERE.parent / "chain/test-tcqsiu_y"}))
