"""Check absence, malformed input, misalignment, release and development publication."""
from copy import deepcopy
from struct import pack
from unittest import TestCase

from board_timing import optional as opt
from board_timing.check import CPU, audit, host


class OptionalClockTest(TestCase):
    @classmethod
    def setUpClass(cls):
        cm = opt.laboratory()
        cls.dt, cls.work, cls.old = cm.__enter__()
        cls.addClassCleanup(cm.__exit__, None, None, None)
        cls.props, cls.projection = opt.board_input(cls.dt)
        cls.control = dict(opt.controls())[24_000_000]

    def packed(self, tree):
        return audit.pack_adt(self.dt, tree)

    def test_absent_rates_are_not_filled(self):
        for target, hz, scale in ((0, 19_200_000, (1, 1)), (24_000_000, 24_000_000, (5, 4))):
            self.assertIn("division by zero", host.clocks(self.old, self.projection, target, missing_bus=True))
            fields = opt.observe(self.work, self.projection, target)
            self.assertEqual(fields[:10], (0, 0, hz, 0, 1, 0, 1, 0, 1, hz))
            self.assertEqual(fields[10:], (0,) * 15 + scale)

    def test_positive_controls(self):
        for target, control in opt.controls():
            baseline = host.clocks(self.old, control, target)
            fields = opt.observe(self.work, control, target)
            self.assertEqual(list(fields[:3] + fields[-2:]), baseline)
            self.assertEqual(fields[3:9], (24_000_000, 1, 83, 2, 1, 1))
            self.assertEqual(fields[12:18], (24_000_000,) * 3 + (1_000_000_000,) * 3)

    def test_partial_rate_information(self):
        for key, cpu, bus, ratio in (("bus-frequency", 1_000_000_000, 0, (0, 1)),
                                     ("clock-frequency", 0, 24_000_000, (1, 1))):
            tree = audit.parse_adt(self.control)
            del tree[CPU][key]
            fields = opt.observe(self.work, self.packed(tree), 24_000_000)
            self.assertEqual(fields[:9], (bus, cpu, 24_000_000, bus, 1, 0, 1, *ratio))
            self.assertEqual(fields[12:18], (bus,) * 3 + (cpu,) * 3)

    def test_unaligned_u64_and_large_rate(self):
        tree = audit.parse_adt(self.control)
        raw = pack("<Q", 4_500_000_000)
        tree[CPU]["clock-frequency"] = raw
        if self.packed(tree).index(raw) % 8 == 0:
            tree[""]["extra"] = b""
        blob = self.packed(tree)
        self.assertEqual(blob.index(raw) % 8, 4)
        fields = opt.observe(self.work, blob, 24_000_000)
        self.assertEqual(fields[1], 0xffffffff)
        self.assertEqual(fields[15:18], (4_500_000_000,) * 3)

    def test_bus_slower_than_counter(self):
        tree = audit.parse_adt(self.control)
        tree[CPU]["bus-frequency"] = pack("<I", 12_000_000)
        self.assertEqual(opt.observe(self.work, self.packed(tree), 0)[7:9], (19_200_000, 12_000_000))

    def test_timebase_must_match_before_scaling(self):
        for frequency in (0, 24_000_000, 62_500_000):
            with self.subTest(cntfrq=frequency):
                opt.observe(self.work, self.projection, 24_000_000, counter_hz=frequency,
                            reject="OPD2511 counter disagrees with CNTFRQ_EL0")

    def test_refusals(self):
        for node, field, change, reason in (
                (CPU, "state", b"run", "missing running CPU"),
                (CPU, "timebase-frequency", None, "missing timebase-frequency"),
                (CPU, "timebase-frequency", bytes(4), "zero timebase-frequency"),
                (CPU, "timebase-frequency", pack("<Q", 1 << 32), "invalid counter width"),
                (CPU, "timebase-frequency", bytes(2), "invalid width for timebase-frequency"),
                (CPU, "bus-frequency", bytes(8), "zero bus-frequency"),
                (CPU, "clock-frequency", bytes(5), "invalid width for clock-frequency"),
                (CPU, "fixed-frequency", bytes(16), "invalid width for fixed-frequency"),
                ("/arm-io", "device_type", b"unterminated", "missing arm-io base"),
                ("/arm-io", "ranges", bytes(8), "missing arm-io base"),
                ("/arm-io", "ranges", bytes(24), "missing arm-io base")):
            with self.subTest(node=node, field=field, change=change):
                tree = deepcopy(self.props)
                if change is None:
                    del tree[node][field]
                else:
                    tree[node][field] = change
                opt.observe(self.work, self.packed(tree), 24_000_000, reject="OPD2511 " + reason)
        duplicate = deepcopy(self.props)
        duplicate["/cpus/cpu1"] = {**duplicate[CPU], "reg": pack("<I", 0x100)}
        opt.observe(self.work, self.packed(duplicate), 0, reject="OPD2511 multiple running CPUs")
