"""Use the pinned captures, with negative changes only to disposable copies."""
from copy import deepcopy
from struct import pack
from unittest import TestCase

from board_timing import guest, host, check
from board_timing.check import audit, mem, CPU, INTC


class Timing(TestCase):
    @classmethod
    def setUpClass(cls):
        cm = host.readers()
        cls.dt, cls.pe, cls.exe = cm.__enter__()
        cls.addClassCleanup(cm.__exit__, None, None, None)
        data, cls.ids, _, digest, _ = audit.evidence(audit.WORKSPACE)
        cls.gic = data["gic"]
        cls.raw = mem.sealed(mem.ARCHIVE/"live-opd2511-20261225.dtb", digest)
        reading = mem.third_observation()["readings"]
        cls.mpidr = int(reading["mpidr"], 16)
        cls.hz = reading["counter_hz"]
        cls.base = check.discover(cls.dt, cls.dt.read_fdt(cls.raw), cls.gic, cls.ids, cls.hz, cls.mpidr)
        cls.props, cls.blob = check.projection(cls.dt, cls.base)

    def test_exact_generic_timer(self):
        root = self.dt.read_fdt(self.raw)
        mmio = check.select(root, "arm,armv7-timer-mem")
        timer = check.select(root, "arm,armv8-timer")
        self.assertEqual(mmio.scalar("clock-frequency"), timer.scalar("clock-frequency"))
        self.assertIn("reg", mmio.properties)
        self.assertNotIn("reg", timer.properties)
        self.assertEqual(self.base["virtual_intid"], 27)
        self.assertEqual(self.gic["interrupt_cells"][1]+16, 25)

    def test_fdt_refusals(self):
        for name, key, change, reason in (
            ("timer", "clock-frequency", pack(">I", 24_000_000), "optical counter"),
            ("timer", "interrupts", pack(">12I", 1,13,0xff08,1,11,0xff08,1,14,0xff08,1,10,0xff08),
             "virtual timer interrupt"),
            ("timer", "interrupts-extended", b"", "architected timer"),
            ("timer@17810000", "compatible", b"arm,armv8-timer\0", "ambiguous"),
            ("soc", "interrupt-parent", pack(">I", 5), "interrupt provider"),
            ("interrupt-controller@17000000", "redistributor-stride", pack(">Q", 0x20000), "B29 GIC"),
            ("cpu@0", "clocks", pack(">II", 5, 1), "clock specifier"),
            ("cpu@0", "clock-frequency", pack(">I", 1_000_000_000), "reassess"),
        ):
            with self.subTest(name=name, key=key):
                root = self.dt.read_fdt(self.raw)
                node, = (n for n in root.walk() if n.name == name and n.parent.name in ("", "cpus", "soc"))
                node.properties[key] = change
                with self.assertRaisesRegex(ValueError, reason):
                    check.discover(self.dt,root,self.gic,self.ids,self.hz,self.mpidr)

    def test_armcpu_reader_refusals(self):
        for path, key, change, code in (
                (CPU, "device_type", b"CPU\0", 4),
                (CPU, "state", b"off\0", 3),
                (INTC, "compatible", b"arm,gic-v2\0", 5),
                (INTC, "reg", bytes(16), 5),
                (INTC, "reg", pack("<4Q",0,0xffff,0x80000,0x200000), 5),
                (INTC, "reg", pack("<4Q",0,0x10000,0x80000,0x1ffff), 5),
                ("/arm-io", "ranges", pack("<3Q",0,0x17000000,0x27ffff), 5)):
            p = deepcopy(self.props)
            p[path][key] = change
            with self.subTest(path=path, key=key):
                host.read_props(self.exe,audit.pack_adt(self.dt,p),self.mpidr,reject=code)

    def test_stride_fallback_is_not_board_admission(self):
        for value, expected in ((None,0),(pack("<I",0x40000),0),(pack("<Q",0x60000),0),
                                (pack("<Q",0x20000),0x20000)):
            p = deepcopy(self.props)
            if value is None:
                del p[INTC]["redistributor-stride"]
            else:
                p[INTC]["redistributor-stride"] = value
            fields = host.read_props(self.exe,audit.pack_adt(self.dt,p), self.mpidr)
            self.assertEqual(fields["stride"],expected)
            with self.assertRaisesRegex(ValueError, "stride"):
                audit.check_gic(p,self.gic,len(self.ids))

    def test_missing_properties_on_guest_control(self):
        # Only mutate an archived ArmVirt tree. Never promote its values to the OPD2511 projection.
        blob, trace = guest.replay("test-5dbunzfm")
        orig = audit.parse_adt(blob)
        self.assertEqual(audit.pack_adt(self.dt,orig),blob)
        target = trace["target_hz"]
        self.assertEqual(host.clocks(self.pe,blob,target),[24_000_000,1_000_000_000,24_000_000,5,4])
        no_bus = deepcopy(orig)
        del no_bus[CPU]["bus-frequency"]
        diagnostic = host.clocks(self.pe,audit.pack_adt(self.dt,no_bus),target,missing_bus=True)
        self.assertEqual(diagnostic,host.clocks(self.pe,self.blob,target,missing_bus=True))
        no_cpu = deepcopy(orig)
        del no_cpu[CPU]["clock-frequency"]
        self.assertEqual(host.clocks(self.pe,audit.pack_adt(self.dt,no_cpu),target),
                         [24_000_000,0,24_000_000,5,4])
