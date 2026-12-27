"""Mutation tests only change local, in-memory copies of archived inputs."""
from struct import pack, pack_into
from unittest import TestCase

from board_timing import android_power as a, vendor_archive as v


class AndroidPowerTest(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dt, cls.root, *_ = a.power.capture()
        phase = a.archive(a.PHASE, a.PHASE_SHA, "files")
        cls.cpu, cls.devices, cls.iomem = (phase(k+".txt").decode() for k in ("cpuinfo", "extended", "iomem"))

    def test_real_images_no_clock_or_firmware_inference(self):
        r = a.run()
        self.assertEqual(r["physical_handoff"], "HOLD")
        self.assertEqual(r["cntfrq_hz"], 19_200_000)
        self.assertEqual(r["android"]["reported_bogomips"], "38.40")
        self.assertEqual(r["android"]["compatible_lpj"], 76_800)
        self.assertEqual(r["graph"]["scmi_domains"], [0]*6+[1]*2)
        self.assertEqual(r["graph"]["shared_irq"]["rx_masks"], [7, 8])
        self.assertFalse(r["graph"]["shared_irq"]["exclusive"])
        self.assertIsNone(r["graph"]["selected_overlay"])
        self.assertFalse(r["graph"]["timer_always_on"]["canoe_base"])
        self.assertTrue(r["graph"]["timer_always_on"]["live"])
        for key in ("cpu_hz", "bus_hz", "measured_tick_rate_hz"):
            self.assertIsNone(r[key])
        self.assertFalse(r["deep_idle_proven"])
        for name, row in r["vendor"].items():
            self.assertEqual(row["directly_listed"], name != "qcom_lpm.ko")
            self.assertIsNone(row["runtime_binding"])

    def test_bad_kernel_and_archive_pins(self):
        with self.assertRaisesRegex(ValueError, "changed evidence"):
            a.archive(a.STOCK, a.PHASE_SHA, "images")
        with self.assertRaisesRegex(ValueError, "Android version mismatch"):
            a.kernel(a.archive(a.STOCK, a.STOCK_SHA, "images")("boot"), "uname=unknown")

    def test_android_clock_inconsistencies(self):
        for cpu, devices, hz in ((self.cpu, self.devices, 24_000_000),
                                 (self.cpu.replace("38.40", "38.41", 1), self.devices, 19_200_000),
                                 (self.cpu, self.devices.replace("psci-cpuidle", ""), 19_200_000)):
            with self.assertRaises(ValueError):
                a.runtime(cpu, devices, self.iomem, hz, 250)

    def test_uncoordinated_shared_rx_changes(self):
        soc = a.power.child(self.root, "soc")
        pdp1 = a.power.child(soc, "qcom,pdp1@0x1a980000")
        pdp0 = a.power.child(soc, "qcom,pdp0@0x19980000")
        for node, key, value in ((pdp1, "qcom,rx-chans", pack(">I", 9)),
                                 (pdp0, "qcom,rx-chans", pack(">I", 5)),
                                 (pdp1, "interrupts", pack(">III", 0, 35, 4)),
                                 (pdp1, "interrupts-extended", b""),
                                 (pdp1, "reg", pdp0.properties["reg"])):
            with self.subTest(key=key):
                original = node.properties.copy()
                try:
                    node.properties[key] = value
                    with self.assertRaisesRegex(ValueError, "PDP RX|shared RX"):
                        a.shared_rx(self.dt, self.root)
                finally:
                    node.properties.clear()
                    node.properties.update(original)

    def test_bad_ramdisk_or_dtb_header(self):
        with self.assertRaisesRegex(ValueError, "legacy LZ4"):
            v.ramdisk(b"")
        with self.assertRaisesRegex(ValueError, "LZ4 block bounds"):
            v.ramdisk(bytes.fromhex("02214c18 ffffffff"))
        with self.assertRaisesRegex(ValueError, "newc header"):
            v.module_files(b"070701", ("modules.load",))
        with self.assertRaisesRegex(ValueError, "AArch64"):
            v.modinfo(b"\x7fELF"+bytes(100))
        with self.assertRaisesRegex(ValueError, "vendor DTB bounds"):
            list(v.dtbs(pack(">II", 0xd00dfeed, 41)+bytes(32)))

    def test_short_or_overlapping_tables(self):
        image = bytearray(4096)
        image[:8] = b"VNDRBOOT"
        pack_into("<5I", image, 8, 4, 4096, 0, 0, 1)
        pack_into("<IIQ4I", image, 2096, 2128, 1, 0, 108, 1, 108, 0)
        with self.assertRaisesRegex(ValueError, "single PLATFORM"):
            v.split_vendor(image)
        pack_into(">8I", image, 0, 0xd7b7ab1e, len(image), 32, 32, 1, 32, 4096, 0)
        pack_into(">II", image, 32, 40, 32)
        with self.assertRaisesRegex(ValueError, "DTBO bounds"):
            list(v.overlays(image))
