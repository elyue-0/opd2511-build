"""Offline regressions using sealed local observations and in-memory negative controls."""
import json
import struct
import unittest
from unittest.mock import patch

from .compare import compare, sources
from .snapshot import DSC, PANEL, child, describe, load


def words(*nums):
    return struct.pack(">" + str(len(nums)) + "I", *nums)


class TestInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.board, cls.gop = load()
        cls.log, cls.code = sources()
        cls.active, cls.mdp, cls.panel, _ = cls.board.selection()
        cls.snapshot = describe(cls.board, cls.gop)

    def reject(self, node, field, value, reason):
        with patch.dict(node.properties, {field: value}):
            with self.assertRaisesRegex(ValueError, reason):
                describe(self.board, self.gop)

    def test_inventory(self):
        record = self.snapshot
        self.assertEqual(record["panel"], PANEL)
        self.assertNotEqual(record["panel"], record["default_panel"])
        self.assertEqual(record["admission"], "HOLD")
        self.assertEqual(record["plane"]["gop_status"], "HOLD")
        self.assertFalse(record["plane"]["scanout_verified"])
        self.assertIsNone(record["timings"]["active_hz"])
        self.assertIsNone(record["touch"]["mount"])
        self.assertEqual(record["plane"]["tile_first_byte"], "0xfd6e99c0")
        self.assertEqual(record["plane"]["tile_last_pixel"], "0xfd82463c")
        self.assertEqual(record["dpu"]["intid"], 115)
        self.assertEqual(record["touch"]["spi_intid"], 888)
        self.assertEqual(record["power"]["i2c_bases"], ["0x1984000", "0x1988000"])
        self.assertEqual([m["nominal_pixels_s"] for m in record["timings"]["modes"]],
                         [1185840000, 1259919360, 957974400, 1185840000, 957974400, 957974400, 1185840000])

    def test_redaction_and_selection(self):
        chosen = child(self.board.root, "chosen")
        args = chosen.properties["bootargs"]
        self.assertIn(b"PanelSN-", args)
        self.assertNotIn("PanelSN-", json.dumps(self.snapshot))
        self.assertNotIn("bootargs", json.dumps(self.snapshot))
        self.reject(chosen, "bootargs", args.replace(PANEL.encode(), b"unrelated"), "selection disagree")
        self.reject(chosen, "bootargs", args[:-1] + b" touch_panel0=other\0", "ambiguous")
        self.reject(self.active, "qcom,dsi-default-panel", self.panel.properties["phandle"], "fallback")
        self.reject(self.panel, "status", b"disabled\0", "missing or ambiguous")

    def test_route_rejections(self):
        for prop, reason in [("qcom,dsi-ctrl", "route"), ("qcom,dsi-phy", "pairing")]:
            a, b = self.active.cells(prop)
            self.reject(self.active, prop, words(b, a), reason)
            self.reject(self.active, prop, words(a, a), "dual DSI")
        self.reject(self.mdp, "interrupts", words(1, 83, 4), "GIC SPI")
        cb = child(self.board.soc, "qcom,smmu_sde_unsec_cb")
        self.reject(cb, "iommus", words(*cb.cells("iommus")[:2], 0), "handoff")

    def test_panel_rejections(self):
        t = self.panel.children[0].children[0]
        self.reject(t, DSC + "slice-width", words(849), "DSC coverage")
        self.reject(self.panel, "qcom,dsi-supported-dfps-list", words(120, 144), "DFPS index")
        self.reject(self.panel, "qcom,dsi-dfps-vfp-list", words(26, 26), "DFPS column")
        self.reject(self.panel, "qcom,dsi-dfps-vbp-list", words(*([52] * 7)), "DFPS column")
        self.reject(self.panel, "qcom,bl-update-flag", b"immediate\0", "backlight")
        self.reject(self.panel, "qcom,error-flag-gpio", words(48, 87, 0), "panel GPIO")

    def test_touch_rejections(self):
        qup = child(self.board.soc, "qcom,qupv3_4_geni_se@1ac0000")
        spi = child(qup, "spi@1a80000")
        chip = child(spi, "nt36536@0")
        self.reject(chip, "irq-gpio", words(48, 158, 2), "touch IRQ")
        self.reject(chip, "lcd_trigger_load_tp_fw_support", words(0), "flag")
        self.reject(chip, "touchpanel,panel-coords", words(33920, 24000), "geometry")
        cfg = child(self.board.resolve(chip.scalar("pinctrl-0")), "config")
        self.reject(cfg, "drive-strength", words(0), "pinctrl")
        goodix = next(c for c in spi.children if c.name == "goodix-berlin@0")
        self.reject(goodix, "status", b"ok\0", "SPI target")

    def test_extent_rejections(self):
        for k, v in (("framebuffer_base", "0xfc801000"), ("framebuffer_size", self.gop["framebuffer_size"] - 1),
                     ("pixels_per_scanline", 3400), ("pixel_format", 0), ("framebuffer_access_authorized", True)):
            with self.subTest(k=k), self.assertRaisesRegex(ValueError, "GOP"):
                describe(self.board, {**self.gop, k: v})
        region = child(child(self.board.root, "reserved-memory"), "splash_region")
        self.reject(region, "reg", words(0, 0xfc800000, 0, 32563200 - 1), "GOP")

    def test_upstream(self):
        result = compare(self.snapshot, self.log, self.code)
        self.assertEqual(result["android_mode_log_hz"], [60, 120, 60, 120, 120, 60])
        self.assertEqual(result["extra_bytes_in_rounded_dpu_map"], 2048)
        self.assertEqual(result["rec_minus_vig"], [4096] * 4)
        self.assertFalse(result["programming_authorized"])
        self.assertIsNone(result["touch_firmware_compatible"])

    def test_upstream_drift(self):
        with self.assertRaisesRegex(ValueError, "timing mismatch"):
            compare(self.snapshot, self.log.replace("h_back_porch=104", "h_back_porch=52", 1), self.code)
        name = "IcelandDpuDirect.cpp"
        for a, b, reason in (("16u, 20u, 32u, vact", "32u, 20u, 32u, vact", "DFPS argument"),
                             ("0x001c9000ULL", "0x001ca000ULL", "DPU extent"),
                             ("0x2d000u", "0x2c000u", "REC and VIG")):
            with self.assertRaisesRegex(ValueError, reason):
                compare(self.snapshot, self.log, {**self.code, name: self.code[name].replace(a, b)})


if __name__ == "__main__":
    unittest.main()
