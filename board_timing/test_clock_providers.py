"""Cross-check the archive. All negative inputs are in-memory mutations."""
from copy import copy, deepcopy
from struct import pack
import unittest
from unittest.mock import patch

from board_timing import clock_providers as cp


class ProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = cp.load()
        cls.audit = cp.inspect(cls.p, full=True)
        cls.extra = cp.rpmh.source.inputs()

    def rebuild(self, **updates):
        return cp.Providers(self.p.graph, self.p.inputs | updates, self.p.modules, self.extra)

    def test_compiled_bindings_and_shared_resources(self):
        row = self.audit
        self.assertEqual(row["physical_handoff"], "HOLD")
        self.assertEqual((row["clock_references"], row["clock_objects"]), (58, 60))
        self.assertEqual(len(row["compiled_maps"]), 13)
        self.assertEqual((len(row["compiled_rate_tables"]), sum(row["compiled_rate_tables"].values())), (8, 49))
        self.assertEqual(sum(x["relocated"] for x in row["provider_tables"].values()), 258)
        self.assertEqual(sum(len(x["empty"]) for x in row["provider_tables"].values()), 24)
        self.assertEqual(len(row["possible_users"]["xo.lvl"]), 40)
        self.assertEqual(row["possible_shared"], {"gcc_gpll0": ["touch", "ufs"],
                         "gcc_gpll0_out_even": ["touch", "ufs"], "xo.lvl": ["display", "touch", "ufs"]})
        self.assertEqual(len(row["unparented_gates"]), 5)
        self.assertIn("tcsr_ufs_clkref_en", row["unparented_gates"])
        self.assertTrue(all(v["observed_hz"] is None and v["active_parent"] is None
                            for v in row["objects"].values()))

    def test_storage_and_touch_frequency_candidates(self):
        storage, touch = self.audit["storage"], self.audit["touch"]
        self.assertIsNone(storage["link_hz"])
        self.assertIsNone(storage["selected_opp"])
        for rate, tag in ((100000000, (6, "gcc_gpll0_out_even", "3")), (403000000, (5, "gcc_gpll4", "2"))):
            rows = storage["candidates"][f"opp-{rate}"]
            self.assertEqual(len(rows), 3)
            self.assertEqual({(r["selector"], r["parent"], r["divisor"]) for r in rows.values()}, {tag})
        self.assertEqual(touch["ceiling_hz"], 12000000)
        for q in touch["conditional_at_ceiling"]:
            self.assertEqual((q["source_hz"], q["parent"], q["selector"], q["m"], q["n"]),
                             (48000000, "gcc_gpll0_out_even", 6, 4, 25))
            self.assertEqual(q["oversampling"]*q["divisor"], 4)
        for k in ("dfs_active", "measured_spi_hz", "runtime_table"):
            self.assertIsNone(touch[k])

    def test_query_keeps_sparse_selector_codes(self):
        query = cp.inspect(self.p, consumer="ufsphy_mem", clock="rx_sym0_mux_clk")["query"]
        self.assertEqual(query["rx_sym0_mux_clk"]["paths"],
                         [["gcc_ufs_phy_rx_symbol_0_clk_src[0]", "ufs_phy_rx_symbol_0_clk"],
                          ["gcc_ufs_phy_rx_symbol_0_clk_src[2]", "xo.lvl"]])
        with self.assertRaisesRegex(ValueError, "unknown consumer clock"):
            cp.inspect(self.p, consumer="ufsphy_mem", clock="se-clk")
        with self.assertRaisesRegex(ValueError, "requires a consumer"):
            cp.inspect(self.p, clock="se-clk")

    def test_display_pll_and_provider_names(self):
        row = self.audit
        dsi = row["consumers"]["mdss_dsi0"]
        self.assertEqual((dsi["esync_clk"]["id"], dsi["osc_clk"]["id"]), (0, 0))
        self.assertEqual((dsi["esync_clk"]["provider"], dsi["osc_clk"]["provider"]), ("dispcc", "dispcc_mx"))
        self.assertEqual(row["display"]["iface"]["control"], "probe policy")
        self.assertIn(14, row["provider_tables"]["gcc"]["empty"])
        outputs = row["display"]["outputs"]
        self.assertEqual(len(outputs), 4)
        for name, item in outputs.items():
            self.assertIsNone(item["runtime_registration"])
            self.assertEqual(item["pll_index"], 2*int(item["provider"][-1])+item["id"])
            self.assertTrue(any(v.startswith("/soc/qcom,dsi-display-primary.pll_")
                                for v in row["possible_users"][name]))
        parents = row["objects"]["disp_cc_mdss_pclk0_clk_src"]["parents"]
        self.assertEqual({v["terminal"] for v in parents if v.get("binding_mode") == "global name candidate"},
                         cp.clock_modules.DSI_NAMES)
        self.assertIsNone(row["display"]["measured_pixel_hz"])

    def test_irq_domains(self):
        row = self.audit["irqs"]
        self.assertEqual(row["requested_mdp_local"], {"mdss_dsi0": 4, "mdss_dsi1": 5})
        self.assertEqual(row["mdp_children"]["mdss_dsi0"], [[4], [0]])
        self.assertEqual({k: v["intid"] for k, v in row["gic"].items()},
                         dict(ufshc_mem=297, mdss_mdp=115, qupv3_se19_spi=888, tlmm=240))
        self.assertEqual((row["wake_map_rows"], row["gpio"], row["pdc_pin"], row["pdc_spi"], row["pdc_intid"]),
                         (93, 158, 104, 615, 647))
        self.assertIsNone(row["active_touch_route"])
        self.assertIsNone(row["hardware_wake_present"])
        self.assertIsNone(row["observed_irqs"])

    def test_provider_holes_wrong_ids_and_aliases(self):
        slots = self.p.outputs["gcc"].copy()
        obj = self.p.modules["gcc-canoe"]
        with self.assertRaisesRegex(ValueError, "unpopulated"):
            self.p.resolve(cp.symbol(self.p.graph, "gcc"), [5])
        with self.assertRaisesRegex(ValueError, "absent clock relocation"):
            obj.slots("gcc_canoe_clocks", slots | {14: slots[15]})
        with self.assertRaisesRegex(ValueError, "wrong clock object"):
            obj.slots("gcc_canoe_clocks", slots | {128: slots[15]})
        refs = deepcopy(self.audit["consumers"])
        dsi = refs["mdss_dsi0"]
        dsi["osc_clk"] = dsi["esync_clk"]
        with self.assertRaisesRegex(ValueError, "display provider namespace"):
            cp.display(self.p, refs)

    def test_selector_and_rate_drift(self):
        src = self.p.inputs["gcc-canoe.c"]
        bad = src.replace("{ P_UFS_PHY_RX_SYMBOL_0_CLK, 0 }", "{ P_UFS_PHY_RX_SYMBOL_0_CLK, 1 }")
        with self.assertRaisesRegex(ValueError, "compiled selector map"):
            self.rebuild(**{"gcc-canoe.c": bad}).consumer("ufsphy_mem")
        bad = src.replace("F(48000000, P_GCC_GPLL0_OUT_EVEN, 1, 4, 25)", "F(48000000, P_GCC_GPLL0_OUT_EVEN, 1, 4, 26)")
        with self.assertRaisesRegex(ValueError, "compiled clock frequencies"):
            self.rebuild(**{"gcc-canoe.c": bad}).consumer("qupv3_se19_spi")
        with self.assertRaisesRegex(ValueError, "unlinked table"):
            self.p.modules["gcc-canoe"].references("gcc_qupv3_wrap4_s0_clk_src", "ftbl_gcc_ufs_phy_axi_clk_src")

    def test_wrong_phy_dispatch_and_aliased_pll(self):
        props = cp.symbol(self.p.graph, "mdss_dsi_phy1").properties
        for change in ({"cell-index": pack(">I", 0)}, {"pll-label": b"dsi_pll_4nm\0"},
                       {"qcom,dsi-phy-pll-bypass": b""}, {"qcom,dsi-pll-in-trusted-vm": b""}):
            with patch.dict(props, change), self.assertRaisesRegex(ValueError, "DSI provider path"):
                self.rebuild()
        drm = copy(self.p.modules["msm_drm"])
        drm.objects = drm.objects.copy()
        drm.objects["dsi_pllcc_3nm"] = drm.objects["dsi_pllcc_4nm"]
        with self.assertRaisesRegex(ValueError, "aliased PLL revisions"):
            cp.clock_modules.dsi_table(drm, self.p.inputs)

    def test_irq_width_wake_map_and_driver_index(self):
        def route(**changes):
            cp.clock_interrupts.route(self.p.graph, self.p.inputs | changes, self.p.modules)

        props = cp.symbol(self.p.graph, "mdss_mdp").properties
        with patch.dict(props, {"#interrupt-cells": pack(">I", 2)}), self.assertRaisesRegex(ValueError, "MDP interrupt width"):
            route()
        src = self.p.inputs["pinctrl-canoe.c"].replace("{ 158, 104 }", "{ 158, 105 }")
        with self.assertRaisesRegex(ValueError, "compiled wake map"):
            route(**{"pinctrl-canoe.c": src})
        src = self.p.inputs["dsi_ctrl.c"].replace("platform_get_irq(dsi_ctrl->pdev, 0)",
                                                  "platform_get_irq(dsi_ctrl->pdev, 1)")
        with self.assertRaisesRegex(ValueError, "DSI request index"):
            route(**{"dsi_ctrl.c": src})

    def test_mux_cycle_dfs_and_wakeup_policy(self):
        src = self.p.inputs["gcc-canoe.c"].replace("&gcc_qupv3_wrap4_s0_clk_src.clkr.hw",
                                                   "&gcc_qupv3_wrap4_s0_clk.clkr.hw")
        with self.assertRaisesRegex(ValueError, "clock parent cycle"):
            self.rebuild(**{"gcc-canoe.c": src}).consumer("qupv3_se19_spi")
        with patch.dict(self.p.inputs, {"clk-rcg2.c": ""}), self.assertRaisesRegex(ValueError, "DFS support"):
            cp.touch(self.p, self.audit["consumers"])
        with patch.dict(self.p.inputs, {"irq.h": ""}), self.assertRaisesRegex(ValueError, "PDC wake policy"):
            cp.clock_interrupts.route(self.p.graph, self.p.inputs, self.p.modules)


if __name__ == "__main__":
    unittest.main()
