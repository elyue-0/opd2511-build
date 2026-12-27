"""Exercise the sealed supply graph. Mutations apply only to parsed in-memory nodes."""
from contextlib import contextmanager
from struct import pack
import unittest

from board_timing import rpmh as r


class PowerGraphTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.g = r.u.Graph(*r.u.material(r.u.CACHE, r.u.TREE))
        cls.files = r.source.inputs()
        cls.s = r.Supplies(cls.g, cls.files)

    @contextmanager
    def change(self, name, key, value):
        node = r.symbol(self.g, name)
        original = node.properties.copy()
        try:
            if value is None:
                del node.properties[key]
            else:
                node.properties[key] = value
            yield
        finally:
            node.properties.clear()
            node.properties.update(original)

    def test_real_board_and_stock_modules(self):
        row = r.audit(resources=["L1D_E0", "L3D_E0"])
        self.assertEqual((row["resource_count"], row["voter_count"], row["ufs_regulators"]), (83, 94, 8))
        self.assertEqual(row["roles"], dict(consumer=115, monitor=56, parent=2, proxy=9))
        self.assertEqual(len(row["null_references"]), 22)
        self.assertEqual(row["shared_clocks"], ["xo.lvl"])
        self.assertEqual(row["retain_dependencies"]["cx.lvl"], ["ufs", "display", "touch"])
        self.assertEqual(len(row["stock"]["base_ids"]), 4)
        self.assertEqual(row["stock"]["matching_changes"][8], ["LS3B_E0", "LS4B_E0"])
        self.assertIsNone(row["stock"]["chosen_overlay"])
        self.assertTrue(row["modules"]["sync_state_has_release_path"])
        self.assertIsNone(row["modules"]["callback_execution"])
        self.assertIsNone(row["controller"]["cmd_db"]["contents"])
        self.assertEqual(row["controller"]["power_domain"], "/soc/psci/cluster-pd2")
        self.assertEqual(row["controller"]["tcs"]["ACTIVE_TCS"], 3)
        self.assertEqual(len(row["external_boot_rails"]), 2)
        self.assertEqual(row["archived_inventory"]["enumerated_regulators"], 83)
        self.assertEqual(len(row["archived_inventory"]["cmd_db_reserved_maps"]), 4)
        self.assertIsNone(row["archived_inventory"]["driver_binding"])
        for key in ("active_votes", "sleep_votes", "measured_voltages", "inherited_ownership", "safe_to_release"):
            self.assertIsNone(row[key])
        self.assertEqual(row["physical_handoff"], "HOLD")

    def test_shared_peers_and_disabled_nodes(self):
        for rail, name, n, uv in (("L1D_E0", "pmh0110_d_l1", 12, 1200000),
                                  ("L3D_E0", "pmh0110_d_l3", 6, 880000)):
            row = self.s.resources[rail]
            consumers = [e for e in row["references"] if e["role"] == "consumer"]
            self.assertEqual(len(consumers), n)
            self.assertTrue(all(e["voter"] == name for e in consumers))
            normal, ao, so = (row["voters"][name+suffix] for suffix in ("", "_ao", "_so"))
            self.assertTrue(normal["proxy_enable"] and ao["always_on"] and row["send_defaults"])
            self.assertEqual(normal["microvolts"]["initial"], uv)
            self.assertEqual((ao["sets"], so["sets"], so["initial_enable"]), (["active"], ["sleep"], 0))
        refs = self.s.resources["L4D_E0"]["references"]
        self.assertEqual([e["property"] for e in refs if e["role"] == "consumer"],
                         ["qcom,vccq-proxy-vote-supply", "vccq-supply"])

    def test_clock_providers_and_vote_parent(self):
        self.assertEqual(self.s.resolve(["VDD_MXC_MMCX_VOTER_LEVEL"])["resources"], ["mmcx.lvl", "mxc.lvl"])
        self.assertEqual(self.s.resolve(["VDD_GFX_MXC_GFX_VOTER_LEVEL"])["resources"], ["gfx.lvl", "gmxc.lvl"])
        profiles = self.s.profiles()
        self.assertIsNone(profiles["touch"]["panel_supply"])
        self.assertEqual(profiles["touch"]["resources"], ["cx.lvl", "mx.lvl"])
        self.assertEqual(self.s.resolve([r.TOUCH])["resources"], [])
        self.assertEqual({c["resource"] for c in profiles["ufs"]["clocks"]}, {"xo.lvl", "C8A_E0"})
        ao = [c for c in profiles["display"]["clocks"] if c["id"] == "RPMH_CXO_CLK_A"]
        self.assertEqual([c["sets"] for c in ao], [["active", "wake"]])
        self.assertEqual(profiles["ufs"]["out_of_scope"][0][1], "depends-on-supply")

    def test_reject_wrong_votes_aliases_and_overrides(self):
        for args in (("L1D_AO", "qcom,set", pack(">I", 3)), ("L3D_AO", "regulator-always-on", None),
                     ("L14B", "qcom,init-voltage", pack(">I", 3200000)),
                     ("VDD_MX_LEVEL", "proxy-supply", r.symbol(self.g, "L4D").properties["phandle"]),
                     ("mdss_dsi_phy1", "vdda-0p9-supply", r.symbol(self.g, "L1D").properties["phandle"])):
            with self.subTest(voter=args[0]), self.change(*args), self.assertRaisesRegex(ValueError, "drift|DSI"):
                r.source.declared(self.g, True)

    def test_reject_damaged_clock_domain_or_reservation(self):
        with self.change("qupv3_se19_spi", "clocks", pack(">I", r.symbol(self.g, "gcc").scalar("phandle"))):
            with self.assertRaisesRegex(ValueError, "clock arguments"):
                self.s.profiles()
        for key, prop in (("aop_cmd_db_mem", "no-map"), ("apps_rsc", "power-domains")):
            with self.change(key, prop, None), self.assertRaisesRegex(ValueError, "reservation|power domain"):
                r.source.controller(self.g, self.files)
        with self.change("/soc/display_gpio_regulator@2", "regulator-boot-on", None):
            with self.assertRaisesRegex(ValueError, "external display rail"):
                r.display_fixed(self.g)

    def test_reject_unknown_phandle_and_touch_guess(self):
        with self.change("mdss_mdp", "mmcx-supply", pack(">I", 0xffffffff)):
            with self.assertRaisesRegex(ValueError, "unknown supply"):
                r.Supplies(self.g, self.files)
        with self.change(r.TOUCH, "vdd-supply", r.symbol(self.g, "L4B").properties["phandle"]):
            with self.assertRaisesRegex(ValueError, "touch power evidence"):
                r.Supplies(self.g, self.files).profiles()

    def test_reject_missing_android_registration(self):
        read = r.android.archive(r.android.PHASE, r.android.PHASE_SHA, "files")

        def changed(key):
            return read(key).replace(b"rpmh-regulator-l3d-e0", b"rpmh-regulator-absent")

        with self.assertRaisesRegex(ValueError, "inventory"):
            r.source.inventory(changed, self.s.controller, self.s.resources)
