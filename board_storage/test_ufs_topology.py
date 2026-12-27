"""Offline source and archived-FDT assertions. Mutations are in RAM only."""
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

from . import ufs_topology as u

CACHE = Path(os.environ.get("OPD_UFS_SOURCES", u.CACHE))
TREE = Path(os.environ.get("OPD_UFS_FDT", u.TREE))


class Inputs(unittest.TestCase):
    def test_lock(self):
        lock = json.loads(u.pinned(u.LOCK, u.LOCK_SHA))
        self.assertEqual(len(lock["files"]), 26)
        for name, (repo, rel, digest) in lock["files"].items():
            self.assertEqual(name, f"{repo}-{Path(rel).name}")
            self.assertRegex(lock["repos"][repo]["commit"], r"^[0-9a-f]{40}$")
            self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def test_pin_before_parse(self):
        with tempfile.TemporaryDirectory() as d:
            first = next(iter(json.loads(u.LOCK.read_bytes())["files"]))
            p = Path(d) / first
            p.write_text("unrelated")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                u.material(Path(d), Path(d) / "absent.dtb")

    def test_dts_properties(self):
        sample = """/* wrong: { }; */
        parent: alias: node {
            compatible = "one";
            child { compatible = "two"; };
            list = <&clk 2>, <&fixed>;
        };"""
        node = u.block(sample, "parent")
        self.assertEqual(u.prop(node, "compatible"), '"one"')
        self.assertEqual(u.tokens(u.prop(node, "list")), ["&clk", "2", "&fixed"])
        for text in ("", node + node):
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                u.prop(text, "compatible")
        with self.assertRaisesRegex(ValueError, "syntax"):
            u.tokens("<&clk 2> trailing")


@unittest.skipUnless(CACHE.is_dir() and TREE.is_file(), "requires frozen Canoe sources and FDT")
class Capture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src, cls.root = u.material(CACHE, TREE)
        cls.g = u.Graph(cls.src, cls.root)

    def changed(self, label, key, value, message):
        node = self.g.get(label)
        old = node.properties.get(key)
        try:
            node.properties[key] = value
            with self.assertRaisesRegex(ValueError, message):
                u.Graph(self.src, self.root).topology()
        finally:
            if old is None:
                node.properties.pop(key)
            else:
                node.properties[key] = old

    def test_receipt(self):
        out = u.audit(CACHE, TREE)
        self.assertFalse(out["probe_authorized"] or out["device_access"] or out["storage_ready"])
        self.assertFalse(out["topology"]["board"]["exact_overlay_revision_proven"])
        self.assertEqual(out["topology"]["regulator_count"], 8)
        self.assertFalse(out["topology"]["dma"]["identity_translation_proven"])
        self.assertEqual(sha256((json.dumps(out, sort_keys=True, indent=2) + "\n").encode()).hexdigest(),
                         "0b23708655d7774d790c9f860946912de52d4d822b0d8bb0494fc909ca29d29f")

    def test_alias_and_provider(self):
        self.changed("ufsphy_mem", "status", b"disabled\0", "unavailable")
        host = self.g.get("ufshc_mem")
        self.changed("gcc", "phandle", host.properties["phandle"], "ambiguous phandle")
        self.changed("rpmhcc", "#clock-cells", struct.pack(">I", 0), "provider")

    def test_frequency_and_order(self):
        clocks = self.g.get("ufshc_mem").properties["clocks"]
        self.changed("ufshc_mem", "clocks", clocks[8:16] + clocks[:8] + clocks[16:], "clocks")
        opp = self.g.get("ufshc_opp_table").children[0]
        original = opp.properties["opp-hz"]
        try:
            opp.properties["opp-hz"] = original[8:] + original[:8]
            with self.assertRaisesRegex(ValueError, "frequency vector"):
                u.Graph(self.src, self.root).topology()
        finally:
            opp.properties["opp-hz"] = original

    def test_sleep_vote_and_parent(self):
        self.changed("L4D", "qcom,set", struct.pack(">I", 1), "qcom,set")
        self.changed("ufshc_mem", "qcom,vccq-proxy-vote-supply",
                     self.g.get("L4G").properties["phandle"], "proxy-vote")
        self.changed("ufshc_mem", "power-domains",
                     self.g.get("ufsphy_mem").properties["power-domains"], "power-domains")

    def test_reset_direction(self):
        self.changed("ufsphy_mem", "resets", self.g.get("ufshc_mem").properties["resets"], "resets")
        pin = self.g.get("ufshc_mem").properties["reset-gpios"]
        self.changed("ufshc_mem", "reset-gpios", pin[:-1] + b"\0", "reset-gpios")

    def test_distinct_translation_and_interrupt_domains(self):
        host = self.g.get("ufshc_mem").properties
        self.changed("ufshc_mem", "iommus", host["msi-parent"] + bytes(4), "iommus")
        self.changed("ufshc_mem", "depends-on-supply", host["vcc-supply"], "depends-on-supply")
        self.changed("ufshc_mem", "msi-parent", host["iommus"][:8], "msi-parent")
        self.changed("ufshc_dma_resv", "iommu-addresses", bytes(20), "reservation")
        self.changed("apps_smmu", "qcom,handoff-smrs", bytes(8), "handoff-smrs")

    def test_variant_and_driver(self):
        src = dict(self.src)
        key = "0-iceland-25927-canoe-overlay.dtso"
        src[key] = src["0-iceland-25926-canoe-overlay.dtso"]
        with self.assertRaisesRegex(ValueError, "ambiguous Iceland"):
            u.Graph(src, self.root).board()
        src = dict(self.src)
        src["1-ufs-qcom.c"] = src["1-ufs-qcom.c"].replace("ufs_qcom_disable_lane_clks", "removed")
        with self.assertRaisesRegex(ValueError, "lane PM"):
            u.driver_evidence(src, self.g.topology())


if __name__ == "__main__":
    unittest.main()
