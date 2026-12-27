"""Regression over archived declarations. All changes below use private in-memory copies."""
from collections import Counter, defaultdict
from copy import deepcopy
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from board_timing import bus_dependencies as bus


def reverse_paths(graph, end):
    """Work back from the destination and count shortest paths, independent of forward BFS."""
    incoming = defaultdict(set)
    for node, links in graph.items():
        for target in links:
            incoming[target].add(node)
    distance, count = {end: 0}, {end: 1}
    layer = {end}
    while layer:
        following = Counter()
        for node in layer:
            for parent in incoming[node] - distance.keys():
                following[parent] += count[node]
        for parent, n in following.items():
            distance[parent] = distance[next(iter(layer))] + 1
            count[parent] = n
        layer = set(following)
    return distance, count


class RouteControls(unittest.TestCase):
    def test_equal_length_paths_and_cycles(self):
        graph = dict(a=["b", "c"], b=["d"], c=["d"], d=["a"], e=[])
        dist, count = reverse_paths(graph, "d")
        self.assertEqual(dist, {"a": 2, "b": 1, "c": 1, "d": 0})
        self.assertEqual(count["a"], 2)
        self.assertNotIn("e", dist)


class Archived(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded = bus.load()
        cls.fabric, cls.docs, cls.cf, cls.modules, cls.lines = cls.loaded
        cls.g = cls.fabric.graph
        cls.r = bus.inspect(*cls.loaded, full=True)

    def test_archived_result_and_runtime_limits(self):
        raw = (json.dumps(self.r, indent=2, sort_keys=True) + "\n").encode()
        self.assertEqual(sha256(raw).hexdigest(),
                         "ec4700ec3ce0822545d02388a9cecd1d71b3a505a8437a707f9b13cf9b8b0b0f")
        self.assertEqual([self.r[k] for k in ("provider_count", "node_count", "bcm_count", "path_count",
                                               "listed_devices")], [13, 228, 95, 18, 32])
        self.assertEqual(len(self.r["stock_modules"]), 9)
        self.assertEqual(self.r["physical_handoff"], "HOLD")
        for k in ("active_routes", "bound_drivers", "safe_to_release", "firmware_ownership",
                  "new_scanout_supported"):
            self.assertIsNone(self.r[k])

    def test_routes_from_the_other_end(self):
        paths = self.r["paths"]
        self.assertEqual(Counter(p["group"] for p in paths.values()), dict(display=13, touch=3, ufs=2))
        for name, path in paths.items():
            nodes = path["nodes"]
            dist, count = reverse_paths(self.fabric.routes, nodes[-1])
            with self.subTest(name=name):
                self.assertEqual([dist[n] for n in nodes], list(reversed(range(len(nodes)))))
                self.assertEqual(count[nodes[0]], 1)
                self.assertEqual([self.fabric.ids[n] for n in nodes], path["selectors"])
                self.assertTrue(all(b in self.fabric.routes[a] for a, b in zip(nodes, nodes[1:])))
                resources = set().union(*(self.fabric.members[n] for n in nodes))
                self.assertEqual(sorted(resources), path["bcm_objects"])
                self.assertEqual({self.fabric.bcms[b]["voter"] for b in resources}, {path["voter"]})

    def test_shared_resources_and_display_slots(self):
        groups = ["display", "touch", "ufs"]
        self.assertEqual((len(self.r["shared_nodes"]), len(self.r["shared_bcms"])), (10, 7))
        self.assertEqual({k for k, v in self.r["shared_bcms"].items() if v == groups},
                         {"bcm_acv", "bcm_cn0", "bcm_mc0", "bcm_sh0", "bcm_sh1"})
        self.assertEqual(self.r["declared_keepalive"], ["bcm_cn0", "bcm_mc0", "bcm_sh0", "bcm_sn0"])
        self.assertEqual(len(self.r["bus_managers"]), 61)
        display = self.r["display"]
        self.assertEqual((display["hardware_slots"], display["handles_per_initialized_slot"],
                          display["software_handles"]), (9, 2, 1))
        self.assertEqual(display["tags"], dict(idle="PWR_ST_0", active="PWR_ST_1", software="AMC"))
        for key in ("cmd_db_units", "registered_handles", "initialized_slots"):
            self.assertIsNone(display[key])

    def test_bandwidth_inputs_are_not_samples(self):
        b = self.r["bandwidth"]
        self.assertEqual(b["ufs"], dict(initial_peak_kBps={"ufs-ddr": 7643136, "cpu-ufs": 819200},
                                         initial_average_kBps=0, populated_rows=32, selected_mode=None))
        self.assertEqual(b["spi_initial_average_and_peak_kBps"],
                         {"qup-core": 51000, "qup-config": 140000, "qup-memory": 76800})
        self.assertEqual(b["display_ib_kBps"], dict(MNOC=2500000, LLCC=0, EBI=800000, DDR_RT=None))
        self.assertIsNone(b["active_votes"])
        self.assertIsNone(b["measured_bandwidth"])

    def test_dma_and_splash(self):
        dma, plane = self.r["dma"], self.r["inherited_plane"]
        clients = dma["clients"]
        self.assertEqual(len({tuple(c["specifier"]) for c in clients.values()}), 4)
        self.assertEqual({n for n, c in clients.items() if c["earlymap_property"]}, {"smmu_sde_unsec"})
        self.assertTrue(all(c["attached_domain"] is None for c in clients.values()))
        self.assertEqual(dma["gpi_channels"], dict(rx=[1, 0, 1, 64, 2], tx=[0, 0, 1, 64, 2]))
        for k in ("spi_transfer_mode", "same_domain", "identity_translation", "active_scanout_mapping"):
            self.assertIsNone(dma[k])
        self.assertEqual((plane["stride"], plane["archived_gop_bytes"], plane["splash_bytes"],
                          plane["excess_reservation_bytes"]), (13568, 32563200, 45088768, 12525568))
        for k in ("spare_bytes_usable", "cpu_access_now", "current_scanout"):
            self.assertIsNone(plane[k])

    def test_compiled_table_and_voter_mutations(self):
        mod = self.modules["ufs-qcom"]
        data = bytearray(mod.value("ufs_qcom_bw_table"))
        data[72*8] ^= 1
        with patch.object(mod, "value", return_value=bytes(data)), self.assertRaisesRegex(ValueError, "compiled UFS"):
            bus.ufs_table(self.g, mod)
        altered = deepcopy(self.fabric.bcms)
        altered["bcm_mc0"]["voter"] = "disp_crm_sw_0"
        with patch.object(self.fabric, "bcms", altered), self.assertRaisesRegex(ValueError, "ICC voter"):
            self.fabric.path("MASTER_UFS_MEM", "SLAVE_EBI1")
        with self.assertRaisesRegex(ValueError, "no directed ICC route"):
            self.fabric.path("SLAVE_EBI1", "MASTER_UFS_MEM")

    def test_reference_and_property_mutations(self):
        with self.assertRaisesRegex(ValueError, "ICC provider API"):
            bus.Fabric.validate_api(self.docs | {"core.c": ""})
        with self.assertRaisesRegex(ValueError, "ICC structure layout"):
            bus.Fabric.validate_api(self.docs | {"qcom,icc.h": ""})
        with self.assertRaisesRegex(ValueError, "GPI selection"):
            bus.dma_clients(self.g, self.docs | {"msm_gpi.c": ""}, self.cf)
        with self.assertRaisesRegex(ValueError, "display domain"):
            bus.dma_clients(self.g, self.docs | {"msm_smmu.c": ""}, self.cf)
        with self.assertRaisesRegex(ValueError, "display ICC"):
            bus.display_dependencies(self.g, self.docs | {"sde_cesta.c": ""}, self.cf)
        spi = bus.symbol(self.g, "qupv3_se19_spi")
        with patch.dict(spi.properties, {"iommus": bytes(12)}), self.assertRaisesRegex(ValueError, "direct client"):
            bus.dma_clients(self.g, self.docs, self.cf)
        with patch.dict(spi.properties, {"dmas": bytes(48)}), self.assertRaisesRegex(ValueError, "mismatched dmas"):
            bus.dma_clients(self.g, self.docs, self.cf)

    def test_inventory_missing_or_duplicate(self):
        device = self.r["android_names"]["ufshc_mem"]
        for inventory in (self.lines + [device], [v for v in self.lines if v != device]):
            with self.assertRaisesRegex(ValueError, "Android inventory"):
                bus.inventory(self.fabric, inventory)


if __name__ == "__main__":
    unittest.main()
