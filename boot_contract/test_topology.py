"""In-memory mutations of the pinned historical OPD2511 FDT. No guest launch."""
from struct import pack
import unittest
from unittest.mock import patch

from boot_contract import topology as t


class TopologyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dt, cls.root, cls.ids, cls.mpidr, cls.hz, _ = t.capture()
        cls.cpus = t.child(cls.root, "cpus")
        cls.map = t.child(cls.cpus, "cpu-map")
        cls.soc = t.child(cls.root, "soc")

    def read(self):
        return t.hardware(self.root, self.ids, self.mpidr, self.hz)

    def test_uses_map_not_order(self):
        original = self.read()
        with patch.object(self.cpus, "children", self.cpus.children[::-1]), \
             patch.object(self.map, "children", self.map.children[::-1]):
            self.assertEqual(original, self.read())

    def test_rejects_changed_coordinates_and_providers(self):
        cpus = self.cpus
        first = t.child(cpus, "cpu@0")
        second = t.child(cpus, "cpu@100")
        large = t.child(cpus, "cpu@10000")
        core = t.child(t.child(self.map, "cluster0"), "core1")
        p = first.properties
        for node, key, value, reason in (
            (core, "cpu", p["phandle"], "cpu-map reference"),
            (second, "phandle", p["phandle"], "duplicate or invalid"),
            (second, "reg", p["reg"], "coordinates and affinity"),
            (second, "next-level-cache", large.properties["next-level-cache"], "L2 sharing"),
            (second, "clocks", large.properties["clocks"], "performance domain"),
            (second, "next-level-cache", pack(">I", 0xffffffff), "unavailable FDT reference"),
            (first, "clock-frequency", pack(">I", 1), "reassess available"),
            (first, "enable-method", b"other\0", "cpu-map reference"),
            (t.child(self.soc, "timer"), "clock-frequency", pack(">I", 24000000), "counter observation"),
            (t.child(self.soc, "psci"), "method", b"hvc\0", "PSCI declaration"),
        ):
            with self.subTest(key=key, reason=reason), patch.dict(node.properties, {key: value}):
                with self.assertRaisesRegex(ValueError, reason):
                    self.read()

    def test_cpu_fragment_has_no_unmeasured_frequency_or_chosen(self):
        records, method = self.read()
        for rows in (records[:1], records):
            props = t.audit.parse_adt(t.fragment(self.dt, rows, method, self.hz))
            self.assertNotIn("/chosen", props)
            self.assertEqual("/psci" in props, len(rows) > 1)
            for index, record in enumerate(rows):
                cpu = props[f"/cpus/cpu{index}"]
                self.assertEqual(cpu["reg"], pack("<I", record["reg"]))
                self.assertEqual(cpu.get("timebase-frequency"), pack("<I", self.hz) if not index else None)
                self.assertNotIn("clock-frequency", cpu)
                self.assertNotIn("bus-frequency", cpu)

    def test_host_parser(self):
        result = t.compare()
        self.assertEqual(result["controls"]["all"]["cluster_masks"], ["0x3f", "0xc0"])
        self.assertFalse(result["controls"]["boot_masked"]["cpu_config_correct"])
        self.assertFalse(result["controls"]["conflicting_limits"]["cpu_config_correct"])
        self.assertEqual(result["physical_handoff"], "HOLD")
        self.assertFalse(result["psci_called"])


if __name__ == "__main__":
    unittest.main()
