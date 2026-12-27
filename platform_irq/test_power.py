"""Negative controls over the captured in-memory tree. No files are modified."""
from struct import pack
import unittest
from unittest.mock import patch

from platform_irq import power


class FirmwareTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dt, cls.root, cls.ids, cls.memory, _ = power.capture()
        cls.foreign = power.foreign_state()

    def find(self, name):
        parent, _, label = name.rpartition("/")
        return power.one((n for n in self.root.walk() if n.name == label and
                          (not parent or n.parent.name == parent)), "unique " + name)

    def ref(self, name):
        return self.find(name).properties["phandle"]

    def graph(self):
        return power.topology(self.root, self.ids, self.foreign)

    def channels(self):
        return power.transport(self.dt, self.root, self.memory)

    def reject(self, call, changes):
        for name, key, value in changes:
            props = self.find(name).properties
            with self.subTest(name=name, key=key), patch.dict(props):
                if value is None:
                    del props[key]
                else:
                    props[key] = value
                with self.assertRaises((ValueError, self.dt.Error)):
                    call()

    def test_capture(self):
        data = self.graph()
        self.assertEqual([n["scmi_domain"] for n in data["cpus"].values()], [0] * 6 + [1] * 2)
        self.assertEqual(len(data["states"]), 5)
        self.assertEqual(len(self.channels()["efi_rows"]), 4)

    def test_domain_edges(self):
        self.reject(self.graph, [
            ("cpu@10000", "cpu-idle-states", self.ref("medium-cluster0-c4")),
            ("cpu@0", "power-domains", self.ref("cpu-pd1")),
            ("cpu-pd1", "power-domains", self.ref("cluster-pd1")),
            ("cluster-pd0", "power-domains", self.ref("cluster-pd0")),
            ("cluster-pd1", "domain-idle-states", self.ref("medium-cluster-cl5")),
            ("cluster-pd2", "power-domains", self.ref("cpu-pd0")),
            ("cpu-pd0", "#power-domain-cells", pack(">I", 1)),
            ("cluster-pd2", "status", b"disabled\0"),
            ("cpu-pd5", "phandle", self.ref("cpu-pd6")),
            ("cpu@10000", "clocks", self.find("cpu@0").properties["clocks"]),
        ])

    def test_foreign_policy(self):
        self.reject(self.graph, [
            ("psci", "method", b"hvc\0"),
            ("medium-cluster0-c4", "arm,psci-suspend-param", pack(">I", self.foreign)),
            ("large-cluster1-c4", "local-timer-stop", b""),
            ("large-cluster-cl5", "min-residency-us", None),
            ("cluster-ss3", "compatible", b"arm,idle-state\0"),
            ("cpu@0", "clock-frequency", pack(">I", 24_000_000)),
        ])

    def test_reservation_and_transport(self):
        self.reject(self.channels, [
            ("qcom,pdp-scmi", "mbox-names", b"rx\0tx\0"),
            ("qcom,pdp-scmi", "shmem", self.ref("pdp-sram@81f08000/scmi-shmem@0") * 2),
            ("qcom,pdp-scmi", "shmem", self.find("qcom,cpucp-scmi").properties["shmem"]),
            ("qcom,pdp0@0x19980000", "interrupts", pack(">3I", 0, 34, 1)),
            ("scmi-shmem@100", "reg", self.find("pdp-sram@81f08000/scmi-shmem@0").properties["reg"]),
            ("pdp_ns_shared_region@81f00000", "no-map", None),
            ("pdp_ns_shared_region@81f00000", "reusable", b""),
        ])
        with self.assertRaisesRegex(ValueError, "SCMI SRAM in Android RAM"):
            power.transport(self.dt, self.root, self.memory + [(0x81f08000, 0x1000)])


if __name__ == "__main__":
    unittest.main()
