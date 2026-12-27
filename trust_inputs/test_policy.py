"""Use the sealed local files. Negative tests vary metadata only."""
import json
import os
from pathlib import Path
import unittest

from . import policy as p


class FrozenPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = Path(os.environ.get("OPD_TRUST_BUILD", p.ROOT))
        cls.chain = Path(os.environ.get("OPD_TRUST_CHAIN", p.ROOT/"chain"))
        cls.lab = Path(os.environ.get("OPD_TRUST_LAB", p.LAB))
        cls.uni = Path(os.environ.get("OPD_TRUST_UNI", p.UNI))
        _, cls.links, cls.records, cls.selected = p.sources(cls.build, cls.lab, cls.uni)
        cls.labels = p.markers(cls.selected)

    def test_historical_hold(self):
        row = p.review(self.build, self.lab, self.uni, self.chain)
        self.assertEqual(row["status"], "HISTORICAL_M1_USERSPACE_HOLD")
        self.assertFalse(row["user_space_policy_qualified"])
        self.assertFalse(row["stock_kernel_was_running_guest"])
        self.assertFalse(row["diagnostic"]["user_space_policy_exercised"])
        self.assertFalse(row["diagnostic"]["pad_execution_evidenced"])
        self.assertEqual(row["physical_handoff"], "HOLD")
        self.assertEqual(set(row["products"]), {"standalone", "collection", "noctf", "entrylog", "recovery_fileset"})
        for product in row["products"].values():
            self.assertEqual(product["iokit_grant_direct_calls"], 4)
            self.assertEqual(list(product["initial_values"].values()), [1, 0, 0])
            self.assertFalse(product["runtime_flags_sampled"])
        self.assertFalse(row["source"]["native_adreno_enabled"])
        self.assertFalse(row["source"]["owner_data_mount_enabled"])
        self.assertTrue(row["source"]["macos_global_policy_declarations_match"])
        self.assertEqual(row["source"]["reversed_118_files"], ["bsd/kern/kern_exit.c"])
        self.assertEqual(set(row["recovery"]), set(p.COMMANDS))
        for run in row["recovery"].values():
            self.assertEqual(run["pid1_signature_errors"], 2)
            self.assertFalse(run["reviewed_optional_launch_and_text_markers_seen"])
        self.assertTrue(all(item not in json.dumps(row).encode() for item in self.labels))

    def test_nonmatching_kernel_rejected(self):
        path = self.lab/p.RUN/"mach.opd2511.standalone"
        with self.assertRaisesRegex(ValueError, "input drift"):
            p.image(path, 26238800, p.DIAGNOSTIC, self.labels)

    def test_reject_omitted_metadata(self):
        for idx in (53, 57, 136):
            with self.subTest(patch=idx), self.assertRaisesRegex(ValueError, "marker inventory"):
                p.markers({**self.selected, idx: b""})

    def test_diagnostic_provenance(self):
        key = p.ENTRY+"input.json"
        meta = json.loads(self.records[key])
        meta["kernel_sha256"] = self.links["standalone"][p.linked.NATIVE]["sha256"]
        with self.assertRaisesRegex(ValueError, "diagnostic capture"):
            p.entry(self.lab, {**self.records, key: json.dumps(meta).encode()}, None)

    def test_evidence_screening(self):
        # The supplied inert reject token already occurs on both recorded command lines.
        for profile in p.COMMANDS:
            with self.subTest(profile=profile), self.assertRaisesRegex(ValueError, "sensitive option"):
                p.guest(self.chain, profile, self.labels | {b"vc-text"})


if __name__ == "__main__":
    unittest.main()
