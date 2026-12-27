"""Local rejection controls and optional replay of both frozen observations."""
import copy
import os
import unittest

from . import trace_pair as pair


class Controls(unittest.TestCase):
    def test_unknown_pin_rejected_before_io(self):
        name, digest, count, snaps, chunks = pair.PINS[0]
        for spec in (("unknown", digest, count, snaps, chunks), (name, "0"*64, count, snaps, chunks),
                     (name, digest, count-1, snaps, chunks), (name, digest, count, snaps, chunks-1)):
            with self.subTest(spec=spec), self.assertRaisesRegex(ValueError, "unreviewed capture"):
                pair.load(spec)

    def test_unexplained_byte_or_interval(self):
        sample = b"0123456"
        for other, intervals in ((sample[:-1], []), (b"A123456", [(1, 3)]), (b"012345A", [(1, 4)]),
                                 (sample, [(2, 3), (4, 1)]), (sample, [(2, 9)])):
            with self.subTest(intervals=intervals), self.assertRaises(ValueError):
                pair.exact_outside(sample, other, intervals)

    def test_reject_order_type_and_stable_field_drift(self):
        fields = {"a": {"index": 1}, "b": {"index": 2}}
        for changed in ({"b": fields["b"], "a": fields["a"]},
                        {"a": {"index": True}, "b": fields["b"]},
                        {"a": fields["a"], "b": {"index": 3}}):
            with self.assertRaisesRegex(ValueError, "stable fields"):
                pair.compare_stops((fields, {}, {}), (changed, {}, {}))


@unittest.skipUnless(os.environ.get("OPD_PID1_PAIR") == "1", "requires both original sealed chains")
class Sealed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = pair.review()

    def test_full_replays_and_scope(self):
        r = self.report
        self.assertEqual([(p["records"], p["snapshots"], p["read_chunks"]) for p in r["records"]],
                         [(669, 119, 3291), (716, 128, 3470)])
        self.assertEqual(r["physical_handoff"], "HOLD")
        self.assertFalse(r["user_pages_read"] or r["el0_observed"] or r["boot_demonstrated"])
        self.assertEqual(r["inputs"], dict(efi_marker_or_debug_bytes_changed=26,
                                          adt_seed_bytes_changed=253, fdt_seed_or_padding_bytes_changed=41))
        self.assertEqual(len(r["scheduling"]["added"]), 9)

    def test_same_denial_across_address_changes(self):
        p = self.report["pid1"]
        d = self.report["decisions"]
        self.assertEqual((p["stable_stops"], p["pointer_fields_compared"], len(p["pointer_fields_changed"])),
                         (18, 13, 13))
        self.assertEqual(p["irq_count_changes"], [])
        self.assertEqual(p["timer_irq_ranges"], [[14, 30], [14, 30]])
        self.assertEqual(p["stable_projection_sha256"],
                         "d65f6673dbf3d8c38ca68b8a822bd9b67c5b27bfaa6390ecaa94a43be1bb997e")
        self.assertTrue(d["identity"]["apfs_reparsed"])
        self.assertEqual([q["w0"] for q in d["queries"]], [56]*6)
        self.assertEqual(d["mac"], {"/sbin/launchd": 1, "/usr/lib/dyld": 1})
        self.assertEqual((d["terminal"]["reason"]["namespace"], d["terminal"]["reason"]["code"]), (9, 8))

    def test_real_projection_rejects_semantic_drift(self):
        c = pair.load(pair.PINS[0])
        good = pair.observations(c, pair.first_user.mac_image(c.files.__getitem__))
        for name, path in (("tc_query_00", ("trust", "cdhash")),
                           ("tc_mac_00_ret", ("trust", "w0")), ("_panic", ("registers", "pc"))):
            changed = copy.deepcopy(good)
            changed[0][name][path[0]][path[1]] = None
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "stable fields"):
                pair.compare_stops(good, changed)


if __name__ == "__main__":
    unittest.main()
