"""Measured EL1 storage replay, with mutations confined to in-memory records."""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import unittest

from . import measured_mount as m

MEDIA = os.environ.get("OPD_DESKTOP_MEDIA")
CAPTURES = os.environ.get("OPD_ROOT_PATH_CAPTURES")
RECEIPT = "30340547a3c6555fd2a2dea94534300c5d86869d8d9bff82b9ce9222ec5b72d8"
OLD_FLAGS = "48b736064a83e8532a224c7300c90480c55ee6f7db0c32e3dabeffaeac5c01c0"
OLD_STORAGE = "31d4c5d94410ada8ad8f56126929a78bd7fe9fdc6acb56264ee3ead4436cd270"


def change(stop, key, offset, chunk):
    row = stop.items[key]
    raw = bytes.fromhex(row["raw"])
    updated = raw[:offset] + chunk + raw[offset+len(chunk):]
    row.update(raw=updated.hex(), sha256=sha256(updated).hexdigest())


class Controls(unittest.TestCase):
    def test_static_guards(self):
        with self.assertRaisesRegex(ValueError, "W8"):
            m.flow(m.flags.CALLER, m.flags.CONTEXT, {})
        with self.assertRaisesRegex(ValueError, "W8"):
            m.flow(m.CALLER, m.flags.CONTEXT[:-1], {})
        self.assertNotIn(m.PARTIAL, m.COMPLETE)
        self.assertEqual(m.STAGES[-1], "init_root_set")
        self.assertFalse(any(k.startswith(("init_task", "tc_", "_panic")) for k in m.NAMES))


@unittest.skipUnless(MEDIA and CAPTURES, "requires pinned EL1 capture files")
class Original(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        name, = m.COMPLETE
        cls.media = Path(MEDIA)
        cls.path = Path(CAPTURES)/name
        cls.report, cls.raw, cls.win = m.archive(cls.path, m.COMPLETE[name])
        cls.kernel, cls.symbols = m.kernel(m.storage.NEW)
        cls.stops = {s: m.Stop(cls.raw, cls.win, cls.kernel, cls.symbols, s) for s in m.STAGES}
        cls.fixture = json.loads(m.pinned(cls.media/"apfs-roles.json", m.flags.REGISTRY))["fixtures"]["restore"]

    def test_receipt_and_history(self):
        report = m.review(self.media, self.path.parent, control=True)
        self.assertEqual(sha256((json.dumps(report, indent=2, sort_keys=True)+"\n").encode()).hexdigest(),
                         RECEIPT)
        self.assertEqual(len(report["complete"]), 1)
        main = report["complete"][self.path.name]
        control = report["partial_control"]
        self.assertTrue(control["control_only"])
        self.assertIsNone(control["complete_report_sha256"])
        self.assertNotEqual(main["prefix_sha256"], control["prefix_sha256"])
        self.assertEqual(main["registration"], control["registration"])
        self.assertEqual(main["root"], control["root"])
        self.assertEqual((main["kernel_stops"], main["translated_chunks"]), (18, 585))

        old = json.loads(m.pinned(self.media/"storage-contract.json", OLD_STORAGE))
        rows = json.loads(m.pinned(self.media/"mount-sample.json", OLD_FLAGS))["observations"]
        earlier = {row["report_sha256"]: row for row in rows if row["kernel_sha256"] == m.storage.PREVIOUS}
        self.assertEqual(len(earlier), 4)
        self.assertEqual(set(earlier), {v["report_sha256"] for v in old["historical_observations"].values()})
        reg, root = main["registration"], main["root"]
        for former in old["historical_observations"].values():
            row = earlier[former["report_sha256"]]
            self.assertEqual(reg["decompressor_indices_0_to_12"][m.RETURN], former["occupied_at_mount"])
            self.assertEqual(reg["callback_at_wake"], former["callback_at_iobsd_wake"])
            self.assertEqual(reg["callback_at_fsadd_return"], former["callback_at_fsadd_return"])
            self.assertEqual(reg["callback_retained_to_mount"], former["callback_retained_to_mount"])
            self.assertEqual(root["last_mnt_flag_store"], row["last_mnt_flag_store"])
            self.assertEqual(root["apfs_uuid"], row["apfs_log_uuid"])
            self.assertEqual(root["vfs_root_return"], row["vfs_root_rc"])
        self.assertIsNone(old["candidate_mount_return"])
        self.assertIsNone(root["later_read_only"])

    def test_incomplete_control_cannot_fill_in_for_result(self):
        with self.assertRaisesRegex(ValueError, "partial control"):
            m.archive(self.path, None)
        with self.assertRaises(ValueError):
            m.archive(self.path, "0"*64)

    def test_registration_snapshots(self):
        slot = self.symbols["_vfstbllist"]+4*m.vfs.SLOT.size
        for stage, key, offset, chunk, error in (
            (m.vfs.FSRET, "root.handle", 0, (slot+8).to_bytes(8, "little"), "handle"),
            (m.vfs.FSRET, "root.list.4", 40, bytes([1]), "early APFS callback"),
            (m.irq.WAKE, "root.list.4", 40, bytes(8), "no APFS callback"),
            (m.MOUNT, "root.list.4", 40, bytes(8), "callback not retained"),
            (m.irq.TIMER, "root.decompressors", 4*8, bytes(8), "occupancy"),
            (m.RETURN, "root.decompressors", 4*8, bytes(8), "occupancy"),
        ):
            stops = dict(self.stops)
            stops[stage] = deepcopy(self.stops[stage])
            change(stops[stage], key, offset, chunk)
            with self.subTest(stage=stage, key=key), self.assertRaisesRegex(ValueError, error):
                m.registration(stops, self.kernel, self.symbols, None)

    def test_unrelated_wake(self):
        stops = dict(self.stops)
        stops[m.irq.WAKE] = deepcopy(self.stops[m.irq.WAKE])
        stops[m.irq.WAKE].regs["x1"] += 8
        with self.assertRaisesRegex(ValueError, "wait and wake"):
            m.registration(stops, self.kernel, self.symbols, None)

    def test_direct_mount_evidence(self):
        for stage, key, reason in (("init_root", "init._mountlist", "mount-list"),
                                   ("init_root_set", "init._rootvnode", "installed root")):
            stops = dict(self.stops)
            stops[stage] = deepcopy(self.stops[stage])
            change(stops[stage], key, 0, bytes(8))
            with self.subTest(stage=stage), self.assertRaisesRegex(ValueError, reason):
                m.mounted(stops, self.raw, self.symbols, self.kernel, self.fixture, None)

    def test_translation_disagreement(self):
        stage = "init_root"
        key = stage+"-translations.json"
        snap = json.loads(self.raw[key])
        snap["reads"]["init._mountlist"]["pages"][0]["pa"] = "0x0"
        with self.assertRaises(ValueError):
            m.Stop(dict(self.raw, **{key: json.dumps(snap).encode()}), self.win,
                   self.kernel, self.symbols, stage)


if __name__ == "__main__":
    unittest.main()
