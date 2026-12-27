"""Negative metadata controls and replay of original read-only APFS fixture evidence."""
from hashlib import sha256
import json
import mmap
import os
from pathlib import Path
import struct
import unittest

from . import apfs_roles as a

MEDIA = os.environ.get("OPD_DESKTOP_MEDIA")
CAPTURES = os.environ.get("OPD_ROOT_PATH_CAPTURES")


def fields():
    # Inert field buffer only. No container header, object checksum or media is created.
    sb = bytearray(1056)
    struct.pack_into("<3Q", sb, 40, 2, 0, 8)
    struct.pack_into("<Q", sb, 88, 5)
    struct.pack_into("<Q", sb, 264, 1)
    return sb


class Controls(unittest.TestCase):
    def test_readonly_features_and_encryption_independent(self):
        sb = fields()
        obs = a.volume_fields(bytes(sb))
        self.assertTrue(obs["unencrypted"])
        self.assertEqual(obs["readonly_compatible_features"], 0)
        for off, value, message in ((264, 0, "encryption"), (264, 9, "encryption"),
                                    (976, 2, "encryption"), (48, 1, "volume features"),
                                    (56, 33, "seal"), (1024, 1, "seal")):
            copy = sb[:]
            copy[off] = value
            with self.subTest(off=off), self.assertRaisesRegex(ValueError, message):
                a.volume_fields(bytes(copy))

    def test_nonfixture_metadata_rejected(self):
        for off in (72, 80, 160, 168, 216, 964, 968, 1000, 1008):
            sb = fields()
            sb[off] = 1
            with self.subTest(off=off), self.assertRaises(ValueError):
                a.volume_fields(bytes(sb))

    def test_layout_binding(self):
        def obs(container, role, group=None):
            return dict(container_uuid=container, volume=dict(role=role, volume_group=group, snapshots=0))
        items = {"system": obs("a", 1, "g"), "data": obs("b", 0x40, "g"), "boot": obs("b", 16)}
        self.assertEqual(a.installed_layout(items)["paired_system_data_groups"], 0)
        items["data"] = obs("a", 0x40, "other")
        self.assertEqual(a.installed_layout(items)["paired_system_data_groups"], 0)
        items["data"] = obs("a", 0x40, "g")
        self.assertEqual(a.installed_layout(items)["groups_with_preboot"], 0)
        items["boot"] = obs("a", 16)
        self.assertEqual(a.installed_layout(items)["groups_with_preboot"], 1)
        items["system"] = obs("a", 1)
        items["data"] = obs("a", 0x40)
        self.assertEqual(a.installed_layout(items)["paired_system_data_groups"], 0)

    def test_bad_checkpoint_cannot_show_mount_success(self):
        with self.assertRaisesRegex(ValueError, "negative mount"):
            a.mount_bindings(dict(volume={}, checkpoint_sequential=False),
                             "md0 unexpected checkpoint map entry address\nmd0s1 mount-complete", 19)


@unittest.skipUnless(MEDIA and CAPTURES, "requires frozen media and captures")
class Original(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.receipt = a.review(Path(MEDIA), Path(CAPTURES))

    def test_determinism(self):
        encoded = (json.dumps(self.receipt, sort_keys=True, indent=2) + "\n").encode()
        self.assertEqual(sha256(encoded).hexdigest(),
                         "6b3d6057d4ccf3ab1bc9e998c624e7ba62c6b92e07d8d4783b32c2990e83194e")

    def test_layer_separation(self):
        obs = self.receipt["fixtures"]
        self.assertEqual(obs["restore"]["space"]["free_blocks"], 10466)
        self.assertEqual(obs["app"]["space"]["free_blocks"], 2210)
        self.assertTrue(obs["app"]["volume"]["sealed_feature"])
        self.assertFalse(obs["app"]["armvirt"])
        self.assertEqual(obs["noble"]["armvirt"][0]["root_mount_rc"], 19)
        for entry in obs.values():
            self.assertTrue(entry["host_mapping_read_only"])
            self.assertIsNone(entry["space"]["guest_writable_bytes"])
            for run in entry["armvirt"]:
                self.assertIsNone(run["sampled_final_vfs_read_only"])
                self.assertFalse(run["md_device_read_only"])
                if run["mount_complete"]:
                    self.assertEqual(run["named_snapshot_lookup"]["named_error"], 81)

    def test_bitmap_drift(self):
        path = a.inputs.LAB / ("volume-" + a.volume.SHA[:16]) / "volume.apfs"
        with a.inventory.regular(path, a.volume.BYTES) as (stream, _), mmap.mmap(
                stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
            self.assertEqual(sha256(view).hexdigest(), a.volume.SHA)
            def block(n):
                return view[n*a.B:(n+1)*a.B]
            result = a.preflight.inspect_container(view)
            nx = block(int(result["nxsb_block"], 16))
            entry, = [e for e in result["entries"] if e["role"] == "SPACEMAN"]
            sm = block(int(entry["paddr"], 16))
            offset, = a.read("<I", sm, 80)
            cib, = a.read("<Q", sm, offset)
            addr, = a.read("<Q", block(cib), 64)
            def substituted(n):
                raw = block(n)
                return bytes([raw[0] ^ 1]) + raw[1:] if n == addr else raw
            with self.assertRaisesRegex(ValueError, "bitmap accounting"):
                a.space(substituted, nx, sm)

    def test_mismatched_snapshot_or_encryption_claim(self):
        from platform_lab.test_recovery_runtime import ORIGINALS
        folder, pin, _ = ORIGINALS["mount"]
        path = Path(CAPTURES) / folder
        report = json.loads(a.pinned(path/"result.json", pin, 1 << 20))
        name = "md_mount_ret-msgbuf.bin"
        text = a.pinned(path/name, report["files"][name]).decode("utf8", "replace")
        for marker in ("Need authenticator (81)", "unencrypted", "features: 8.0.2", "mount-complete"):
            with self.subTest(marker=marker), self.assertRaisesRegex(ValueError, "mount detail"):
                a.mount_bindings(self.receipt["fixtures"]["restore"], text.replace(marker, "absent"), 0)


if __name__ == "__main__":
    unittest.main()
