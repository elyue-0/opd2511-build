"""Fast host-only controls with no source mirror, captures, compiler or hardware."""
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

from air_profile import apply_air_overlay
from frontend import container
from locks import verified
from planner import planner_overlay, schema_overlay
from wire import constants, tunnel


class OfflineControls(unittest.TestCase):
    def test_pin_is_content_based(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "file"
            p.write_bytes(b"abc")
            digest = hashlib.sha256(b"abc").hexdigest()
            self.assertEqual(verified(p, digest), b"abc")
            p.write_bytes(b"abd")
            with self.assertRaisesRegex(ValueError, "digest drift"):
                verified(p, digest)

    def test_overlay_anchors_required(self):
        for func in (apply_air_overlay, planner_overlay, schema_overlay):
            with self.subTest(func=func.__name__), self.assertRaises(ValueError):
                func("")

    def test_ambiguous_scanout_refused(self):
        with self.assertRaisesRegex(ValueError, "scanout anchor"):
            planner_overlay("pub fn validate_gop_scanout_target(\n" * 2)

    def test_truncated_selectors_refused(self):
        with self.assertRaisesRegex(ValueError, "selector count"):
            constants("NativeAdrenoMethodQuery = 1")

    def test_tunnel_optional_but_never_guessed(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            self.assertEqual(tunnel(out), ("", {}))
            f = out / "kmd/Adreno740/NativeAdrenoPublish.cpp"
            f.parent.mkdir(parents=True)
            f.write_text("enum : UInt32 {NativeAdrenoPluginOpenType=1};")
            with self.assertRaisesRegex(ValueError, "tunnel"):
                tunnel(out)

    def test_wrapper_integrity(self):
        bitcode = bytes(range(64))
        data = container(bitcode)
        self.assertEqual(data[:4], b"MTLB")
        self.assertEqual(struct.unpack_from("<Q", data, 16)[0], len(data))
        start, size = struct.unpack_from("<QQ", data, 72)
        self.assertEqual(data[start:start + size], bitcode)
        pos = data.index(b"HASH") + 6
        self.assertEqual(data[pos:pos + 32], hashlib.sha256(bitcode).digest())


if __name__ == "__main__":
    unittest.main()
