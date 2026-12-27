"""In-memory samples and disposable AVC streams with the two VM labels only."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

from entry_optical import preflight, reference, sequence as seq
from entry_optical.test_sequence import QUAD, grid, raster as simulated
from telemetry.optical import raster

ORANGE = (16, 16, 400, 16, 400, 400, 16, 400)
YELLOW = (432, 16, 816, 16, 816, 400, 432, 400)


def make_movie(path, key):
    import av
    root = reference.WORK / "entry-integration" / seq.CANDIDATES[key].source / reference.VM[key][0] / "Qemu"
    a, b = [raster(root / name)[2] for name in ("orange.png", "after.png")]
    rgb = bytearray(832 * 416 * 3)
    for view, origin in ((a, 16), (b, 432)):
        for y in range(96):
            line = b"".join(bytes(view(352+x, 252+y)) * 4 for x in range(96))
            for j in range(4):
                offset = 3 * ((16 + 4*y + j)*832 + origin)
                rgb[offset:offset+len(line)] = line
    with av.open(path, "w") as media:
        stream = media.add_stream("libx264", rate=30)
        codec = stream.codec_context
        codec.width, codec.height, codec.pix_fmt = 832, 416, "yuv420p"
        codec.colorspace = codec.color_primaries = codec.color_trc = codec.color_range = 1
        codec.options = {"crf": "12", "preset": "ultrafast", "threads": "1"}
        frame = av.VideoFrame(832, 416, "rgb24")
        frame.planes[0].update(rgb)
        yuv = frame.reformat(format="yuv420p", dst_colorspace="ITU709", dst_color_range="MPEG", threads=1)
        for pkt in stream.encode(yuv) + stream.encode():
            media.mux(pkt)
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ReferenceExposure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if any(not (reference.WORK/"entry-integration"/entry.source).is_dir()
               for entry in seq.CANDIDATES.values()):
            raise unittest.SkipTest("private ArmVirt references required")

    @unittest.skipUnless(importlib.util.find_spec("av"), "optional local PyAV dependency")
    def test_avc(self):
        key = "d6681808"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"simulated-reference.mp4"
            digest = make_movie(path, key)
            result = preflight.inspect(path, digest, 0, key, ORANGE, YELLOW)
            self.assertEqual(result["status"], "ARMVIRT_REFERENCE_EXPOSURE", result)
            self.assertEqual(result["orange"]["vm_label"], "0x4b2f28e8")
            self.assertEqual(result["yellow"]["vm_label"], "0x5b2f28e8")
            self.assertEqual(result["orange"]["border"]["n"], 275)
            self.assertEqual(result["yellow"]["border"]["n"], 1475)
            self.assertEqual(result["physical_handoff"], "HOLD")
            self.assertFalse(result["boot_demonstrated"] or result["same_execution_verified"])
            for ref, a, b in ((key, YELLOW, ORANGE), ("d9f319bc", ORANGE, YELLOW)):
                refusal = preflight.inspect(path, digest, 0, ref, a, b)
                self.assertEqual(refusal["status"], "REFERENCE_REFUSED")
                self.assertFalse(refusal["orange"]["accepted"] or refusal["yellow"]["accepted"])
            with self.assertRaisesRegex(ValueError, "past end"):
                preflight.inspect(path, digest, 1, key, ORANGE, YELLOW)
            with self.assertRaisesRegex(ValueError, "digest"):
                preflight.inspect(path, "0" * 64, 0, key, ORANGE, YELLOW)

    def test_ineligible_photos_and_lifted_black(self):
        exact, _ = reference.reference_evidence("d6681808")
        for color, field in (("orange", "takeover_appearance"), ("yellow", "entry_appearance")):
            expected = exact[field]
            for black in (0, 128):
                view = (384, 384, simulated(grid(color), dark=black))
                reading = preflight._one(view, QUAD, color, expected)
                self.assertFalse(reading["accepted"])
                self.assertEqual(reading["border"]["outside"] > 0, black == 128)


if __name__ == "__main__":
    unittest.main()
