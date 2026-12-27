"""Optional end-to-end AVC test with a disposable non-candidate marker stream."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import tempfile
import unittest

from entry_optical import video
from entry_optical.test_sequence import PROFILE, grid, surface

QUAD = (16,16,400,16,400,400,16,400)


def fixture(path):
    import av
    with av.open(path, "w") as media:
        stream = media.add_stream("libx264",rate=20)
        codec = stream.codec_context
        codec.width = codec.height = 416
        codec.pix_fmt = "yuv420p"
        codec.colorspace = codec.color_primaries = codec.color_trc = codec.color_range = 1
        codec.options = {"crf":"0","preset":"ultrafast","threads":"1"}
        for i,phase in enumerate(["orange"]*9+["transition"]+["yellow"]*9):
            raw = surface(grid(phase),pitch=24)
            # Gray frame number lies outside the declared quadrilateral.
            pad, side = bytes([8*i])*16*416*3, bytes(16*3)
            frame = av.VideoFrame(416,416,"rgb24")
            frame.planes[0].update(pad+b"".join(side+raw[p:p+1152]+side
                                                 for p in range(0,len(raw),1152))+pad)
            yuv = frame.reformat(format="yuv420p",dst_colorspace="ITU709",
                                 dst_color_range="MPEG",threads=1)
            for packet in stream.encode(yuv):
                media.mux(packet)
        for packet in stream.encode():
            media.mux(packet)


@unittest.skipUnless(importlib.util.find_spec("av"),"optional local PyAV dependency")
class Video(unittest.TestCase):
    def test_stream_and_digest(self):
        with tempfile.TemporaryDirectory() as out:
            path = Path(out)/"test-fixture.mp4"
            fixture(path)
            digest = sha256(path.read_bytes()).hexdigest()
            seen = video.inspect(path,digest,QUAD)
            self.assertEqual(seen["status"],"LOCATOR_ONLY")
            self.assertEqual([r["marker"] for r in seen["runs"]],["orange","transition","yellow"])
            review = video.inspect(path,digest,QUAD,interval=(0,18),profile=PROFILE)
            self.assertEqual(review["status"],"CALIBRATED_VIDEO_INTERVAL")
            self.assertEqual(review["transitional_frames"],1)
            self.assertFalse(review["same_execution_verified"])
            with self.assertRaisesRegex(ValueError,"digest"):
                video.inspect(path,"0"*64,QUAD)
            with self.assertRaisesRegex(ValueError,"profile"):
                video.inspect(path,digest,QUAD,interval=(0,18))
            with self.assertRaisesRegex(ValueError,"frame range"):
                video.inspect(path,digest,QUAD,interval=(18,0),profile=PROFILE)
            with self.assertRaisesRegex(ValueError,"no selected frames"):
                video.inspect(path,digest,QUAD,interval=(30,42),profile=PROFILE)


if __name__ == "__main__":
    unittest.main()
