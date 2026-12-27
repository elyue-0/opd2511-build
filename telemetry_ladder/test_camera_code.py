"""Read saved screens only, without starting a guest or creating images.

Optionally set CAMERA_FILE, CAMERA_SHA256 and CAMERA_QUAD (eight numbers
separated by spaces) for one local positive control. No candidate ID is given
to either the camera reader or the optional control.
"""
from itertools import combinations
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from telemetry_ladder import camera_code as cc


TWIN = Path(os.environ.get("PHASE_TWIN", Path(__file__).resolve().parents[2]/"m1-work/physical-ladder/run-ttVqGqkr"))
BOX = (352,252,448,252,448,348,352,348)


def read(sample, quad=BOX):
    return cc._read(800,600,sample,quad)


def cell(x,y):
    return ((x-352)//6,(y-252)//6)


class CameraCode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.q = TWIN/"Qemu"
        cls.review = json.loads((TWIN/"review.json").read_bytes())
        cls.frames = {}
        cls.hashes = {}
        for name in ("pre","violet","returned","cyan","post"):
            path = cls.q/(name+".png")
            digest = cls.review["files"]["Qemu/"+path.name]
            if cc.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError("capture digest")
            cls.hashes[name] = digest
            cls.frames[name] = cc.raster(path)[2]

    def test_recorded_vm(self):
        for name in ("violet","returned","cyan"):
            result = cc.inspect(self.q/(name+".png"),self.hashes[name],BOX)
            phase = "cyan" if name=="cyan" else "violet"
            daif = (self.review["qemu"]["post"]["daif"] if phase=="cyan"
                    else int(self.review["final_daif"],16))
            self.assertEqual(result["phase"],phase)
            self.assertEqual(result["border_daif"],daif)
            self.assertEqual(result["candidate"],hex(self.review["labels"]["virt"]))
            self.assertEqual(result["payload"],self.review["qemu"]["pre"])
            self.assertEqual({e["bits"] for e in result["edges"].values()},{f'{result["code"]:06b}'})
            self.assertEqual(result["physical_ebs"],"UNRESOLVED")
            self.assertIsNone(result["daif_at_exit_call"])
            self.assertFalse(result["boot_demonstrated"] or result["complete_sequence"])
        for name in ("pre","post"):
            with self.assertRaises(ValueError):
                cc.inspect(self.q/(name+".png"),self.hashes[name],BOX)

    def test_digest_required_before_raster(self):
        source = self.q/"violet.png"
        correct = self.hashes["violet"]
        with patch.object(cc,"raster",side_effect=AssertionError("unverified raster")):
            for digest in (None,"",correct[:63],correct+"0","g"*64,"0"*64):
                with self.assertRaises(ValueError):
                    cc.inspect(source,digest,BOX)

    def test_jpeg_main_stream_and_trailer(self):
        # Only container markers, no device bytes. An EXIF thumbnail must
        # not be mistaken for the main scan's end marker.
        header = bytes.fromhex("ffd8 ffe1 0006 ffd8 ffd9 ffda 0002")
        scan = bytes.fromhex("01 ff00 02 ffd0 03 ffd9")
        for tail in (b"",b"metadata",bytes.fromhex("ffd8 ffd9")):
            self.assertEqual(cc._jpeg_end(header+scan+tail),len(header)+len(scan))
        for broken in (header,header+scan[:-2],header+scan[:-1],header[:10],b""):
            with self.assertRaises(ValueError):
                cc._jpeg_end(broken)

    def test_bad_geometry_and_locator(self):
        source = self.frames["violet"]
        for q in (BOX[2:]+BOX[:2],BOX[4:]+BOX[:4],BOX[6:]+BOX[:6],
                  (352,252,352,348,448,348,448,252),(352,252,416,252,416,316,352,316),
                  (352,252,448,252,0,-1,352,348)):
            with self.assertRaises(ValueError):
                read(source,q)
        for rgb in ((176,0,255),(0,255,255),(80,80,80)):
            with self.assertRaisesRegex(ValueError,"locator"):
                read(lambda x,y:rgb if cell(x,y)==(0,0) else source(x,y))

    def test_payload_independent(self):
        source = self.frames["violet"]
        def no_border_colors(x,y):
            a,b = cell(x,y)
            if (a,b)!=(0,0) and (a in (0,15) or b in (0,15)):
                self.assertTrue(any((a,b) in edge for edge in cc.SIDES.values()))
            return source(x,y)
        reference = read(no_border_colors)
        for mode in ("uniform","flip","unreadable"):
            def damaged(x,y):
                a,b = cell(x,y)
                rgb = source(x,y)
                if 1<=a<=14 and 1<=b<=14:
                    if mode=="uniform":
                        return (0,0,0)
                    if mode=="unreadable":
                        raise ValueError("unavailable interior")
                    if (a,b)==(9,5):
                        return tuple(255-v for v in rgb)
                return rgb
            r = read(damaged)
            self.assertEqual(r["edges"],reference["edges"])
            self.assertEqual(r["candidate"],"unknown")
            self.assertIsNone(r["payload"])
            if mode=="flip":
                self.assertEqual(r["payload_error"],"record CRC")

    def test_each_side_each_pair(self):
        source = self.frames["violet"]
        for edge in cc.SIDES.values():
            for i in range(12):
                targets = {edge[i]}
                def invert(x,y):
                    rgb = source(x,y)
                    return tuple(255-v for v in rgb) if cell(x,y) in targets else rgb
                with self.assertRaisesRegex(ValueError,"non-complementary"):
                    read(invert)
                targets.add(edge[i^1])
                with self.assertRaisesRegex(ValueError,"disagree"):
                    read(invert)

    def test_no_unknown_phase_or_inconsistent_cyan(self):
        src = self.frames["violet"]
        for phase in (0,2,3):
            def changed(x,y):
                a,b = cell(x,y)
                n = b if a in (0,15) else a if b in (0,15) else 0
                if 1<=n<=12:
                    bit = (phase>>(1-(n-1)//2)) & 1 if n<=4 else 0
                    return (255*(bit ^ ((n-1)&1)),)*3
                return src(x,y)
            with self.assertRaisesRegex(ValueError,"cyan I/F" if phase==2 else "unknown phase"):
                read(changed)

    def test_exposure_and_spread(self):
        source = self.frames["violet"]
        for value in (0,255):
            with self.assertRaises(ValueError):
                read(lambda x,y:(value,)*3)
            with self.assertRaisesRegex(ValueError,"low contrast"):
                read(lambda x,y: source(x,y) if cell(x,y)==(0,0) else (value,)*3)
        with self.assertRaisesRegex(ValueError,"low contrast"):
            read(lambda x,y: source(x,y) if cell(x,y)==(0,0)
                 else tuple(90+v//6 for v in source(x,y)))
        with self.assertRaisesRegex(ValueError,"dispersion"):
            read(lambda x,y: (150,)*3 if (x,y)==(361,255) else source(x,y))

        def dim(x,y):
            if cell(x,y)==(0,0):
                return source(x,y)
            return tuple(40+round(.60*v)+(x+2*y)%7 for v in source(x,y))
        self.assertEqual(read(dim)["payload"],self.review["qemu"]["pre"])

    def test_mixed_frames(self):
        for first,second in combinations(("pre","violet","cyan","post"),2):
            a,b = self.frames[first],self.frames[second]
            with self.assertRaises(ValueError):
                read(lambda x,y:a(x,y) if y<300 else b(x,y))
            for gamma in (1,2.2):
                for pct in (25,33,43,50,57,67,75):
                    def blend(x,y):
                        return tuple(round(((u**gamma*(100-pct)+v**gamma*pct)/100)**(1/gamma))
                                     for u,v in zip(a(x,y),b(x,y)))
                    with self.subTest(first=first,second=second,gamma=gamma,pct=pct):
                        with self.assertRaises(ValueError):
                            read(blend)

    @unittest.skipUnless("CAMERA_FILE" in os.environ,"optional private camera sample")
    def test_private_sample(self):
        quad = tuple(map(float,os.environ["CAMERA_QUAD"].split()))
        result = cc.inspect(os.environ["CAMERA_FILE"],os.environ["CAMERA_SHA256"],quad)
        self.assertEqual(len(result["edges"]),4)
        self.assertEqual({s["bits"] for s in result["edges"].values()},{f'{result["code"]:06b}'})
        self.assertEqual(result["candidate"],hex(result["payload"]["tile_id"]))
        self.assertEqual(result["payload_status"],"stage1_crc_ok")
        self.assertEqual(result["physical_ebs"],"UNRESOLVED")


if __name__ == "__main__":
    unittest.main()
