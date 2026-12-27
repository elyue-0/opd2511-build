"""Offline-only tests. PHASE_TWIN points to the new QEMU capture directory.
Set OLD_PANEL and OLD_PANEL_SHA256 together for the pinned historical JPEG.
The original QEMU captures supply real payloads for the in-memory code tests.
"""
from copy import deepcopy
from hashlib import sha256
import itertools
import json
import os
import struct
from pathlib import Path
import unittest

from telemetry_ladder import optical, phase


BASE = Path(__file__).resolve().parents[2]/"m1-work"
ORIGINAL = Path(os.getenv("LADDER_TWIN", BASE/"physical-ladder/run-w0aQkyIj"))
PHOTO = Path(os.getenv("OLD_PANEL", ""))
BOX = optical.rectangle(0,0)
STEPS = ("pre", "violet", "cyan", "post")
PAINT = {v:k for k,v in optical.EXACT.items()}


def coded(src, pairs):
    # Separate fixed bit strings, rather than importing the decoder's edges.
    g = [row[:] for row in src]
    for n,b in enumerate(map(int,pairs),1):
        g[0][n] = g[15][n] = g[n][0] = g[n][15] = b
    return g


def sampler(grid):
    return lambda x,y: PAINT[grid[y//6][x//6]]


class Phase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.q = ORIGINAL/"Qemu"
        report = json.loads((ORIGINAL/"review.json").read_bytes())
        cls.tag = report["labels"]["virt"]
        cls.grids = []
        for name in STEPS:
            for ext in ("png", "bgrx"):
                key = f"Qemu/{name}.{ext}"
                if sha256((ORIGINAL/key).read_bytes()).hexdigest() != report["files"][key]:
                    raise ValueError("archived capture drift")
            _,_,read = optical.raster(cls.q/(name+".png"))
            cls.grids.append(optical.exact_grid(read,352,252))
        cls.grids[1] = coded(cls.grids[1], "011010100101")  # 01 1100, 0x300
        cls.grids[2] = coded(cls.grids[2], "100110011010")  # 10 1011, 0x2c0
        cls.frames = []
        for g in cls.grids:
            read = sampler(g)
            raw = bytes(v for y in range(96) for x in range(96) for v in read(x,y))
            f = phase.decode_grid(optical.exact_grid(read,0,0),cls.tag)
            cls.frames.append(f | dict(inspection=phase.EXACT,sha256=sha256(raw).hexdigest()))

    def test_checked_endpoints_and_uncoded_transitions(self):
        for ext in ("bgrx", "png"):
            for i,name in enumerate(STEPS):
                p = self.q/(name+"."+ext)
                if i in (1,2):
                    with self.assertRaisesRegex(ValueError, "missing edge bit"):
                        phase.inspect(p,self.tag)
                else:
                    f = phase.inspect(p,self.tag)
                    self.assertEqual(f[name], self.frames[i][name])
                    self.assertEqual(f["marker"], optical.COLORS[i])
                    self.assertIsNone(f["daif_at_exit_call"])
        with self.assertRaises(ValueError):
            phase.inspect(self.q/"pre.png",self.tag ^ 1)
        with self.assertRaises(ValueError):
            phase.inspect(self.q/"pre.png",phase.OLD_ID)

    def test_four_edges_and_sample_times(self):
        report = phase.sequence(self.frames,self.tag)
        self.assertEqual(report["pre"]["daif"],0x200)
        self.assertEqual(report["worker_daif"],0x300)
        self.assertEqual(report["post_retention_daif"],0x2c0)
        self.assertEqual(report["post"]["daif"],0x2c0)
        self.assertFalse(report["boot_demonstrated"])
        self.assertIsNone(report["daif_at_exit_call"])
        for g in self.grids:
            self.assertEqual(phase._camera_grid(96,96,sampler(g),BOX),g)
        for i in (1,2):
            with self.assertRaises(ValueError):
                optical.decode_grid(self.grids[i],self.tag)

    def test_all_daif_values_and_phase_codes(self):
        for i in (1,2):
            for word in range(64):
                bits = "".join("10" if bit=="1" else "01" for bit in f"{word:06b}")
                g = coded(self.grids[i], bits)
                if word>>4 != i or i==2 and word&3 != 3:
                    with self.assertRaises(ValueError):
                        phase.decode_grid(g,self.tag)
                else:
                    row = phase.decode_grid(g,self.tag)
                    self.assertEqual(row["border_daif"],(word&15)<<6)
                    self.assertEqual(row["code"],word)

    def test_no_missing_or_repaired_bits(self):
        for grid in self.grids:
            for y,x in itertools.product(range(16),repeat=2):
                g = deepcopy(grid)
                value = g[y][x]
                g[y][x] = 1-value if type(value) is int else 0
                with self.assertRaises(ValueError):
                    phase.decode_grid(g,self.tag)
        for src in self.grids[1:3]:
            for edge in phase.EDGES:
                for n in range(0,12,2):
                    g = deepcopy(src)
                    for x,y in edge[n:n+2]:
                        g[y][x] ^= 1
                    with self.assertRaisesRegex(ValueError, "disagreement"):
                        phase.decode_grid(g,self.tag)

    def test_no_diagnostic_promotion_or_missing_frame(self):
        for frames in itertools.permutations(self.frames):
            if tuple(self.frames)!=frames:
                with self.assertRaises(ValueError):
                    phase.sequence(frames,self.tag)
        for missing in range(4):
            with self.assertRaises(ValueError):
                phase.sequence(self.frames[:missing]+self.frames[missing+1:],self.tag)
        for item,key,value in ((0,"inspection","center-5x5-only"),(1,"code",None),
                               (2,"border_daif",0x3c0),(2,"sample_point","worker_before_violet")):
            frames = deepcopy(self.frames)
            frames[item][key] = value
            with self.assertRaises(ValueError):
                phase.sequence(frames,self.tag)
        for i,key,src in ((2,"map_hash","pre"),(1,"hz","pre"),(3,"daif","post"),(3,"mpidr","post")):
            frames = deepcopy(self.frames)
            frames[i][src][key] ^= 0x100
            with self.assertRaises(ValueError):
                phase.sequence(frames,self.tag)

    def test_partial_stores_and_center_limit(self):
        src = sampler(self.grids[1])
        def partial(x,y):
            return optical.PALETTE["green"] if y==0 and 6<=x<=22 else src(x,y)
        with self.assertRaisesRegex(ValueError, "partial module"):
            optical.exact_grid(partial,0,0)
        # The first row is outside every center. This is why the two modes
        # are not interchangeable even when every sampled bit is correct.
        self.assertEqual(phase._camera_grid(96,96,partial,BOX),self.grids[1])
        with self.assertRaises(ValueError):
            phase._camera_grid(96,96,lambda x,y: (90,143,144) if (x,y)==(9,3) else src(x,y),BOX)
        for bad in (BOX[2:]+BOX[:2], optical.rectangle(-1,0), optical.rectangle(0,0,64,64)):
            with self.assertRaises(ValueError):
                phase._camera_grid(96,96,src,bad)

    def test_mixed_exposures(self):
        for first,second in itertools.combinations(self.grids,2):
            a,b = sampler(first),sampler(second)
            for pct in (25,43,50,57,75):
                def blend(x,y):
                    return tuple(round((u*(100-pct)+v*pct)/100) for u,v in zip(a(x,y),b(x,y)))
                with self.subTest(pct=pct):
                    with self.assertRaises(ValueError):
                        phase.decode_grid(phase._camera_grid(96,96,blend,BOX),self.tag)

    def test_png_check_and_camera_scope(self):
        p = self.q/"pre.png"
        raw = p.read_bytes()
        for broken in (raw+b"junk",raw[:-1],b"BAD"+raw[3:],raw[:25]+b"\x08"+raw[26:]):
            with self.assertRaises(ValueError):
                phase._png(broken)
        diag = phase.diagnose(p,self.tag,optical.rectangle(352,252))
        self.assertFalse(diag["complete_sequence"])
        self.assertFalse(diag["historical_green_calibration"])
        with self.assertRaises(ValueError):
            phase.sequence([diag,*self.frames[1:]],self.tag)
        with self.assertRaises(ValueError):
            phase.diagnose(self.q/"pre.bgrx",self.tag,optical.rectangle(352,252))

    @unittest.skipUnless(PHOTO.is_file(),"set OLD_PANEL to the archived original")
    def test_fixed_old_photo_control_only(self):
        archive = json.loads(PHOTO.with_name("independent.json").read_bytes())
        quads = json.loads(os.environ.get("OLD_PANEL_QUADS", "null")) or [archive["corners"]]
        for q in quads:
            f = phase.diagnose(PHOTO,phase.OLD_ID,q)
            self.assertEqual(f["sha256"],phase.OLD_SHA)
            self.assertTrue(f["historical_green_calibration"])
            self.assertEqual(f["samples"],6400)
            self.assertEqual(f["pre"],archive["pre"])
            with self.assertRaisesRegex(ValueError,"truncated or appended JPEG"):
                optical.inspect(PHOTO,phase.OLD_ID,quad=q)
        with self.assertRaises(ValueError):
            phase.diagnose(PHOTO,phase.OLD_ID^1,quads[0])
        with self.assertRaises(ValueError):
            phase.inspect(PHOTO,self.tag)

    @unittest.skipUnless("PHASE_TWIN" in os.environ,"set PHASE_TWIN to a recorded coded pair")
    def test_recorded_twin(self):
        folder = Path(os.environ["PHASE_TWIN"])
        tag = json.loads((folder/"ids.json").read_bytes())["virt"]
        q = folder/"Qemu"
        archive = json.loads((folder/"review.json").read_bytes())
        self.assertIs(archive["phase_code"],True)
        self.assertEqual(tag,archive["labels"]["virt"])
        names = [name+"."+ext for name in (*STEPS,"returned") for ext in ("png","bgrx")]
        for name in (*names,"pre.bin","cyan.bin","post.bin","final_daif.bin"):
            self.assertEqual(sha256((q/name).read_bytes()).hexdigest(),archive["files"]["Qemu/"+name])
        worker, = struct.unpack("<Q",(q/"final_daif.bin").read_bytes())
        self.assertEqual(worker,int(archive["final_daif"],16))
        witnesses = [struct.unpack("<35Q",(q/(s+".bin")).read_bytes()) for s in ("pre","cyan","post")]
        self.assertEqual([r[0] for r in witnesses],[1,1,2])
        self.assertEqual([r[1] for r in witnesses],[tag]*3)
        reports = []
        for ext in ("bgrx","png"):
            frames = [phase.inspect(q/(s+"."+ext),tag) for s in STEPS]
            result = phase.sequence(frames,tag)
            returned = phase.inspect(q/("returned."+ext),tag)
            self.assertEqual(returned["code"],frames[1]["code"])
            self.assertEqual(returned["pre"],frames[1]["pre"])
            self.assertEqual(result["pre"],archive["qemu"]["pre"])
            self.assertEqual(result["post"],archive["qemu"]["post"])
            self.assertEqual(result["worker_daif"],worker)
            self.assertEqual(result["pre"]["daif"],witnesses[0][33])
            self.assertEqual(result["post_retention_daif"],witnesses[1][34])
            self.assertEqual(result["post"]["daif"],witnesses[2][34])
            self.assertEqual(result["pre"]["map_hash"],witnesses[0][9])
            self.assertEqual(result["post"]["map_hash"],witnesses[2][25])
            reports.append(result)
            for frame in result["markers"]:
                frame.pop("sha256")
        for step, frame in zip(STEPS,frames):
            diag = phase.diagnose(q/(step+".png"),tag,optical.rectangle(352,252))
            self.assertEqual(diag["marker"],frame["marker"])
            self.assertEqual(diag.get("code"),frame.get("code"))
            self.assertFalse(diag["complete_sequence"])
        self.assertEqual(*reports)


if __name__ == "__main__":
    unittest.main()
