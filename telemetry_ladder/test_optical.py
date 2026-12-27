"""No VM, device, image output or variable correction. Use archived ArmVirt captures only."""
import itertools
import json
import os
from hashlib import sha256
from pathlib import Path
import unittest

from telemetry.optical import raster
from telemetry_ladder.optical import (COLORS, chroma, decode_grid, exact_grid, inspect,
                                      rectangle, sampled_grid, sequence)

WORK = Path(__file__).resolve().parents[2] / "m1-work"
VM = Path(os.getenv("LADDER_VM", WORK/"ebs-ladder/run-FemzbjAV"))
TWIN = Path(os.getenv("LADDER_TWIN", WORK/"physical-ladder/run-w0aQkyIj"))
BOX = rectangle(352, 252)
STEPS = ("pre","violet","cyan","post")


def archive(path):
    report = json.loads(path.read_bytes())
    for key,digest in report["files"].items():
        if key.endswith((".ppm", ".png", ".bgrx")):
            p = (path.parent / key).resolve()
            if not p.is_relative_to(path.parent.resolve()) or sha256(p.read_bytes()).hexdigest() != digest:
                raise ValueError("capture hash mismatch")
    return report


class OpticalLadder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.review = archive(TWIN/"review.json")
        cls.tag = cls.review["labels"]["virt"]
        cls.q = TWIN/"Qemu"
        cls.frames = [inspect(cls.q/(step+".ppm"), cls.tag) for step in STEPS]
        cls.grids = [exact_grid(raster(cls.q/(step+".png"))[2],352,252) for step in STEPS]

    def check_sequence(self, frames, label, oracle):
        result = sequence(frames,label)
        self.assertEqual([m["marker"] for m in result["markers"]], list(COLORS))
        self.assertEqual([m["payload_source"] for m in result["markers"]], ["pre"]*3+["post"])
        self.assertEqual(result["physical_handoff"], "HOLD")
        self.assertEqual(result["physical_ebs"], "NOT_INDEPENDENTLY_VERIFIED")
        self.assertEqual((result["pre"],result["post"]), (oracle["pre"],oracle["post"]))
        for frame in frames[:3]:
            self.assertNotIn("post",frame)
            self.assertEqual(frame["pre"],oracle["pre"])
        self.assertNotIn("pre",frames[3])

    def test_armvirt_twin_five_filesets(self):
        for suffix, options in ((".ppm", {}), (".png",dict(quad=BOX)), (".bgrx",dict(crop=(352,252,96,96)))):
            frames = [inspect(self.q/(name+suffix), self.tag, **options) for name in STEPS]
            self.check_sequence(frames, self.tag, self.review["qemu"])
            self.assertEqual(inspect(self.q/("returned"+suffix),self.tag), frames[1])
            self.assertTrue(all(f["inspection"]=="all-9216-pixels" for f in frames))

    def test_armvirt_full(self):
        folder = VM/"normal/0"
        oracle = archive(folder/"result.json")
        label = oracle["pre"]["tile_id"]
        for suffix in (".ppm",".bgrx"):
            def read(name):
                return inspect(folder/(name+suffix),label)
            frames = [read(s) for s in ("pre","violet.end","cyan.end","post")]
            self.check_sequence(frames,label,oracle)
            self.assertEqual(read("exit"),frames[1])
            self.assertEqual(read("returned"),frames[1])
            self.assertEqual(read("retained"),frames[2])

    def test_real_rejection_stays_violet(self):
        folder = VM/"normal/1"
        oracle = archive(folder/"result.json")
        self.assertEqual(oracle["outcome"], "WRONG_KEY_VIOLET")
        label = oracle["pre"]["tile_id"]
        frames = [inspect(folder/(name+".ppm"),label) for name in
                  ("pre","violet.end","exit","returned","rejected")]
        self.assertEqual([f["marker"] for f in frames],["green"]+["violet"]*4)
        self.assertTrue(all(f["pre"]==oracle["pre"] for f in frames))
        with self.assertRaises(ValueError):
            sequence(frames[:4],label)

    def test_real_interrupted_color_changes(self):
        for color, stop in (("violet","restored"),("cyan","parked")):
            folder = VM/("partial-"+color)/"0"
            oracle = archive(folder/"result.json")
            label = oracle["pre"]["tile_id"]
            self.assertEqual(oracle[color+"_stores"],17)
            self.assertEqual(inspect(folder/"pre.ppm",label)["pre"],oracle["pre"])
            w,h,read = raster(folder/(color+".end.ppm"))
            with self.assertRaisesRegex(ValueError,"mixed module color"):
                sampled_grid(w,h,read,BOX)
            for suffix in (".ppm",".bgrx"):
                with self.assertRaisesRegex(ValueError,"partial module"):
                    inspect(folder/(color+".end"+suffix),label,quad=BOX)
                with self.assertRaises(ValueError):
                    inspect(folder/(stop+suffix),label)

    def test_all_modules(self):
        for i,g in enumerate(self.grids):
            self.assertEqual(decode_grid(g,self.tag)["marker"], COLORS[i])
            for y,x in itertools.product(range(16),repeat=2):
                changed = [row[:] for row in g]
                changed[y][x] = (1-g[y][x] if isinstance(g[y][x],int) else COLORS[(i+1)%4])
                with self.assertRaises(ValueError):
                    decode_grid(changed,self.tag)

    def test_wrong_stage_with_valid_bits(self):
        for src,dst in ((0,3),(3,0),(3,1),(3,2)):
            g = [row[:] for row in self.grids[dst]]
            for y in range(1,15):
                g[y][1:15] = self.grids[src][y][1:15]
            with self.assertRaisesRegex(ValueError,"trailer|phase"):
                decode_grid(g,self.tag)

    def test_partial_reordered_and_inconsistent_payloads(self):
        for n in range(4):
            with self.assertRaises(ValueError):
                sequence(self.frames[:n],self.tag)
        for order in itertools.permutations(self.frames):
            if list(order) != self.frames:
                with self.assertRaises(ValueError):
                    sequence(order,self.tag)
        for i,src in enumerate(("pre","pre","pre","post")):
            for key in (("daif","map_hash","tile_id","hz","mpidr") if i != 3 else ("tile_id","hz","mpidr")):
                copies = self.frames[:]
                record = dict(copies[i][src])
                record[key] ^= 64
                copies[i] = copies[i] | {src:record}
                with self.assertRaises(ValueError):
                    sequence(copies,self.tag)

    def test_candidate_and_rotation(self):
        for i,g in enumerate(self.grids):
            for tag in (0, self.tag^1, self.review["labels"]["board"], True, self.tag+(1<<32)):
                with self.assertRaises(ValueError):
                    decode_grid(g,tag)
            for k in (2,4,6):
                with self.assertRaises(ValueError):
                    inspect(self.q/(STEPS[i]+".png"),self.tag,quad=BOX[k:]+BOX[:k])
                g = list(zip(*g[::-1]))
                with self.assertRaises(ValueError):
                    decode_grid(g,self.tag)

    def test_dimmer_blur_and_low_contrast(self):
        for i,name in enumerate(STEPS):
            w,h,read = raster(self.q/(name+".ppm"))
            sample = sampled_grid(w,h,read,BOX)
            self.assertEqual(sample,self.grids[i])

            # Motion-free 2x projection with 5x5 binomial blur, ambient offset,
            # deterministic sensor variation and reduced contrast. No file is written.
            def dark(x,y):
                values = [0,0,0]
                for a,wa in enumerate((1,4,6,4,1)):
                    for b,wb in enumerate((1,4,6,4,1)):
                        rgb = read(352+(x+a-2)//2,252+(y+b-2)//2)
                        for c,v in enumerate(rgb):
                            values[c] += wa*wb*v
                return [17+int(.46*v/256)+(x+y+3*c)%5 for c,v in enumerate(values)]

            self.assertEqual(sampled_grid(192,192,dark,rectangle(0,0,192,192)),self.grids[i])
            with self.assertRaises(ValueError):
                sampled_grid(w,h,lambda x,y: [v//5 for v in read(x,y)],BOX)
            mismatch = (0,255,64) if name == "post" else (255,64,0)
            with self.assertRaises(ValueError):
                sampled_grid(w,h,lambda x,y: mismatch if (x,y)==(361,255)
                             else read(x,y), BOX)

    def test_pre_exit_blends_cannot_supply_cyan(self):
        # 57% green + 43% violet is (76,145,146) on the border. The
        # payload and locator are identical in both exposures, CRC included.
        # Include the wrong-key run, where no cyan frame was ever written.
        bad = VM/"normal/1"
        tag = archive(bad/"result.json")["pre"]["tile_id"]
        for folder, before, after, label, floor, gain, gamma in (
                (self.q,"pre.png","violet.png",self.tag,(0,0,0),(255,255,255),1),
                (self.q,"pre.ppm","violet.ppm",self.tag,(0,0,0),(255,255,255),2.2),
                (bad,"pre.ppm","rejected.ppm",tag,(21,17,19),(178,171,183),1)):
            first = raster(folder/before)[2]
            second = raster(folder/after)[2]
            for percent in range(101):
                def blend(x,y):
                    channels = zip(first(x,y),second(x,y))
                    mixed = [(((100-percent)*a**gamma+percent*b**gamma)/100)**(1/gamma)
                             for a,b in channels]
                    return tuple(lo+round(g*v/255) for lo,g,v in zip(floor,gain,mixed))
                with self.subTest(after=after,percent=percent):
                    if percent==43 and after=="violet.png":
                        self.assertEqual(blend(364,253),(76,145,146))
                    try:
                        cells = sampled_grid(800,600,blend,BOX)
                        marker = decode_grid(cells,label)["marker"]
                    except ValueError:
                        # Clean endpoint frames must still work.
                        self.assertNotIn(percent,(0,100))
                    else:
                        # Near-endpoint blends can be indistinguishable from
                        # one endpoint. No blend may create a third marker.
                        self.assertFalse(25 <= percent <= 75)
                        self.assertEqual(marker,"green" if percent<25 else "violet")

    def test_photo_references_are_local_to_the_same_tile(self):
        for i,name in enumerate(STEPS):
            read = raster(self.q/(name+".png"))[2]

            def grayscale(x,y):
                return (round(sum(read(x,y))/3),)*3

            def lit(x,y):
                # Raise the black level and give each channel a different
                # gain, while preserving enough usable range on all three.
                return tuple(lo+round(v*gain/255)
                             for v,lo,gain in zip(read(x,y),(70,72,71),(84,87,88)))

            def weak_red(x,y):
                return tuple(25+round(v*gain/255)
                             for v,gain in zip(read(x,y),(65,135,135)))

            self.assertEqual(sampled_grid(800,600,lit,BOX),self.grids[i])
            with self.assertRaisesRegex(ValueError,"chroma"):
                sampled_grid(800,600,grayscale,BOX)
            with self.assertRaisesRegex(ValueError,"reference"):
                sampled_grid(800,600,weak_red,BOX)

    def test_one_ambiguous_border_sample_rejects_cyan(self):
        read = raster(self.q/"cyan.ppm")[2]
        with self.assertRaisesRegex(ValueError,"uncertain border color"):
            sampled_grid(800,600,lambda x,y: (76,145,146) if (x,y)==(361,255)
                         else read(x,y), BOX)
        with self.assertRaises(ValueError):
            chroma((76,145,146))

    def test_known_perspective(self):
        for i,name in enumerate(STEPS):
            _,_,read = raster(self.q/(name+".ppm"))
            # Forward projection (200u,200v)/(1+u/4) and its inverse.
            def perspective(x,y):
                scale = 96/(200-(x+.5)/4)
                return read(352+int((x+.5)*scale),252+int((y+.5)*scale))
            self.assertEqual(sampled_grid(201,201,perspective,(0,0,160,0,160,160,0,200)),self.grids[i])

    def test_ambiguous_color_and_crop(self):
        for rgb in ((0,190,255),(0,255,160),(80,80,80),(0,0,255),(20,55,55)):
            with self.assertRaises(ValueError):
                chroma(rgb)
        for options in (dict(crop=(-1,252,96,96)),dict(quad=BOX,crop=(352,252,96,96)),
                        dict(crop=(352,252,44,44)),dict(quad=(float("nan"),*BOX[1:]))):
            with self.assertRaises(ValueError):
                inspect(self.q/"pre.png",self.tag,**options)


if __name__ == "__main__":
    unittest.main()
