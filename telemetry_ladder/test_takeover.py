"""In-memory tile tests only. TAKEOVER_TWIN optionally selects saved VM screens."""
from binascii import crc_hqx
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

from telemetry_ladder import camera_code as cc, optical, phase, takeover as t


LABEL = 0x41234567
BOX = optical.rectangle(0,0)
RGB = {v:k for k,v in optical.EXACT.items()}
STEPS = ("pre","violet","cyan","post")


def make(marker, word=None, daif=None):
    """Independent synthetic encoder using the documented 24-byte record."""
    post = marker == "orange"
    if daif is None:
        daif = 0x3c0 if post else 0x200
    body = (bytes([(0xd0 if post else 0xc0) | (daif >> 6)]) +
            (1234).to_bytes(5,"little") + (20_000_000).to_bytes(4,"little") +
            (6789+post).to_bytes(8,"little") + LABEL.to_bytes(4,"little"))
    data = body + crc_hqx(body,0xffff).to_bytes(2,"big")
    bits = iter(f'{int.from_bytes(data,"big"):0192b}'+("0110" if post else "1001"))
    g = [[marker]*16 for _ in range(16)]
    g[0][0] = "origin"
    for y in range(1,15):
        for x in range(1,15):
            g[y][x] = int(next(bits)) ^ ((x+y)&1)
    if word is not None:
        for index,b in enumerate(f"{word:06b}"):
            for k,bit in enumerate((int(b),1-int(b)),start=2*index+1):
                g[0][k] = g[15][k] = g[k][0] = g[k][15] = bit
    return g


def sampler(grid):
    return lambda x,y: RGB[grid[y//6][x//6]]


def frame(g):
    sample = sampler(g)
    with patch.object(phase,"_input",return_value=((800,600,lambda x,y:sample(x-352,y-252)),"a"*64)):
        return t.inspect("synthetic.bgrx",LABEL)


class Takeover(unittest.TestCase):
    def test_orange_return_is_a_distinct_sample(self):
        for n in range(16):
            grid = make("orange",48+n)
            for decoded in (frame(grid), t._sample(96,96,sampler(grid),BOX)):
                self.assertEqual(decoded["return_daif"],n<<6)
                self.assertEqual(decoded["code"],48+n)
                self.assertEqual(decoded["post"]["stage"],2)
                self.assertEqual(decoded["post"]["daif"],0x3c0)
                self.assertEqual(decoded["sample_point"],"first_mrs_after_return")
            for old in (phase.decode_grid,optical.decode_grid):
                with self.assertRaises(ValueError):
                    old(grid,LABEL)
            with self.assertRaisesRegex(ValueError,"unknown phase"):
                cc._read(96,96,sampler(grid),BOX)

    def test_marker_contracts(self):
        for n in range(64):
            for marker,prefix in (("violet",1),("cyan",2),("orange",3)):
                g = make(marker,n)
                if n>>4 == prefix and (marker != "cyan" or n==47):
                    decoded = t.decode_grid(g,LABEL)
                    self.assertEqual(decoded["border_daif"],(n&15)<<6)
                    self.assertEqual("return_daif" in decoded,marker=="orange")
                else:
                    with self.assertRaises(ValueError):
                        t.decode_grid(g,LABEL)
        for old in (make("orange"),make("orange",48,0x2c0),make("violet"),make("cyan"),
                    make("green",48),make("orange",48,0)):
            with self.assertRaises(ValueError):
                t.decode_grid(old,LABEL)
        self.assertEqual(phase.decode_grid(make("orange"),LABEL)["marker"],"orange")
        for marker,word in (("green",None),("violet",25),("cyan",47)):
            g = make(marker,word)
            self.assertEqual(t.decode_grid(g,LABEL),phase.decode_grid(g,LABEL))
        with self.assertRaises(ValueError):
            t.decode_grid(make("orange",60),LABEL^1)

    def test_every_orange_cell_and_side(self):
        g = make("orange",54)
        for y in range(16):
            for x in range(16):
                bad = deepcopy(g)
                bad[y][x] = 1-bad[y][x] if type(bad[y][x]) is int else "violet"
                with self.subTest(x=x,y=y),self.assertRaises(ValueError):
                    t.decode_grid(bad,LABEL)
        for side in cc.SIDES.values():
            for offset in range(0,12,2):
                bad = deepcopy(g)
                for x,y in side[offset:offset+2]:
                    bad[y][x] ^= 1
                with self.assertRaisesRegex(ValueError,"disagreement"):
                    t.decode_grid(bad,LABEL)
                with self.assertRaisesRegex(ValueError,"disagree"):
                    t._sample(96,96,sampler(bad),BOX)

    def test_exact_sequence_and_mixed_modes(self):
        grids = [make(m,w) for m,w in zip(optical.COLORS,(None,16,47,48))]
        rows = list(map(frame,grids))
        report = t.sequence(rows,LABEL)
        self.assertEqual(report["return_daif"],0)
        self.assertEqual(report["post_retention_daif"],0x3c0)
        self.assertFalse(report["boot_demonstrated"])
        self.assertIsNone(report["daif_at_exit_call"])
        for i,key,value in ((0,"format","phase"),(0,"inspection","center-5x5-only"),
                            (1,"code",0),(2,"border_daif",0xc0),(3,"return_daif",64),
                            (3,"sample_point","post_retention_before_cyan"),(3,"code",32)):
            bad = deepcopy(rows)
            bad[i][key] = value
            with self.assertRaises(ValueError):
                t.sequence(bad,LABEL)
        with self.assertRaises(ValueError):
            t.sequence(rows[::-1],LABEL)
        for g in grids:
            with patch.object(cc,"_input",return_value=((96,96,sampler(g)),"a"*64,0)):
                result = t.camera("synthetic.png","a"*64,BOX,expected=LABEL)
                self.assertEqual(result["candidate"],hex(LABEL))
                self.assertEqual(result["physical_ebs"],"UNRESOLVED")
                self.assertFalse(result["complete_sequence"] or result["boot_demonstrated"])
                with self.assertRaises(ValueError):
                    t.camera("synthetic.png","a"*64,BOX,expected=LABEL^1)

    def test_static_photo_refusals(self):
        good = make("orange",60)
        read = sampler(good)
        for q in (BOX[2:]+BOX[:2],optical.rectangle(0,0,64,64),optical.rectangle(-2,-2)):
            with self.assertRaises(ValueError):
                t._sample(96,96,read,q)
        for x,y in ((0,0),(15,15),(13,0),(0,14),(1,2),(12,15),(8,8)):
            g = deepcopy(good)
            g[y][x] = "cyan" if type(g[y][x]) is str else 1-g[y][x]
            with self.assertRaises(ValueError):
                t._sample(96,96,sampler(g),BOX)
        for color in (0,128,255):
            with self.assertRaises(ValueError):
                t._sample(96,96,lambda x,y:(color,)*3,BOX)
        for other in (make("violet",28),make("cyan",47),make("orange",51)):
            second = sampler(other)
            def mixed(x,y):
                return tuple((a+b)//2 for a,b in zip(read(x,y),second(x,y)))
            with self.assertRaises(ValueError):
                t._sample(96,96,mixed,BOX)
        with self.assertRaises(ValueError):
            t._sample(96,96,lambda x,y:(70,)*3 if (x,y)==(9,3) else read(x,y),BOX)
        with self.assertRaises(ValueError):
            t.camera("unread.png",None,BOX)

    @unittest.skipUnless("TAKEOVER_TWIN" in os.environ,"set TAKEOVER_TWIN to a saved VM capture")
    def test_archived_vm(self):
        folder = Path(os.environ["TAKEOVER_TWIN"])
        tag = json.loads((folder/"ids.json").read_bytes())["virt"]
        q = folder/"Qemu"
        review = json.loads((folder/"review.json").read_bytes())
        self.assertIs(review["takeover"],True)
        self.assertEqual(tag,review["labels"]["virt"])

        def checked(name):
            data = (q/name).read_bytes()
            self.assertEqual(sha256(data).hexdigest(),review["files"]["Qemu/"+name])
            return data

        steps = [json.loads(row) for row in checked("steps.jsonl").splitlines()]
        regs = {r["site"]:struct.unpack("<33QI",bytes.fromhex(r["gdb"])) for r in steps}
        self.assertEqual(len(regs),len(steps))
        first = regs["returned"][33] & 0x3c0
        self.assertEqual(regs["returned"][0],0)
        self.assertEqual(regs["raw_read"][20],first)
        self.assertEqual(regs["post_entry"][1],first)
        self.assertEqual(int(review["return_daif"],16),first)
        self.assertEqual(checked("post.return"),first.to_bytes(8,"little"))
        results = []
        for ext in ("bgrx","png"):
            frames = [t.inspect(q/(s+"."+ext),tag) for s in STEPS]
            r = t.sequence(frames,tag)
            self.assertEqual(r["worker_daif"],regs["violet_begin"][33] & 0x3c0)
            self.assertEqual(r["return_daif"],first)
            self.assertEqual(r["post_retention_daif"],regs["cyan_begin"][33] & 0x3c0)
            self.assertEqual(r["post_retention_daif"],int(review["entry_daif"],16))
            self.assertEqual(r["pre"],review["qemu"]["pre"])
            self.assertEqual(r["post"],review["qemu"]["post"])
            returned = t.inspect(q/("returned."+ext),tag)
            self.assertEqual(returned["sha256"],review["files"]["Qemu/returned."+ext])
            self.assertEqual(returned["code"],frames[1]["code"])
            self.assertEqual(returned["pre"],r["pre"])
            self.assertNotIn("return_daif",returned)
            with self.assertRaises(ValueError):
                phase.inspect(q/("post."+ext),tag)
            for f,s in zip(frames,STEPS):
                self.assertEqual(f["sha256"],review["files"]["Qemu/"+s+"."+ext])
                if ext=="png":
                    path = q/(s+".png")
                    quad = optical.rectangle(352,252)
                    diag = t.camera(path,f["sha256"],quad,expected=tag)
                    self.assertEqual(diag[f["payload_source"]],f[f["payload_source"]])
                    self.assertEqual(diag.get("code"),f.get("code"))
                    with self.assertRaises(ValueError):
                        t.camera(path,"0"*64,quad)
            for marker in r["markers"]:
                marker.pop("sha256")
            results.append(r)
        self.assertEqual(*results)


if __name__ == "__main__":
    unittest.main()
