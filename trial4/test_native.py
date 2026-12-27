"""Controls on saved fourth-trial samples. Never start a VM or touch a device."""
import copy
import csv
from pathlib import Path
import os
import unittest

from trial4 import native as n, planes, proof

ROOT=Path(os.environ.get('OPD_ROUND4',proof.ROOT))
FILE=ROOT/'main/optical/native.samples'


class TestIntervals(unittest.TestCase):
    def test_invariant_split(self):
        self.assertEqual(n.intervals([(24,80),(32,100),(132,230),(150,200)]),[[24,100],[132,230]])
        for bad in ([],[(0,255)],[(0,3),(3,90)],[(0,3),(4,90)],[(0,1),(100,120),(200,255)]):
            with self.assertRaises(ValueError):
                n.intervals(bad)


@unittest.skipUnless(FILE.exists(),'requires the private fourth-trial evidence')
class TestPhysical(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frames=list(planes.load(FILE,n.SAMPLES))
        cls.groups=[cls.frames[a:b+1] for a,b in n.RANGES]
        cls.result=[n.read(clip,wide=k!=0) for k,clip in enumerate(cls.groups)]

    def test_packet(self):
        a,b,c=self.result
        self.assertEqual([r['crc16'] for r in self.result],['2e54','955a','9875'])
        self.assertEqual(b['first_return_daif'],0x280)
        self.assertEqual(b['edge_pairs'],['101010011001']*4)
        self.assertEqual(c['fields']['bootstrap_pagetables'],0x8861b7000)
        self.assertEqual(n.confirm(self.result)['inferred_kernel_pa'],'0x886004000')
        self.assertEqual([r['count'] for r in self.result],[29,32,32])
        self.assertEqual([r['luma_9x9'] for r in (b,c)],[[[61,184],[187,255]],[[81,175],[182,255]]])
        self.assertIsNone(a['luma_9x9'])
        self.assertEqual(c['marker_color']['chroma_pairs'],32*59*25)
        self.assertFalse(n.transition(self.frames[623])['crc_ok'])
        self.assertFalse(n.transition(self.frames[590])['used_as_record'])

    def test_every_payload_and_return_edge_bit(self):
        count=0
        for i,marker in ((1,'orange'),(2,'yellow')):
            mask=n.INTERIOR+(n.SIDES if i==1 else ())
            bits,_=n.read_bands(self.groups[i],mask,True)
            for pos in mask:
                changed={**bits,pos:1-bits[pos]}
                with self.subTest(marker=marker,cell=pos),self.assertRaises(ValueError):
                    n.read_grid(marker,changed)
                count+=1
        self.assertEqual(count,440)

    def test_2bit_return_pair_changes(self):
        mask=n.INTERIOR+n.SIDES
        bits,_=n.read_bands(self.groups[1],mask,True)
        for edge in n.EDGE:
            for i in range(0,12,2):
                changed=bits.copy()
                for pos in edge[i:i+2]:
                    changed[pos]^=1
                with self.assertRaises(ValueError):
                    n.read_grid('orange',changed)

    def test_each_marker_and_locator(self):
        for i in (1,2):
            frame=self.groups[i][0][3]
            for pos in (0,)+(n.CORNER if i==1 else n.PERIMETER):
                off=pos*planes.ROUND+81
                changed=bytearray(frame)
                changed[off]=changed[off+25]=128
                with self.assertRaises(ValueError):
                    n.border(changed)

    def test_duplicates_and_gaps(self):
        shots=self.groups[1]
        for invalid in [shots[1:]+shots[:1],shots[:4]+shots[5:],shots[:5],shots[:2]+shots[1:],
                        [(*r[:2],shots[0][2],r[3]) for r in shots],
                        [shots[0],(shots[1][0],shots[0][1]+6001,*shots[1][2:])]+shots[2:]]:
            with self.assertRaises(ValueError):
                n.read(invalid)

    def test_torn_markers(self):
        with self.assertRaises(ValueError):
            n.read(self.frames[605:639])
        for clip in (self.groups[1],self.groups[2]):
            i,t,h,patch=clip[0]
            alt=bytearray(patch)
            idx=n.INTERIOR[3]
            offset=idx*planes.ROUND+40
            alt[offset]=255 if patch[offset]<185 else 0
            with self.assertRaises(ValueError):
                n.read([(i,t,h,alt)]+clip[1:])

    def test_mismatched_ids_and_spans(self):
        for group,key in [(0,'mpidr'),(1,'tile_id'),(1,'daif'),(2,'hz'),(2,'bootstrap_pagetables')]:
            changed=copy.deepcopy(self.result)
            changed[group]['fields'][key]^=1
            with self.assertRaises(ValueError):
                n.confirm(changed)
        old=copy.deepcopy(self.result)
        old[1]['fields']['tile_id']=0xd9f319bc
        old[2]['fields']['tile_id']=0xb9f319bc
        with self.assertRaises(ValueError):
            n.confirm(old)

    def test_moving_grid(self):
        path=ROOT/'a11/optical/pass1/raw.csv'
        rows=proof.moving(proof.sealed(path,proof.RAW),self.frames,self.result)
        self.assertEqual(rows['valid'],983)
        self.assertEqual(rows['invalid_after_first'],[360,361,590,623,1056])
        self.assertEqual([s['count'] for s in rows['crc_groups']],[110,228,32,432,181])
        with path.open(encoding='ascii') as stream:
            row=next(csv.DictReader(stream))
        for field,value in [('threshold','127'),('unmasked','1'*196),('cells_white_1','0'*196),
                            ('sums_le16','ffff'*196)]:
            with self.assertRaises(ValueError):
                proof.observations({**row,field:value})

    def test_sample_and_rgb_drift(self):
        with self.assertRaises(ValueError):
            next(planes.load(FILE,'0'*64))
        with self.assertRaises(ValueError):
            proof.sealed(ROOT/'main/optical/strict.err','0'*64)


if __name__=='__main__':
    unittest.main()
