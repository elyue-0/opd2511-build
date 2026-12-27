"""Full-resolution scanout and paging regressions. No device or QEMU execution."""
from copy import deepcopy
import json
import os
from pathlib import Path
import struct
import unittest

from . import panel_console as console, panel_guest as g, panel_trace as t

RUN1 = 'eaa158cefb41d9841d7ef049945fbdc0952ab91ffb32bcf21bcfd40c3f1d8955'
RUN2 = 'f0cf69cca86c27a7297b0f08fb22ca34b79604fb3f274e588ca0cf524b5fec14'


class Mapping(unittest.TestCase):
    def setUp(self):
        self.va = 0xfffffff04f200000
        self.pages = {g.TOP+i*4096: bytearray(4096) for i in range(19)}
        self.l1 = self.pages[g.TOP+4096]
        self.l2 = self.pages[g.TOP+8192]
        self.leaves = [self.pages[g.TOP+4096*(3+i)] for i in range(16)]
        struct.pack_into('<Q', self.l1, (self.va>>30 & 511)*8, g.TOP+8192+3)
        for i in range(16):
            struct.pack_into('<Q', self.l2, ((self.va>>21 & 511)+i)*8, g.TOP+4096*(3+i)+3)
        for i in range(g.PAGES):
            self.put(i, (g.BASE+4096*i) | t.fb.FB_BITS)

    def put(self, index, word):
        struct.pack_into('<Q', self.leaves[index//512], (index%512)*8, word)

    def check(self, pages=g.PAGES):
        return t.fb.scan_tables(self.pages.__getitem__,g.TOP,g.TOP+4096,self.va,pages,panel=True)

    def test_visible_extent(self):
        self.assertEqual(self.check(), {'tables':[1,1,16], 'mapped_pages':7950})
        self.assertEqual(g.END-g.BASE-g.SIZE, 12525568)
        with self.assertRaises(ValueError):
            self.check(7951)

    def test_reservation_is_not_video(self):
        for address in (g.BASE+g.SIZE, g.END-4096, g.BASE):
            self.put(g.PAGES, address | t.fb.FB_BITS)
            with self.subTest(address=address), self.assertRaises(ValueError):
                self.check()

    def test_missing_middle_or_edges(self):
        for index in (0, 511, 512, g.TILE//4096, g.PAGES-1):
            entry = (g.BASE+index*4096) | t.fb.FB_BITS
            for wrong in (0, entry ^ (1<<54), entry ^ 4096):
                self.put(index,wrong)
                with self.subTest(index=index,word=wrong), self.assertRaises(ValueError):
                    self.check()
            self.put(index,entry)

    def test_store_extent(self):
        before = g.marker()
        after = before.copy()
        after[g.TILE:g.TILE+32] = bytes(32)
        t.delta(before,after)
        for n in (0,g.TILE-1,g.TILE,g.TILE+31,g.TILE+32,g.SIZE-1):
            after[n] ^= 1
            with self.subTest(byte=n), self.assertRaises(ValueError):
                t.delta(before,after)
            after[n] ^= 1


@unittest.skipUnless('OPD_PANEL_RUNS' in os.environ and 'OPD_PANEL_KERNEL' in os.environ,
                     'provide the two saved runs and local standalone')
class Recorded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(os.environ['OPD_PANEL_RUNS'])
        cls.kernel = Path(os.environ['OPD_PANEL_KERNEL'])
        cls.setup = g.prepare(cls.kernel)
        cls.folder = cls.root/'run-02'
        cls.result = json.loads(g.sealed(cls.folder/'result.json',RUN2))
        cls.rows = json.loads(g.sealed(cls.folder/'trace.json',cls.result['trace_sha256']))

    def test_both_runs(self):
        a = t.replay(self.root/'run-01',self.kernel,RUN1)
        b = t.replay(self.folder,self.kernel,RUN2,console=True)
        self.assertEqual((a['stage_count'], b['stage_count']),(38,40))
        self.assertNotEqual(a['mapped_va'], b['mapped_va'])
        self.assertEqual(a['inputs'], b['inputs'])
        self.assertEqual(a['single_store'], b['single_store'])
        self.assertEqual(b['console']['cells'],63600)
        self.assertEqual(b['console']['cursor'],[0,98])
        self.assertEqual(b['console']['distinct_matching_lines'],96)
        for item in (a,b):
            self.assertEqual(item['mapped_pages'],7950)
            self.assertEqual(item['physical_handoff'],'HOLD')
            self.assertFalse(item['board_access'])
            self.assertFalse(item['boot_demonstrated'])
            for k,v in {'arm_init':0,'vm_return':0,'one_page':1,'map_return':7950,'gc_enable':7950}.items():
                self.assertEqual(item['stages'][k]['mapped_pages'],v)

    def test_wrong_profile(self):
        for sha in (RUN1,RUN2):
            with self.assertRaises(ValueError):
                t.replay(self.folder,self.kernel,sha)

    def test_caller_and_cursor(self):
        link = self.setup[1]
        saved = deepcopy(self.rows)
        row = saved['standalone_hold']
        va = int(self.result['mapped_va'],16)

        def run():
            tr = t.fb.Trace(self.folder,saved,panel=True)
            tr.name, tr.row = 'standalone_hold', {}
            return console.verify(tr,link,va,t.display(tr))

        self.assertEqual(run(),self.result['console'])
        for field in ('_gc_y','_gc_buffer_columns','_gc_buffer_size','_gc_acquired'):
            key = f'rsp.{link.symbols[field]:x}.4'
            old = row[key]
            row[key] = '00000000'
            with self.subTest(field=field), self.assertRaises(ValueError):
                run()
            row[key] = old
        row['x30'] = hex(console.CALLER)
        with self.assertRaises(ValueError):
            run()

    def test_trace_mutations(self):
        for stop,key,value in [('entry','x0',hex(t.vm.ARGS)),('mmu_synced','VBAR','0x0'),
                               ('arm_init',f'rsp.{g.BASE+g.TILE:x}.32','00'*32),
                               ('call_map','x1',hex(g.END-g.BASE)),('pixel_watch','watch','T05')]:
            saved = deepcopy(self.rows)
            self.assertIn(key,saved[stop])
            saved[stop][key] = value
            tr = t.fb.Trace(self.folder,saved,panel=True)
            with self.subTest(stage=stop,field=key), self.assertRaises(ValueError):
                t.observe(tr,self.setup,console=True)
