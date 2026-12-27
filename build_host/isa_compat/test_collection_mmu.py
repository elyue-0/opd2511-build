"""In-memory high-PA and finalization counterexamples. Never read historical media."""
from copy import deepcopy
import unittest

from . import collection_mmu as cm


ROOT = 0x110001000


def sample(code=False, ro=False):
    flags = (1 << 54) | (0 if code else 1 << 53) | (128 if ro else 0)
    return dict(va='0xffffff8000000040', pa='0x10a000040', size=4, path=[
        [hex(ROOT), hex((1 << 61) | 0x110002003)],
        ['0x110002000', '0x110003003'],
        ['0x110003000', hex(flags | 0x10a000603)]])


def mutate(row, level, bit):
    row['path'][level][1] = hex(int(row['path'][level][1],16) ^ (1 << bit))


class HighAddress(unittest.TestCase):
    def test_preserve_high_bit_and_bounds(self):
        self.assertEqual(cm.resolve(ROOT, sample(), False, {}), 'RW_XN')
        for wrong in (ROOT & 0xffffffff, ROOT+8, cm.END):
            with self.assertRaisesRegex(ValueError,'high guest table'):
                cm.resolve(wrong, sample(), False, {})
        for level,bit in ((0,32),(1,32),(2,32),(1,40),(2,40),(2,52),(2,10)):
            row = sample()
            mutate(row,level,bit)
            with self.subTest(level=level,bit=bit), self.assertRaises(ValueError):
                cm.resolve(ROOT,row,False,{})
        row = sample()
        row['path'][1][0] = '0x10002000'
        with self.assertRaisesRegex(ValueError,'slot'):
            cm.resolve(ROOT,row,False,{})

    def test_alias_and_permission_classification(self):
        code = sample(True, True)
        slots = {}
        self.assertEqual(cm.resolve(ROOT,code,True,slots),'RX')
        with self.assertRaisesRegex(ValueError,'slot'):
            cm.resolve(ROOT,sample(),False,slots)
        for row, kind in ((sample(True), True), (sample(True, True), False), (sample(), True)):
            with self.assertRaisesRegex(ValueError,'permissions'):
                cm.resolve(ROOT,row,kind,{})
        mutate(code,0,59)
        with self.assertRaisesRegex(ValueError,'permissions'):
            cm.resolve(ROOT,code,True,{})
        data = sample()
        mutate(data,1,62)
        self.assertEqual(cm.resolve(ROOT,data,False,{}),'RO_XN')

    def test_span_and_canonicality(self):
        for changes in (dict(size=4096), dict(size=0), dict(va='0xfffffe8000000040'),
                        dict(pa='0x10a000048')):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                cm.resolve(ROOT,sample() | changes,False,{})

    def test_sparse_observations_do_not_pin_exact_transition_time(self):
        stages = ['before',cm.FINAL,cm.RET,cm.BSD]
        obs = {0x110100000:[(1,'RW_XN'),(2,'RO_XN')], 0x110200000:[(0,'RW_XN'),(3,'RO_XN')]}
        self.assertEqual(cm.history(stages,obs),
                         {'0x110100000':[cm.FINAL,cm.RET],'0x110200000':['before',cm.BSD]})
        for bad in ([(0,'RO_XN'),(3,'RW_XN')], [(1,'RW_XN'),(1,'RO_XN')], [(1,'RX'),(2,'RO_XN')]):
            with self.assertRaises(ValueError):
                cm.history(stages,{0x110100000:bad})

    def test_finalization_only_ap_changes(self):
        # Exercise the receipt comparator independently of the walk validator.
        before = {}
        for i,key in enumerate(sorted(cm.FIXED)):
            row = sample()
            row['pa'] = hex(0x10a000040+(i % 4)*4096)
            before[key] = dict(pages=[row],sha256='same')
        after = deepcopy(before)
        for item in after.values():
            mutate(item['pages'][0],2,7)
        self.assertEqual(len(cm.compare_final(before,after)),4)
        for bit in (7,10,54):
            edited = deepcopy(after)
            mutate(edited['_cpu_ttep']['pages'][0],2,bit)
            with self.assertRaises(ValueError):
                cm.compare_final(before,edited)
        after['_cpu_ttep']['pages'][0]['pa'] = '0x10a004040'
        with self.assertRaisesRegex(ValueError,'alias'):
            cm.compare_final(before,after)
