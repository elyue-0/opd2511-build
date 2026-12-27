"""Synthetic EL1 metadata tests only. No capture or lower address lookup."""
from hashlib import sha256
import unittest

from . import recovery_mmu as rm


def samples(ro):
    data = {}
    for i,key in enumerate(rm.WORDS):
        va = rm.VA+4*i
        page = {'va':hex(va), 'pa':hex(rm.PA+4*i), 'size':4, 'path':[]}
        leaf = (rm.PA & -4096) | (3 << 53) | 0x603 | (128 if ro else 0)
        for table, desc, shift in ((rm.ROOT, 0x127802003,30), (0x127802000,0x127803003,21),
                                   (0x127803000,leaf,12)):
            page['path'].append([hex(table+8*((va >> shift) & 511)),hex(desc)])
        raw = (1).to_bytes(4,'little')
        data[key] = dict(pages=[page], raw=raw.hex(), sha256=sha256(raw).hexdigest())
    return data


class Recovery(unittest.TestCase):
    def test_asid_and_physical_high_bit_are_distinct(self):
        tcr = 0x80022a5192511
        raw = (1 << 48) | 0x128526000
        self.assertEqual(rm.ttbr0(raw,tcr),dict(raw=hex(raw),asid=1,base='0x128526000'))
        for bad in (raw+1, raw+(1 << 56), raw & 0xffffffff):
            with self.assertRaises(ValueError):
                rm.ttbr0(bad,tcr)
        for bit in (22,36,59):
            with self.assertRaises(ValueError):
                rm.ttbr0(raw,tcr ^ (1 << bit))

    def test_ordered_boundary_and_wrong_run(self):
        seq = ['vm_return','init_bootstrap','init_task','later']
        old, new = rm.ROOT-4096, (1 << 48)|rm.LATEST.task_base
        row = rm.transition(seq,[old,old,new,new],rm.LATEST.task_base)
        self.assertEqual((row['previous_index'],row['first_observed_index']),(1,2))
        for bad in ([old,new,new,new], [old,old,new,old], [old,old,new-4096,new-4096]):
            with self.assertRaises(ValueError):
                rm.transition(seq,bad,rm.LATEST.task_base)

    def test_observe_complete_group_in_kernel_region_only(self):
        self.assertEqual(rm.observe(samples(False),{})[0],'RW_XN')
        self.assertEqual(rm.observe(samples(True),{})[0],'RO_XN')
        data = samples(True)
        del data[rm.WORDS[0]]
        with self.assertRaisesRegex(ValueError,'incomplete'):
            rm.observe(data,{})
        data = samples(True)
        data[rm.WORDS[0]]['pages'][0]['va'] = '0x4000'
        with self.assertRaisesRegex(ValueError,'address'):
            rm.observe(data,{})
        data = samples(True)
        data[rm.WORDS[2]]['sha256'] = '0'*64
        with self.assertRaisesRegex(ValueError,'digest'):
            rm.observe(data,{})

    def test_no_extrapolation_to_unrecorded_stops(self):
        a,b = (rm.observe(samples(v),{}) for v in (False,True))
        pre = dict.fromkeys(rm.PRE,a)
        full = pre | dict.fromkeys(rm.FULL_POST,b)
        short = pre | dict.fromkeys(rm.POST,b)
        self.assertEqual(rm.controls(full,True,False)['complete_groups'],28)
        self.assertEqual(rm.controls(short,True,True)['complete_groups'],18)
        self.assertIsNone(rm.controls({},False,False)['values'])
        for invalid in (short, full | {rm.RET:b}, full | {'_panic':a}):
            with self.assertRaises(ValueError):
                rm.controls(invalid,True,False)
        with self.assertRaises(ValueError):
            rm.controls(full,False,False)
