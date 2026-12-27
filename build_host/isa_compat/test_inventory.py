"""Parser and scope controls, independent of the private APFS and Android samples."""
import struct
import unittest
from . import aarch64 as isa
from . import review


class Inventory(unittest.TestCase):
    def test_non_optional_stops_at_choice(self):
        # Taken and falling-through successors are potential, not both mandatory.
        raw = struct.pack('<4I', 0, 2 << 5, 0, 0)
        ops = {0:'pacibsp', 4:'cbnz', 8:'ret', 12:'retab'}
        self.assertEqual(isa.prefix(raw, ops, 0), ({0,4}, 'cbnz'))
        self.assertEqual(isa.walk(raw, ops, {0}), set(ops))

    def test_direct_call_and_authenticated_transfer(self):
        raw = struct.pack('<4I', 2, 0, 0, 0)
        ops = {0:'bl', 4:'retab', 8:'ldr', 12:'braa'}
        self.assertEqual(isa.prefix(raw, ops, 0), ({0,8,12}, 'braa'))
        self.assertEqual(isa.walk(raw, ops, {0}), set(ops))
        self.assertEqual(isa.walk(raw, ops, {8}), {8,12})

    def test_branch_sign_and_cycle(self):
        for op, n, shift in [('b',26,0), ('bl',26,0), ('tbz',14,5), ('b.ne',19,5)]:
            raw = struct.pack('<2I', 0, ((1 << n)-1) << shift)
            self.assertEqual(isa.target(raw, 4, op), 0)
        with self.assertRaises(ValueError):
            isa.prefix(bytes(4), {0:'b'}, 0)
        with self.assertRaises(ValueError):
            isa.prefix(bytes(4), {0:'unreviewed'}, 0)
        self.assertEqual(isa.walk(bytes(8), {0:'<unknown>', 4:'adrp'}, [0]), {0})

    def test_function_start_bounds(self):
        self.assertEqual(isa.function_starts(b'\x80\x01\x08\0\0', (128,144)), {128,136})
        for raw in (b'', b'\0', b'\x80\x01', b'\x80\x01\0\x04',
                    b'\x80\x01\x10\0', b'\x80\x01\x03\0', b'\xff'*8):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                isa.function_starts(raw, (128,144))

    def test_classification_and_missing_mapping(self):
        for op, operands, expect in (('pacibsp','','PAuth_hint'), ('braa','','PAuth_transfer'),
                                     ('ldaprb','','FEAT_LRCPC'), ('ldaddal','','FEAT_LSE'),
                                     ('mrs','x2, DIT','FEAT_DIT'), ('msr','TCO, #1','FEAT_MTE'),
                                     ('mrs','x0, TINDEX_EL0','TINDEX'), ('tchangef','','FEAT_S1POE2'),
                                     ('mrs','x0, UNLISTED','other_system_register'),
                                     ('ldr','q0, [x1]','AdvSIMD'), ('fmov','d0, d1','FP'),
                                     ('b.ne','0x0','other')):
            self.assertEqual(isa.classify(op, operands), expect)
        report = review.compare({'PAuth_hint', 'FEAT_MTE', 'TINDEX', 'FEAT_S1POE2'}, {'paca','poe'})
        self.assertEqual(report['android_disclosed'], ['paca'])
        self.assertEqual(report['android_not_disclosed'], ['mte'])
        self.assertEqual(report['no_mapping'], ['FEAT_S1POE2','TINDEX'])

    def test_common_not_per_cpu(self):
        defs = '\n'.join(f'[KERNEL_HWCAP_F{i}] = "f{i}",' for i in range(96))
        defs += '\nARRAY_SIZE(hwcap_str) if (cpu_have_feature(j))'
        row = 'Features\t: ' + ' '.join('f'+str(i) for i in range(55)) + '\n'
        r = review.advertised(defs, row*8)
        self.assertFalse(r['per_core_capabilities_known'])
        for text in (row*7, row*9, row*7 + row.replace('f23','f59'), row.replace('f1 ', 'f0 ')*8):
            with self.assertRaises(ValueError):
                review.advertised(defs, text)


if __name__ == '__main__':
    unittest.main()
