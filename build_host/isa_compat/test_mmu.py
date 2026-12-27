"""Fabricated EL1 register and page-table fixtures only. No archive I/O."""
from struct import pack_into
import unittest

from . import mmu


def pair():
    boot = dict(cpsr=4, SCTLR=0x1005, TCR_EL1=0x80022a5192519, TTBR0_EL1=0x41000000,
                TTBR1_EL1=0x41001000, VBAR=0xfffffff000000000, sp=0xfffffff00000f000,
                x30=0xfffffff000000400)
    return boot, boot | dict(pc=boot['x30'], TCR_EL1=boot['TCR_EL1'] ^ 8,
                             TTBR0_EL1=0x42000000, TTBR1_EL1=0x42001000)


def table():
    # The fixture maps the lowest 4 KiB of the upper 39-bit range.
    return {0x42001000: (1 << 61) | 0x42002003, 0x42002000: 0x42003003,
            0x42003000: (1 << 54) | 0x43000483}


def page(nodes):
    return mmu.walk(0x42001000, 0xffffff8000000120, nodes.__getitem__)


class Geometry(unittest.TestCase):
    def test_user_geometry_is_not_a_walk(self):
        before, after = mmu.transition(*pair(), 0x42000000)
        self.assertEqual(before['upper'], after['upper'])
        self.assertEqual((before['lower']['va_bits'], after['lower']['va_bits']), (39, 47))
        self.assertEqual((before['lower']['root_entries'], after['lower']['root_entries']), (512, 256))
        self.assertEqual((before['lower']['start_level'], after['lower']['start_level']), (1, 0))
        self.assertEqual(before['pa_bits'], 40)
        fw = mmu.fields(0x30d0198d, 0x480803514)
        self.assertEqual((fw['lower']['va_bits'], fw['pa_bits']), (44, 44))
        self.assertTrue(fw['upper']['EPD'])
        self.assertNotIn('va_bits', fw['upper'])

    def test_unchanged_upper_root_is_not_enough(self):
        cold, hot = pair()
        for shift in (7, 14, 23, 30, 32, 38, 42, 59):
            # Changing the same bit on both sides keeps the TCR byte delta intact.
            with self.subTest(shift=shift), self.assertRaises(ValueError):
                a, b = (row | {'TCR_EL1':row['TCR_EL1'] ^ (1 << shift)} for row in (cold, hot))
                mmu.transition(a, b, 0x42000000)

    def test_unrelated_roots_and_faulty_return_context(self):
        a, b = pair()
        for changes in ({'TTBR0_EL1':a['TTBR0_EL1']}, {'TTBR1_EL1':0x42001100},
                        {'TTBR0_EL1':0x80000000, 'TTBR1_EL1':0x80001000},
                        {'SCTLR':0x1004}, {'pc':b['pc']+4}, {'sp':b['sp']+16},
                        {'VBAR':b['VBAR']+2048}, {'cpsr':5}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                mmu.transition(a, b | changes, 0x42000000)
        with self.assertRaisesRegex(ValueError, 'allocation'):
            mmu.transition(a, b, 0x42001000)

    def test_pa_equality_does_not_prove_fetch_permissions(self):
        good = page(table())
        mmu.execution(good, 0x1005, True)
        self.assertEqual(good['pa'], '0x43000120')
        for address, bit in ((0x42001000,59), (0x42002000,59), (0x42003000,53),
                             (0x42003000,54), (0x42003000,7)):
            nodes = table()
            nodes[address] ^= 1 << bit
            bad = page(nodes)
            self.assertEqual(bad['pa'], good['pa'])
            with self.subTest(bit=bit), self.assertRaises(ValueError):
                mmu.execution(bad, 0x1005, True)
        with self.assertRaisesRegex(ValueError, 'WXN'):
            mmu.execution(good | {'read_only': False}, 0x81005, False)

    def test_address_bits_and_leaf_attributes(self):
        for addr, bit in ((0x42003000,10), (0x42002000,40), (0x42003000,40), (0x42003000,1)):
            nodes = table()
            nodes[addr] ^= 1 << bit
            with self.subTest(addr=addr, bit=bit), self.assertRaises(ValueError):
                page(nodes)
        nodes = table()
        nodes[0x42002000] = (1 << 54) | 0x43001481
        with self.assertRaisesRegex(ValueError, 'misaligned'):
            page(nodes)
        with self.assertRaisesRegex(ValueError, 'noncanonical'):
            mmu.walk(0x42001000, 0xfffffe8000000120, table().__getitem__)

    def test_hidden_extra_mapping_after_reservation(self):
        blob = bytearray(4*4096)
        a, _ = pair()
        a.update(TTBR0_EL1=0x48100000, TTBR1_EL1=0x48101000)
        root = a['TTBR0_EL1']
        reservation = dict(start='0x48000000', initially_mapped=1 << 28,
                           prefix=0x4000, size=(1 << 28)+0x4000)
        layout = dict(kernel_pa='0x48004000', kernel_base='0xfffffff007004000', window=1 << 28)
        for i, (l1, first) in enumerate(((1,64), (448,56))):
            pack_into('<Q', blob, 4096*i+8*l1, root+4096*(i+2)+3)
            for off in range(128):
                pack_into('<Q', blob, 4096*(i+2)+8*(first+off), 0x48000401+(off << 21))
        _, summary = mmu.bootstrap(a, blob, reservation, layout)
        self.assertEqual(summary['last_reserved_bytes_outside_blocks'], 16384)
        pack_into('<Q', blob, 4096*3+8*(56+128), 0x58000401)
        with self.assertRaisesRegex(ValueError, 'block extent'):
            mmu.bootstrap(a, blob, reservation, layout)
