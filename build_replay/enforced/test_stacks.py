"""Offline evidence and mutation tests for delayed cold-only handoff."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from bootstrap_trace import cold_stacks as src, linked_stacks as linked
from policy_restore import native, test_native
from . import stacks


class Linked(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with TemporaryDirectory() as work:
            a, b = src.objects(Path(work))
        src.verify_objects(a, b)
        cls.pairs = []
        for build in src.reference.KERNELS:
            img = src.linked_kernel(build, b)
            syms = img.symbols | {'common_start': img.symbols[linked.FIRST]+b.symbols['common_start']-4}
            cls.pairs.append((src.resolve(b, syms), syms))

    def test_two_layouts(self):
        actual = {linked.normalize(code, syms)['linked_sha256'] for code, syms in self.pairs}
        self.assertEqual(actual, {'11c65d56f51d4a3eeccbc4bbc18ea88f339ffce25e79f7b8e4f38f6ac0457370',
                                  '696d146e02c39589815dd51ccce2bcc01ea0a68cadff068189a2102a4d9609e3'})

    def test_every_bit_observed(self):
        code, syms = self.pairs[1]
        for i in range(len(code)*8):
            bad = bytearray(code)
            bad[i//8] ^= 1 << (i%8)
            with self.assertRaises(ValueError, msg='unobserved bit %d' % i):
                linked.normalize(bad, syms)

    def test_symbol_bindings(self):
        for code, syms in self.pairs:
            for name in sorted(linked.SYMBOLS):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    linked.normalize(code, syms | {name: syms[name]+4})

    def test_reject_old_links(self):
        for path, sha in src.reference.KERNELS.values():
            with self.assertRaisesRegex(ValueError, 'cold range'):
                stacks.linked(path, sha)
            with self.assertRaisesRegex(ValueError, 'link changed'):
                stacks.linked(path, '0'*64)


class Sources(unittest.TestCase):
    def test_fresh_source_only(self):
        with TemporaryDirectory() as td:
            rd = Path(td).resolve()
            source, upstream, obj = test_native.fixture(rd)
            uni, report = rd/'unixnu', {}
            orig = native.prepare(source, upstream, obj, report=report)
            obj.mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, 'workspace reused'):
                stacks.prepare(native, uni, report)
            obj.rmdir()
            stacks.prepare(native, uni, report)
            self.assertEqual(orig, report['policy_restore'])
            self.assertEqual(report['cold_stacks'], stacks.PROFILE)
            with self.assertRaisesRegex(ValueError, 'workspace reused'):
                stacks.prepare(native, uni, report)
            with self.assertRaisesRegex(ValueError, 'native source inventory'):
                native.verify(source, obj, report=dict(report))
            with self.assertRaises(FileNotFoundError):
                stacks.verify(native, uni, dict(report))
            for field in stacks.PROFILE:
                bad = deepcopy(report)
                bad['cold_stacks'][field] = 'changed'
                with self.assertRaisesRegex(ValueError, 'provenance'):
                    stacks.verify(native, uni, bad)
                self.assertEqual(bad['policy_restore'], dict(stage='HOLD', status='HOLD'))
            other = source/'bsd/kern/kern_cs.c'
            other.write_bytes(other.read_bytes()+b'\n')
            with self.assertRaisesRegex(ValueError, 'native source inventory'):
                stacks.verify(native, uni, dict(report))
            (rd/'cold-stacks-v1.json').write_bytes(b'{}')
            with self.assertRaisesRegex(ValueError, 'provenance'):
                stacks.verify(native, uni, dict(report))


if __name__ == '__main__':
    unittest.main()
