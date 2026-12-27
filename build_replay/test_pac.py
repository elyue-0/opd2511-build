"""Boundary tests for the unmodified Clang compatibility probes."""
import copy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from build_replay import pac


class Compiler(unittest.TestCase):
    def test_workflow_probes_are_original(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            pac.examples(root)
            self.assertEqual({p.name: pac.digest(p) for p in root.iterdir()}, pac.C_INPUTS)
            self.assertIn('"authenticates-null-values"', (root/'pac.c').read_text())
            self.assertIn('"invalid-option-b34"', (root/'negative.c').read_text())

    def test_argument_count_does_not_qualify_the_negative(self):
        self.assertEqual(pac.negative_control('error: '+pac.ARITY, 1), 'OPTION_NOT_REACHED')
        self.assertEqual(pac.negative_control('error: '+pac.INVALID, 1), 'INVALID_OPTION_REJECTED')
        for msg, rc in [('', 0), ('error: '+pac.INVALID, 0), ('error: unrelated', 1),
                        ('error: '+pac.INVALID+'\nerror: disk', 1)]:
            with self.assertRaises(ValueError):
                pac.negative_control(msg, rc)

    def test_full_kernel_object_subtype_and_each_profile(self):
        fixture = dict(invalid_option='INVALID_OPTION_REJECTED', b34_ir_verified=['O0','O2'],
                       objects={name: dict(state='COMPILED', cpu_subtype='0xc0000002')
                                for name in ('types.o','b40.o','pac-O0.o','pac-O2.o')})
        self.assertTrue(pac.compare_compatibility(fixture))
        for delta in [dict(invalid_option='OPTION_NOT_REACHED'), dict(b34_ir_verified=['O2'])]:
            self.assertFalse(pac.compare_compatibility(fixture | delta))
        for name in fixture['objects']:
            changed = copy.deepcopy(fixture)
            changed['objects'][name]['cpu_subtype'] = '0x80000002'
            self.assertFalse(pac.compare_compatibility(changed))
            del changed['objects'][name]
            self.assertFalse(pac.compare_compatibility(changed))

    def test_missing_symbol_or_empty_code_is_not_evidence(self):
        for raw in ('', '_mac_cred_label', '00001 <_mac_cred_label>:\n00001: 00000000 ignored\n'):
            with self.assertRaises(ValueError):
                pac.code_receipt(raw)


@unittest.skipUnless(all((pac.ARCHIVE/name).is_file() for name in pac.EVIDENCE),
                     'B34 Apple log supplement absent')
class Historical(unittest.TestCase):
    def test_ir_assembly_and_optimizer(self):
        with TemporaryDirectory() as tmp:
            result = pac.history(pac.ARCHIVE, Path(tmp))
            self.assertEqual(result['O0']['copy'], 'outlined')
            self.assertEqual(result['O2']['copy'], 'inline')

    def test_mixed_and_incomplete_inputs(self):
        for opt in ('O0', 'O2'):
            ir = (pac.ARCHIVE/f'pac-{opt}.ll').read_text()
            asm = (pac.ARCHIVE/f'pac-{opt}.s').read_text()
            with self.assertRaises(ValueError):
                pac.semantics(ir[:len(ir)//2], asm)
            with self.assertRaises(ValueError):
                pac.semantics(ir, asm[:len(asm)//2])
        with self.assertRaises(ValueError):
            pac.semantics((pac.ARCHIVE/'pac-O0.ll').read_text(),
                          (pac.ARCHIVE/'pac-O2.s').read_text())


if __name__ == '__main__':
    unittest.main()
