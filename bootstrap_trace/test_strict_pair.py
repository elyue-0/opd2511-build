"""Replay both strict builds without executing a guest or modifying the archive."""
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from . import strict_pair as p

CHAIN = Path(os.getenv('OPD_STACK_HISTORY', p.mem.ROOT/'chain'))


class Shape(unittest.TestCase):
    def test_seed_is_the_only_ignored_interval(self):
        raw = bytes(220)+b'random-seed'.ljust(32,b'\0')+struct.pack('<I',256)+b'a'*256+bytes(1232)
        expected = p.shape(raw)
        self.assertEqual(p.shape(raw[:256]+b'b'*256+raw[512:]), expected)
        for i in (0, 219, 512, 1743):
            other = bytearray(raw)
            other[i] ^= 1
            self.assertNotEqual(p.shape(other), expected)
        for other in (raw[:-1], raw[:256]+bytes(256)+raw[512:], raw[:220]+bytes(36)+raw[256:]):
            with self.assertRaises(ValueError):
                p.shape(other)


@unittest.skipUnless(all((CHAIN/name/'result.json').exists() for pair in p.CASES.values() for name, _ in pair)
                     and p.ORIGINAL[0].exists() and p.DELAYED[0].exists(), 'local strict observations required')
class Histories(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        name, pin = p.CASES['delayed'][1]
        cls.root = CHAIN/name
        cls.plan = p.early.plan(*p.DELAYED)
        _, cls.regs = p.observation(cls.root, pin, cls.plan, delayed=True, late=True)
        report = json.loads((cls.root/'result.json').read_bytes())
        _, pa, _, top = struct.unpack_from('<4Q', (cls.root/'boot_args.bin').read_bytes(), 8)
        cls.args = (pa, int(report['args_pa'], 16), top, 1744)

    def test_independent_pair(self):
        result = p.review(CHAIN)
        encoded = (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()
        self.assertEqual(sha256(encoded).hexdigest(), 'cbd5fe60b16db23ee519a7a3a7359ae33e600c51518fb0012916c5f3071f041f')
        self.assertEqual(result['terminal'], p.HOLD)
        self.assertFalse(result['kernel_boot_complete'])

    def test_require_the_selected_profile(self):
        with self.assertRaisesRegex(ValueError, 'pre-MMU context'):
            p.early.transitions(self.plan, self.regs, *self.args)
        with self.assertRaisesRegex(ValueError, 'cold profile'):
            p.early.transitions(dict(self.plan, startup_writes_oslar=True), self.regs, *self.args, delayed=True)
        with self.assertRaisesRegex(ValueError, 'capture profile'):
            p.observation(self.root, p.CASES['delayed'][1][1], self.plan, delayed=False, late=False)

    def test_mixed_stack_translation_and_vm_return(self):
        for name, field in (('before_tcr','sp'), ('after_tcr','sp'), ('_SecureDTInit','x0'),
                            ('arm_init_target','sp'), ('_arm_vm_init','x30'), ('vm_return','sp'),
                            ('vm_return','TTBR0_EL1'), ('vm_return','TTBR1_EL1'),
                            ('vm_return','TCR_EL1'), ('vm_return','ESR_EL1')):
            with self.subTest(name=name, field=field), self.assertRaises(ValueError):
                bad = deepcopy(self.regs)
                bad[name][field] ^= 4096
                p.early.transitions(self.plan, bad, *self.args, delayed=True)

    def test_missing_archive_members(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path/'result.json').write_bytes((self.root/'result.json').read_bytes())
            with self.assertRaisesRegex(ValueError, 'capture contents'):
                p.observation(path, p.CASES['delayed'][1][1], self.plan, delayed=True, late=True)
