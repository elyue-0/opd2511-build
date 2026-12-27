"""Strict observer controls with no firmware invocation or register writes."""
from copy import deepcopy
import json
import os
from pathlib import Path
import unittest

from chain import stack_switch as s
from bootstrap_trace import full_stacks as full


class Boundary(unittest.TestCase):
    def test_reject_unpaused_or_reordered_sample(self):
        class Status:
            def __init__(self, running):
                self.running = running

            def call(self, name):
                if name != 'query-status':
                    raise AssertionError('unexpected command')
                return dict(running=self.running)
        for running, name in ((True, 'first'), (False, 'low_synced')):
            with self.assertRaisesRegex(ValueError, 'sample order'):
                s.sample(None, Status(running), {}, s.c.POINTS, name)

    def test_boot_initial_state(self):
        self.assertNotEqual(s.c.NO_MMU, s.FIRMWARE_SCTLR)
        for bit in (1, 4, 4096):
            with self.assertRaisesRegex(ValueError, 'initial MMU'):
                s.c.validate(None, None, {}, {}, initial_sctlr=s.FIRMWARE_SCTLR | bit)

    def test_previous_full_image_is_not_this_profile(self):
        path, sha = full.t.KERNELS['strict']
        from m1.kernel_audit import audit_kernel
        meta = audit_kernel(path, require_standalone=True)
        self.assertEqual(meta['sha256'], sha)
        with self.assertRaisesRegex(ValueError, 'cold range'):
            s.inputs(path.read_bytes(), meta, 0, 0)


@unittest.skipUnless(os.getenv('OPD_STACK_CHAIN'), 'needs the complete delayed-stack capture')
class Actual(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = folder = Path(os.environ['OPD_STACK_CHAIN'])
        kernel = Path(os.environ['OPD_STACK_KERNEL'])
        def read(name):
            return json.loads((folder/(name+'.json')).read_bytes())
        meta = read('audit')
        report = read('result')
        cls.state = s.inputs(kernel.read_bytes(), meta, int(report['entry_pa'],16) - int(meta['entry_offset'],16),
                             int(report['args_pa'],16))
        cls.shared = {k: {reg:int(v,16) for reg, v in read(label).items()} for k, label in s.SHARED.items()}
        cls.rows = json.loads((folder/s.FILE).read_bytes())
        cls.observed = report['cold_switch']

    def test_snapshot(self):
        self.assertEqual(s.review(self.state, self.rows, self.shared), self.observed)
        self.assertEqual(self.observed['stops'], 18)
        self.assertEqual(self.observed['single_steps'], 3)
        self.assertFalse(self.observed['exception_delivery_checked'])

    def test_wrong_vector_stack_and_control(self):
        for label, key, delta in (('exception_pa','sp',1 << 32), ('mmu_synced','VBAR',1 << 16),
                                  ('mmu_synced','SP_EL1',16), ('stacks_kva','sp',4096),
                                  ('exception_kva','SP_EL0',4096), ('high_synced','VBAR',2048),
                                  ('arm_init','x30',4), ('bias','x21',1), ('kept_low','TTBR1_EL1',4096),
                                  ('ret','ESR_EL1',1), ('low_synced','SCTLR',4)):
            with self.subTest(label=label, key=key), self.assertRaises(ValueError):
                bad = deepcopy(self.rows)
                bad[label][key] ^= delta
                s.review(self.state, bad, self.shared)

    def test_overlap_with_chain(self):
        for label in s.SHARED:
            bad = deepcopy(self.shared)
            bad[label]['pc'] ^= 4
            with self.assertRaisesRegex(ValueError, 'chain snapshot'):
                s.review(self.state, self.rows, bad)
        with self.assertRaisesRegex(ValueError, 'stop set'):
            s.review(self.state, {k:v for k,v in self.rows.items() if k!='bias'}, self.shared)
