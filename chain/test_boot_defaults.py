"""Offline controls and an opt-in audit of the old standalone kernel."""
from pathlib import Path
import os
import json
import tempfile
import unittest
from unittest.mock import patch

from chain import boot_defaults as bg

WORDS = tuple(bg.Word(name, 0x8000 + i*4, 0x2000+i*4, 0x100+i*4)
              for i, name in enumerate(bg.FLAGS))


class Captures(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)

    def write(self):
        for stop in bg.STAGES:
            for index in range(3):
                for transport in ('virtual', 'physical'):
                    (self.folder / bg.filename(stop, index, transport)).write_bytes(bg.WORD)

    def stages(self):
        stages = list(bg.C_STAGES)
        for name in (bg.STAGES[0], *(s[1:] for s in stages)):
            row = dict(SCTLR='0x1005', TTBR0_EL1='0x4000', TTBR1_EL1='0x5000', TCR_EL1='0x80022a5192519',
                       cpsr='0x600003c4')
            (self.folder / (name+'.json')).write_text(json.dumps(row))
            (self.folder / (name+'.txt')).write_text('PSTATE=600003c4 -ZC- EL1t')
        return stages

    def test_translation_changes_and_stage_loss(self):
        stages = self.stages()
        self.assertEqual(bg.sequence(self.folder, stages)['pstate_mode'], 'EL1t')
        for wrong in (stages[1:], stages + stages[-1:], stages[:-2]+stages[-2:][::-1]):
            with self.assertRaisesRegex(ValueError, 'stop sequence'):
                bg.sequence(self.folder, wrong)
        p = self.folder / 'arm_vm_init.json'
        row = json.loads(p.read_bytes())
        for key in bg.REGISTERS:
            p.write_text(json.dumps(row | {key: '0x0'}))
            with self.assertRaises(ValueError):
                bg.sequence(self.folder, stages)

    def test_hardlink_is_not_another_read(self):
        self.write()
        a, b = [self.folder / bg.filename(bg.STAGES[0], 0, t) for t in ('physical', 'virtual')]
        b.unlink()
        b.hardlink_to(a)
        with self.assertRaisesRegex(ValueError, 'drift'):
            bg.observation(self.folder, WORDS)

    def test_bounded_observation(self):
        self.write()
        data = bg.observation(self.folder, WORDS)
        self.assertEqual((data['reads'], data['bytes']), (12, 48))
        self.assertFalse(data['effective_policy_observed'])
        self.assertEqual(data['runtime_trust'], 'UNVERIFIED')

    def test_empty_missing_changed_and_excess(self):
        with self.assertRaises(ValueError):
            bg.observation(self.folder, WORDS)
        self.write()
        for stop in bg.STAGES:
            for channel in ('virtual', 'physical'):
                p = self.folder / bg.filename(stop, 1, channel)
                for data in (b'', b'\0'*4, bg.WORD + b'\0'):
                    p.write_bytes(data)
                    with self.assertRaisesRegex(ValueError, 'evidence drift'):
                        bg.observation(self.folder, WORDS)
                p.write_bytes(bg.WORD)
        (self.folder / 'enforcement-unknown.bin').write_bytes(bg.WORD)
        with self.assertRaises(ValueError):
            bg.observation(self.folder, WORDS)

    def test_aliases_and_order(self):
        self.write()
        for rows in (WORDS[::-1], WORDS[:2], WORDS[:2]+WORDS[:1]):
            with self.assertRaises(ValueError):
                bg.observation(self.folder, rows)
        v = self.folder / bg.filename(bg.STAGES[0], 0, 'virtual')
        v.unlink()
        v.symlink_to(bg.filename(bg.STAGES[0], 0, 'physical'))
        with self.assertRaisesRegex(ValueError, 'drift'):
            bg.observation(self.folder, WORDS)

    def test_no_implicit_qualification(self):
        bg.verify(self.folder, {}, None, None, None, None, None)
        with self.assertRaisesRegex(ValueError, 'missing required'):
            bg.verify(self.folder, {}, None, None, None, None, None, required=True)
        self.write()
        with self.assertRaisesRegex(ValueError, 'unreported'):
            bg.verify(self.folder, {}, None, None, None, None, None)

    def test_replay_no_boolean_substitution(self):
        self.write()
        obj = bg.observation(self.folder, WORDS)
        stages = self.stages()
        obj['translation'] = bg.sequence(self.folder, stages)
        scope = dict(fileset=False, adt_supplied=True, synthetic_fixture=False,
                     status='QEMU_EBS_XNU_ARM_VM_INIT_ENTRY', c_stages=stages, early_enforcement=obj)
        with (patch.object(bg, 'inputs', return_value=WORDS), patch.object(bg, 'review'),
              patch.object(bg.fi, '_read', return_value=b'')):
            bg.verify(self.folder, scope, None, None, None, None, None)
            with self.assertRaisesRegex(ValueError, 'profile'):
                bg.verify(self.folder, scope | {'advance': {}}, None, None, None, None, None)
            obj['words'][1]['value'] = True
            with self.assertRaisesRegex(ValueError, 'summary changed'):
                bg.verify(self.folder, scope, None, None, None, None, None)

    def test_running_machine_rejected_before_memory(self):
        class Running:
            def call(self, request):
                if request != 'query-status':
                    raise AssertionError(request)
                return dict(running=True)
        with self.assertRaisesRegex(ValueError, 'stopped'):
            bg.capture(self.folder, bg.STAGES[0], WORDS, None, Running())
        self.assertEqual(list(self.folder.iterdir()), [])

    @unittest.skipUnless(os.getenv('OPD_DEFAULTS_HISTORY'), 'requires the archived M1 standalone')
    def test_old_binary_refused_prior_to_vm(self):
        path, pin = bg.fi.HISTORY['standalone']
        with self.assertRaisesRegex(ValueError, 'enforced static checks'):
            bg.review(bg.fi.LAB / path, pin)


if __name__ == '__main__':
    unittest.main()
