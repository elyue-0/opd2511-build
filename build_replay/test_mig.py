"""Tests for the frozen MIG generator. Use OPD_MIG_ROOT for an existing generated include root."""
from pathlib import Path
import os
import shutil
from tempfile import TemporaryDirectory
import unittest

from build_replay import mig


class Inputs(unittest.TestCase):
    def test_continuation_and_ambiguity(self):
        self.assertEqual(mig.assignment('X = a \\\n b\nY = c\n', 'X'), ['a', 'b'])
        for raw in ('Y = c\n', 'X = a\nX = b\n'):
            with self.assertRaises(ValueError):
                mig.assignment(raw, 'X')

    @unittest.skipUnless((mig.WORK/'check-devices/xnu/osfmk/mach/Makefile').is_file(), 'M1 source unavailable')
    def test_real_rule_direction_and_flags(self):
        rules = mig.plan(mig.WORK/'check-devices/xnu')
        self.assertEqual(len(rules), 41)
        self.assertIn('-DKERNEL_PRIVATE', mig.FLAGS)
        user = rules['resource_notify_user.c']
        self.assertEqual(user['header'], 'resource_notify.h')
        self.assertIn('-DKERNEL_USER=1', user['options'])
        self.assertNotIn('-DKERNEL_SERVER=1', user['options'])
        service = rules['mach_vm_server.c']
        self.assertEqual(service['header'], 'mach_vm_server.h')
        self.assertIn('-DKERNEL_SERVER=1', service['options'])
        self.assertIn('-mach_msg2', service['options'])


@unittest.skipUnless(os.environ.get('OPD_MIG_ROOT'), 'set OPD_MIG_ROOT to exercise the generated outputs')
class Outputs(unittest.TestCase):
    def test_real_and_mutated_data(self):
        original = Path(os.environ['OPD_MIG_ROOT'])/'mach'
        src = mig.WORK/'check-devices/xnu'
        rules = mig.plan(src)
        files = mig.verify(original, src, rules)
        self.assertEqual(len(files), 82)
        self.assertEqual(files['resource_notify.h'], mig.NOTIFY)
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)/'mach'
            shutil.copytree(original, folder)
            changed = folder/'resource_notify.h'
            changed.write_bytes(changed.read_bytes() + b'\n')
            with self.assertRaisesRegex(ValueError, 'generated content drift'):
                mig.verify(folder, src, rules)
            changed.unlink()
            with self.assertRaisesRegex(ValueError, 'output set'):
                mig.verify(folder, src, rules)
            changed.symlink_to(original/changed.name)
            with self.assertRaises(ValueError):
                mig.verify(folder, src, rules)

    def test_all_modes(self):
        folder = Path(os.environ['OPD_MIG_ROOT'])/'mach'
        rules = mig.plan(mig.WORK/'check-devices/xnu')
        result = mig.cross_check(folder, mig.WORK, rules)
        self.assertEqual((result['sender_names_found'], result['subsystem_names_found']), (77, 16))
        self.assertEqual(len(result['missing_sender_names']), 11)
        self.assertEqual(len(result['missing_subsystems']), 4)


if __name__ == '__main__':
    unittest.main()
