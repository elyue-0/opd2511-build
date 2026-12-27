"""Ensure the two delayed-stack jobs cannot qualify for one another."""
from datetime import datetime
import unittest

from . import checks, delayed, frozen, platform, strict_equal

PIN = platform.PIN


class Jobs(unittest.TestCase):
    def test_platform_profile(self):
        row = frozen.pinned(platform.RECEIPTS/'result.json', PIN.report_sha256)
        checks(row, PIN.revision, cold_stacks=True, platform_inputs=True)
        for options in ({}, {'cold_stacks':True}, {'platform_inputs':True}):
            with self.assertRaisesRegex(ValueError, 'wrong (cold entry|platform) profile'):
                checks(row, PIN.revision, **options)
        with self.assertRaisesRegex(ValueError, 'revision mismatch'):
            checks(row, delayed.REV, cold_stacks=True, platform_inputs=True)
        self.assertEqual(row['policy_restore']['initial_values'], [1, 1, 1])
        self.assertEqual(row['policy_restore']['source_sha256'], row['platform_inputs']['source_sha256'])
        self.assertEqual(row['cold_stacks']['source_sha256'], row['platform_inputs']['parent_sha256'])

    def test_member_times(self):
        stamp = datetime.fromisoformat('2026-12-27T21:33:34.1778830Z')
        day = (2026-1980)*512+12*32+27
        target = 'prelink-input/collection.noctf.der'
        for pin, second in ((delayed.DELAYED,32), (PIN,34)):
            tm = 21*2048+33*32+second//2
            central = (2026,12,27,21,33,second)
            self.assertEqual(delayed.member_time(target, central, day, tm, stamp, pin=pin)[-8:-6], str(second))
            for wrong in (tm-1, tm+1):
                with self.assertRaisesRegex(ValueError, 'COLD_ZIP_TIME'):
                    delayed.member_time(target, central, day, wrong, stamp, pin=pin)

    @unittest.skipUnless((platform.EVIDENCE/'job.json').is_file(), 'requires original encrypted ZIPs')
    def test_complete_capture(self):
        saved = frozen.pinned(platform.RECEIPTS/'provenance.json',
                              '1ba181b70bf74b802a3a8813d4cc114deaec9c0c235445bc54c46509762a2724')
        self.assertTrue(strict_equal(platform.replay(), saved))
        self.assertEqual(len(saved['zip_member_times']), 6)
        job = frozen.pinned(platform.EVIDENCE/'job.json', PIN.job_sha256)
        with self.assertRaisesRegex(ValueError, 'COLD_RUN_IDENTITY'):
            delayed.workflow(platform.ROOT, job)
        with self.assertRaisesRegex(ValueError, 'COLD_WORKFLOW_PROFILE'):
            delayed.workflow(platform.ROOT, job, pin=PIN._replace(platform_inputs=False))
        self.assertFalse(saved['plaintext_verified'] or saved['decrypted'] or saved['remote_attestation'])
