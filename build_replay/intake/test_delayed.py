"""Check the actual job, exact ZIP buckets, and separation of the two strict builds."""
from copy import deepcopy
from datetime import datetime
import unittest

from . import delayed as d, checks, frozen


class Controls(unittest.TestCase):
    def test_two_dos_buckets(self):
        stamp = datetime.fromisoformat('2026-12-27T19:58:40.0535410Z')
        day = (2026-1980)*512+12*32+27
        for name, second in (('a.der', 38), ('a.json', 40)):
            central = (2026,12,27,19,58,second)
            clock = 19*2048+58*32+second//2
            self.assertEqual(d.member_time(name, central, day, clock, stamp)[-8:-6], str(second))
            for date, tm, record in ((day, clock+1, central), (day+1, clock, central),
                                     (day, clock, central[:-1]+(second+2,)),
                                     (day, clock+1, central[:-1]+(second+2,))):
                with self.assertRaisesRegex(ValueError, 'COLD_ZIP_TIME'):
                    d.member_time(name, record, date, tm, stamp)

    def test_real_report_requires_explicit_selection(self):
        row = frozen.pinned(d.RECEIPTS/'result.json', d.REPORT)
        checks(row, d.REV, cold_stacks=True)
        with self.assertRaisesRegex(ValueError, 'wrong cold entry profile'):
            checks(row, d.REV)
        with self.assertRaisesRegex(ValueError, 'revision mismatch'):
            checks(row, frozen.REVISION, cold_stacks=True)
        self.assertEqual(row['policy_restore']['initial_values'], [1, 1, 1])
        for k in ('collection', 'standalone'):
            bad = deepcopy(row)
            bad['links'][k]['cold_start']['text_sha256'] = '0'*64
            with self.assertRaisesRegex(ValueError, 'unverified cold range'):
                checks(bad, d.REV, cold_stacks=True)


@unittest.skipUnless((d.EVIDENCE/'job.json').exists(), 'requires the original encrypted archives')
class Evidence(unittest.TestCase):
    def test_full_replay(self):
        saved = frozen.pinned(d.RECEIPTS/'provenance.json',
                             'd063dd44139c13e9f9c54b86ce56a1898c48d284ea07c034a14458128ceedb90')
        self.assertTrue(d.strict_equal(d.replay(), saved))
        self.assertEqual(len(saved['zip_member_times']), 6)
        self.assertFalse(saved['remote_attestation'] or saved['plaintext_verified'])

    def test_reject_foreign_job_and_bad_step(self):
        saved = frozen.pinned(d.EVIDENCE/'job.json', d.JOB_HASH)
        for target, key, value in (('run','id',frozen.RUN), ('job','id',d.old.JOB),
                                   ('job','conclusion','failure')):
            bad = deepcopy(saved)
            bad[target][key] = value
            with self.assertRaisesRegex(ValueError, 'COLD_RUN_IDENTITY|COLD_JOB_STEPS'):
                d.workflow(d.ROOT, bad)
