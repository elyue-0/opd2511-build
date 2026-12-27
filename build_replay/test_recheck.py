"""Synthetic controls for individual mode failures and missing local packages."""
import unittest

from build_replay import recheck as a
from build_replay.catalog import MACH


class Recheck(unittest.TestCase):
    def setUp(self):
        self.sha = 'c'*40
        self.record = dict(revision=self.sha, status='PASS', physical_handoff='HOLD',
                           boot_demonstrated=False, classic_available=True, links={})
        self.members = {a.PRE_FILE: '0'*64}
        for mode in ('collection', 'standalone', 'entrylog'):
            row = dict(status='PASS', build_rc=0, ld_missing=[], nm_undefined=[], required_missing=[],
                       log_sha256='1'*64, encrypted_sha256='2'*64, prelink_encrypted_sha256='0'*64,
                       devices=dict(deferred=sorted(a.pseudo.DEFER), initializers=sorted(a.pseudo.KEEP)),
                       static=dict(bytes=100, undefined=0, sha256='3'*64, tg0_bytes=4096,
                                   tg1_bytes=4096, standalone_fixups='STRUCTURE_PASS'))
            row[MACH] = dict(sha256='3'*64, bytes=100)
            self.record['links'][mode] = row
            self.members['m1-evidence/'+mode+'.log'] = '1'*64
            self.members['m1-evidence/'+mode+'.der'] = '2'*64
        self.record['entrylog_requested'] = True
        self.record['links']['entrylog']['entrylog'] = dict(file_sha256='3'*64,
                code_sha256=a.diagnostic.TEXT_SHA, cold_sha256=a.diagnostic.COLD_SHA,
                debug_lock_untouched=True)

    def report(self):
        return a.check(self.record, self.sha, True, self.members.__getitem__)

    def test_missing_entrylog_and_wrong_dispatch(self):
        self.assertEqual(self.report()['status'], 'ALL_REQUESTED_ROWS_RECORDED')
        self.assertEqual(a.check(self.record, self.sha, False, self.members.__getitem__)['status'], 'HOLD')
        del self.record['links']['entrylog']
        self.assertIn('MISSING_OR_EXTRA_LINK_MODE', self.report()['errors'])

    def test_aggregate_never_masks_a_failed_collection(self):
        self.record['links']['collection'].update(status='HOLD', build_rc=2, ld_missing=['_example'])
        report = self.report()
        self.assertEqual(report['modes'], dict(collection='HOLD', standalone='RECORDED', entrylog='RECORDED'))
        self.assertEqual(report['status'], 'HOLD')
        self.assertEqual(report['errors'][0]['ld_missing'], ['_example'])

    def test_all_member_digests(self):
        for name in self.members.copy():
            saved = self.members.pop(name)
            with self.subTest(name=name):
                self.assertEqual(self.report()['status'], 'HOLD')
                self.members[name] = 'bad'
                self.assertEqual(self.report()['status'], 'HOLD')
            self.members[name] = saved

    def test_missing_classic_and_wrong_revision(self):
        self.record['classic_available'] = False
        self.assertIn('LD_CLASSIC_MISSING', self.report()['errors'])
        self.record['revision'] = '0'*40
        self.assertIn('REVISION_MISMATCH', self.report()['errors'])

    def test_cold_prologue_drift_and_device_mismatch(self):
        self.record['links']['entrylog']['entrylog']['debug_lock_untouched'] = False
        self.assertEqual(self.report()['status'], 'HOLD')
        self.record['links']['entrylog']['entrylog']['debug_lock_untouched'] = True
        self.record['links']['standalone']['devices']['initializers'].append('extra')
        self.assertIn('CROSS_MODE_DEVICE_TABLE_DRIFT', self.report()['errors'])


if __name__ == '__main__':
    unittest.main()
