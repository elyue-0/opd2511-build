"""Closed-scope controls against the archived host and optical observations."""
from copy import deepcopy
from pathlib import Path
import json
from tempfile import TemporaryDirectory
import unittest

from trial4 import result as r

FOLDER = r.VIDEO.parent
REPORT = r.proof.ROOT/'main/optical/proof.json'


@unittest.skipUnless(REPORT.is_file() and FOLDER.is_dir(), 'local trial receipts required')
class TestReceipt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.host = r.fourth.review(FOLDER)
        cls.video = json.loads(REPORT.read_bytes())
        cls.gpt = r.android.load(FOLDER/'gpt-pair-manual.json')

    def test_support(self):
        self.assertEqual(r.correlate(self.host, self.video), dict(cyan=338, orange=32, yellow=613))
        self.assertEqual(r.originals(FOLDER), 143)

    def test_no_renewal_or_substitution(self):
        for edit in ({'remaining':1}, {'retries':1}, {'physical_authorization':True}, {'trial':3}):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                r.correlate(self.host | edit, self.video)
        for edit in ({'send_okay_count':2}, {'boot_okay_count':0}, {'planned_bytes':26265088},
                     {'reported_max_bytes':26267647}):
            new = self.host | {'manual':self.host['manual'] | edit}
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                r.correlate(new, self.video)

    def test_no_expansion_of_scope(self):
        for field in ('authorization','calibrated_rgb','raw_pc_read','terminal_wait_verified',
                      'arm_init_verified','boot_to_userspace'):
            with self.subTest(field=field), self.assertRaises(ValueError):
                r.correlate(self.host, self.video | {field:True})
        broken = deepcopy(self.video)
        broken['moving_luma']['crc_groups'][4]['raw'] = broken['native']['stable'][1]['raw']
        with self.assertRaises(ValueError):
            r.correlate(self.host, broken)

    def test_gpt_scope(self):
        stamp = self.host['manual']['recorded']
        r.pair(self.gpt, stamp)
        with self.assertRaises(ValueError):
            r.pair(self.gpt, self.host['manual']['attempt_consumed'])
        for edit in ({'changed_pieces':['lba0']}, {'changed_attributes':[0]}, {'endpoints_equal':False},
                     {'slot_suffixes':['_a','_b']}, {'absence_of_intermediate_writes_proven':True}):
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                r.pair(self.gpt | {'pair':self.gpt['pair'] | edit}, stamp)

    def test_missing_or_ambiguous_gpt(self):
        with TemporaryDirectory() as temp:
            d = Path(temp)
            with self.assertRaises(ValueError):
                r.snapshot(d,'after')
            p = d/'after-metadata/gpt/snapshot-x'
            p.mkdir(parents=True)
            for k in (1,2):
                (p/f'audit-v2-{k}.json').touch()
            with self.assertRaises(ValueError):
                r.snapshot(d,'after')
            with self.assertRaises(ValueError):
                r.originals(d)
