"""Local failure controls. No current job, source checkout, credentials or Apple tools."""
from datetime import datetime, timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from . import boundary, history, triage

REVISION = '4' * 40
BOTH = dict(collection='c'*64, standalone='a'*64)


def hold(phase, links=None, reason='SEE_CHECK_LOCATION'):
    return dict(triage.HOLD, revision=REVISION, phase=phase, linked_sha256=links or {},
                failure=dict(kind='RuntimeError', reason=reason))


class Triage(unittest.TestCase):
    def test_all_phases_remain_ineligible(self):
        for phase in triage.PHASES:
            with self.subTest(phase=phase):
                modes = triage.PREFIXES.get(phase, (set(),))[0]
                result = triage.classify(hold(phase, {k: BOTH[k] for k in modes}), REVISION)
                self.assertEqual(result['eligible_objects'], 0)
                self.assertEqual(result['eligible_products'], 0)
                self.assertTrue(result['requires_new_cold_build_for_release'])

    def test_no_free_text_in_classification(self):
        sample = hold('provider ArmCpu')
        sample['failure']['check'] = {'file': 'do-not-echo'}
        result = triage.classify(sample, REVISION)
        self.assertIn('BOTH_CPU_BUILDS_WFI', result['next_check'])
        self.assertNotIn('do-not-echo', json.dumps(result))
        sample['failure']['reason'] = 'do-not-echo'
        with self.assertRaises(ValueError):
            triage.classify(sample, REVISION)

    def test_archive_without_both_links_not_an_envelope_result(self):
        with self.assertRaises(ValueError):
            triage.classify(hold('archive', {'collection': 'c'*64}, 'ENVELOPE_FORMAT'), REVISION)
        result = triage.classify(hold('archive', BOTH, 'ENVELOPE_FORMAT'), REVISION)
        self.assertEqual(result['next_check'], 'REPLAY_FROZEN_ENVELOPE_CHECKS')
        self.assertNotEqual(result['next_check'], triage.classify(hold('archive', BOTH), REVISION)['next_check'])

    def test_der_in_link_phase_never_classed_as_complete(self):
        sample = hold('standalone', BOTH)
        self.assertIn('LINK_ENVELOPE', triage.classify(sample, REVISION)['next_check'])
        sample['failure']['reason'] = 'ENVELOPE_FORMAT'
        with self.assertRaises(ValueError):
            triage.classify(sample, REVISION)

    def test_wrong_revision_claims_and_link_order(self):
        base = hold('provider ArmCpu')
        for changes in (dict(revision='8'*40), dict(status='PASS'), dict(object_cache_used=0),
                        dict(phase='provider other'), dict(boot_demonstrated=True),
                        dict(linked_sha256=BOTH), dict(phase='collection', linked_sha256={'collection': 'short'}),
                        dict(phase='standalone', linked_sha256={'standalone': '2'*64})):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                triage.classify(dict(base, **changes), REVISION)

    def test_reject_duplicate_or_redirected_summary(self):
        with TemporaryDirectory() as d:
            path = Path(d)/'summary.json'
            raw = json.dumps(hold('providers'))
            path.write_text(raw)
            self.assertEqual(triage.read(path, REVISION)['phase'], 'providers')
            path.write_text('{"phase": "providers",'+raw[1:])
            with self.assertRaisesRegex(ValueError, 'DUPLICATE_JSON_FIELD'):
                triage.read(path, REVISION)
            other = Path(d)/'other'
            other.symlink_to(path)
            with self.assertRaises(OSError):
                triage.read(other, REVISION)
            path.write_bytes(b' ' * 65537)
            with self.assertRaises(ValueError):
                triage.read(path, REVISION)


class Proofs(unittest.TestCase):
    def test_edited_historical_log(self):
        with TemporaryDirectory() as d:
            path = Path(d)/(history.COLD[0]+'.log')
            path.write_bytes(b'not the pinned log')
            with self.assertRaisesRegex(ValueError, 'historical log changed'):
                history.events(path.parent, history.COLD[0])

    def test_same_key_different_seal(self):
        key = 'M1_BASE verify opd-base-v2-same '
        left = [(None, key+'38565 '+'a'*64)]
        right = [(None, key+'38564 '+'b'*64)]
        first, second = [history.marker(rows, 'verify', 'v2') for rows in (left, right)]
        self.assertEqual(first['key'], second['key'])
        self.assertNotEqual(first, second)
        with self.assertRaises(ValueError):
            history.marker(left+right, 'verify', 'v2')
        with self.assertRaises(ValueError):
            history.marker([(None, key+'38564 bad')], 'verify', 'v2')

    def test_warm_rejects_inconsistent_manifest(self):
        row = [(None, 'M1_BASE verify opd-base-v2-same 38565 '+'a'*64)]
        original = history.marker(row, 'verify', 'v2')
        with self.assertRaisesRegex(ValueError, 'cache provenance'):
            history.warm(row, dict(original, manifest_sha256='b'*64), 'c'*64)

    def test_incomplete_cold_objects(self):
        raw = dict(status='B35_XNU_BOOTSTRAP_OBJECTS_PASS_LINK_HOLD',
                   link_objects=1085, link_missing=0, link_sha256=history.LIST)
        with self.assertRaisesRegex(ValueError, 'old bootstrap'):
            history.cold([(None, 'B35_RESULT '+json.dumps(raw))])

    def test_interval_requires_one_ordered_pair(self):
        a = datetime(2026, 12, 27)
        b = a+timedelta(seconds=2.5)
        self.assertEqual(history.elapsed([(a, 'start'), (b, 'end')], 'start', 'end'), 2.5)
        for times in ([(b, 'start'), (a, 'end')], [(a, 'start')], [(a, 'start'), (a, 'start'), (b, 'end')]):
            with self.assertRaises(ValueError):
                history.elapsed(times, 'start', 'end')

    def test_recipe_drift_requires_new_study(self):
        with TemporaryDirectory() as d, patch.object(boundary, 'ROOT', Path(d)):
            for name in boundary.RECIPE:
                path = Path(d)/name
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(b'changed recipe')
            with self.assertRaisesRegex(ValueError, 'changed build recipe'):
                boundary.baseline()


if __name__ == '__main__':
    unittest.main()
