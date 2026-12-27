"""Positive and mixed-source tests using the pinned, public 52137415235 fixture."""
from copy import deepcopy
from datetime import timedelta
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from build_replay.catalog import ROOT
from . import files, frozen, provenance as p
from .test_frozen import ARCHIVE_ENV, RECEIPTS_ENV

REPO_ENV = ARCHIVE_ENV+'_REPOSITORY'


class Provenance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = Path(os.environ.get(ARCHIVE_ENV, frozen.EVIDENCE))
        cls.receipts = Path(os.environ.get(RECEIPTS_ENV, p.RECEIPTS))
        cls.repo = Path(os.environ.get(REPO_ENV, ROOT))
        if not any(k in os.environ for k in (ARCHIVE_ENV, RECEIPTS_ENV, REPO_ENV)) and not (
                (cls.folder/'job.json').exists() and cls.receipts.exists()):
            raise unittest.SkipTest('local provenance fixture absent, set '+ARCHIVE_ENV+' to require it')
        cls.job = frozen.pinned(cls.folder/'job.json', p.JOB_HASH)
        meta = frozen.pinned(cls.folder/'artifacts.json', frozen.METADATA)
        cls.selected = files.select(meta, frozen.RUN, frozen.ATTEMPT, frozen.REVISION)
        cls.spec, cls.committed = p.git_source(cls.repo)
        cls.retention, cls.timeout = p.workflow(cls.spec, cls.job, cls.selected)
        cls.summary, cls.dates = p.zip_evidence(cls.folder, cls.selected)
        by_name = {row['name']: row for row in meta['artifacts']}
        cls.rows = {role: by_name[row['name']] for role, row in cls.selected.items()}

    def reject_time(self, reason, **changes):
        args = dict(excerpt=self.job['log_excerpt'], committed=self.committed, timeout=self.timeout,
                    raw=self.summary, zip_dates=self.dates, rows=self.rows, retention=self.retention)
        with self.assertRaisesRegex(ValueError, '^'+reason+'$'):
            p.chronology(**dict(args, **changes))

    def test_real_provenance(self):
        report = p.replay(self.folder, self.receipts, self.repo)
        self.assertEqual(report['status'], 'SAVED_OBSERVATIONS_MATCH')
        self.assertEqual(report['successful_steps'], 7)
        self.assertEqual(report['timeline']['zip_dos_wall_clock_matches'], 6)
        self.assertEqual(list(report['timeline']['uploads']), list(files.KINDS))
        self.assertEqual(report['hashes']['saved_intake'], frozen.INTAKE)
        self.assertFalse(report['decrypted'] or report['remote_attestation'] or report['full_job_times_recorded'])
        self.assertNotIn('/', json.dumps(report))

    def test_edited_job_is_rejected_before_other_inputs(self):
        with TemporaryDirectory() as d:
            path = Path(d)/'job.json'
            path.write_bytes((self.folder/'job.json').read_bytes()+b'\n')
            with self.assertRaisesRegex(ValueError, '^FROZEN_DOCUMENT_CHANGED$'):
                p.replay(path.parent, self.receipts, self.repo)

    def test_both_local_receipts_required(self):
        with self.assertRaisesRegex(ValueError, '^BOTH_SAVED_RECEIPTS_REQUIRED$'):
            p.replay(self.folder, None, self.repo)
        with TemporaryDirectory() as d:
            # Swap the two real public receipts in disposable copies only.
            for name, other in (('intake', 'result'), ('result', 'intake')):
                (Path(d)/(name+'.json')).write_bytes((self.receipts/(other+'.json')).read_bytes())
            with self.assertRaisesRegex(ValueError, '^FROZEN_DOCUMENT_CHANGED$'):
                p.replay(self.folder, Path(d), self.repo)

    def test_run_number_is_not_an_attempt_source(self):
        other = deepcopy(self.spec)
        config = other['jobs']['enforced']['steps'][-1]['with']
        config['name'] = config['name'].replace('github.run_attempt', 'github.run_number')
        with self.assertRaisesRegex(ValueError, '^UPLOAD_IDENTITY$'):
            p.workflow(other, self.job, self.selected)

    def test_foreign_commit_job_and_workflow(self):
        for target, key, value in (('', 'verified_commit', '3'*40), ('job', 'run_id', frozen.RUN+1),
                                   ('run', 'workflow_id', p.WORKFLOW_ID+1), ('job', 'id', p.JOB+1)):
            with self.subTest(key=key):
                other = deepcopy(self.job)
                (other[target] if target else other)[key] = value
                with self.assertRaisesRegex(ValueError, '^RUN_IDENTITY$'):
                    p.workflow(self.spec, other, self.selected)

    def test_failed_or_reordered_steps(self):
        other = deepcopy(self.job)
        other['job']['steps'][4]['conclusion'] = 'failure'
        with self.assertRaisesRegex(ValueError, '^INCOMPLETE_JOB$'):
            p.workflow(self.spec, other, self.selected)
        steps = other['job']['steps']
        steps[4], steps[5] = steps[5], steps[4]
        with self.assertRaisesRegex(ValueError, '^WORKFLOW_STEPS$'):
            p.workflow(self.spec, other, self.selected)

    def test_workflow_disagrees_with_artifact_members(self):
        other = deepcopy(self.spec)
        config = other['jobs']['enforced']['steps'][-1]['with']
        config['path'] = config['path'].replace('collection.noctf.der', 'collection.der')
        with self.assertRaisesRegex(ValueError, '^WORKFLOW_ZIP_LAYOUT$'):
            p.workflow(other, self.job, self.selected)
        config['name'] += '-other'
        with self.assertRaisesRegex(ValueError, '^UPLOAD_IDENTITY$'):
            p.workflow(other, self.job, self.selected)

    def test_logged_hash_disagrees_with_status(self):
        excerpt = self.job['log_excerpt'].copy()
        links = files.document(self.summary)['linked_sha256']
        excerpt[9] = excerpt[9].replace(links['collection'], links['standalone'])
        self.reject_time('LOG_VS_STATUS', excerpt=excerpt)

    def test_finalized_or_uploaded_identity_from_another_artifact(self):
        for key in ('id', 'size_in_bytes', 'name'):
            with self.subTest(key=key):
                rows = deepcopy(self.rows)
                rows['link'][key] = rows['prelink'][key]
                self.reject_time('UPLOAD_VS_METADATA', rows=rows)
        excerpt = self.job['log_excerpt'].copy()
        excerpt[-1] = excerpt[-1].replace(str(self.rows['prelink']['id']), str(self.rows['link']['id']))
        self.reject_time('UPLOAD_VS_METADATA', excerpt=excerpt)

    def test_excerpt_order_commit_and_timeout(self):
        excerpt = self.job['log_excerpt'].copy()
        excerpt[-1] = excerpt[-2][:28]+excerpt[-1][28:]
        self.reject_time('EXCERPT_ORDER', excerpt=excerpt)
        self.reject_time('EXCERPT_BOUNDS', committed=self.committed+timedelta(hours=1))
        self.reject_time('EXCERPT_BOUNDS', timeout=1)
        self.reject_time('EXCERPT_FORMAT', excerpt=excerpt[:-1])

    def test_swapped_upload_or_retention_clock(self):
        rows = deepcopy(self.rows)
        rows['link']['created_at'] = rows['prelink']['created_at']
        self.reject_time('UPLOAD_TIME', rows=rows)
        rows = deepcopy(self.rows)
        rows['status']['expires_at'] = rows['prelink']['expires_at']
        self.reject_time('RETENTION_WINDOW', rows=rows)
        self.reject_time('RETENTION_WINDOW', retention=dict(self.retention, link=6))

    def test_missing_member_or_wrong_dos_time(self):
        self.reject_time('ZIP_TIME_BUCKET', zip_dates=self.dates[:-1])
        wrong = self.dates.copy()
        wrong[-1] = (*wrong[-1][:-1], wrong[-1][-1]+2)
        self.reject_time('ZIP_TIME_BUCKET', zip_dates=wrong)


if __name__ == '__main__':
    unittest.main()
