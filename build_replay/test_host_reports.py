"""Negative controls for the standard-library-only host report audit."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from . import host_reports as h

ROOT = Path(h.__file__).resolve().parents[1]
DOCS = ROOT/'policy_restore/receipts'/str(h.RUN)


class PublicReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = h.load(DOCS)

    def reject(self, docs, reason):
        with self.assertRaisesRegex(ValueError, '^'+reason+'$'):
            h.check(docs)

    def test_single_file_empty_workdir_without_site_or_git(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            cwd = root/'empty'
            cwd.mkdir()
            audit = root/'check.py'
            shutil.copyfile(h.__file__, audit)
            data = root/'reports'
            data.mkdir()
            for name in h.PINS:
                shutil.copyfile(DOCS/(name+'.json'), data/(name+'.json'))
            args = [sys.executable, '-I', '-B', '-S', audit, '--receipts', '../reports']
            env = dict(HOME=str(cwd), PATH='', LC_ALL='C.UTF-8')
            run = subprocess.run(args, cwd=cwd, env=env, check=True, capture_output=True)
            self.assertEqual(run.stderr, b'')
            note = json.loads(run.stdout)
            self.assertEqual(note['status'], 'STATIC_REPORTS_CONSISTENT')
            self.assertEqual(note['undeclared_kpi'], {'apfs': 176, 'pair': 147})
            self.assertEqual(note['holds'], h.HOLDS)
            for k in ('encrypted_packages_reverified', 'plaintext_reverified', 'code_signature_qualified',
                      'runtime_checked', 'boot_demonstrated', 'user_space_authorized'):
                self.assertIs(note[k], False)
            self.assertNotIn('/', json.dumps(note))
            self.assertEqual(list(cwd.iterdir()), [])
            # Even a semantically harmless formatting change must lose the byte pin.
            with (data/'review.json').open('ab') as f:
                f.write(b'\n')
            run = subprocess.run(args, cwd=cwd, env=env, capture_output=True)
            self.assertEqual(run.returncode, 2)
            self.assertEqual(json.loads(run.stdout)['reason'], 'REPORT_DIGEST')

    def test_unexpected_missing_or_redirected_files(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            for name in h.PINS:
                if name != 'result':
                    shutil.copyfile(DOCS/(name+'.json'), root/(name+'.json'))
            with self.assertRaisesRegex(ValueError, 'REPORT_SET'):
                h.load(root)
            (root/'result.json').symlink_to(DOCS/'result.json')
            with self.assertRaises(OSError):
                h.load(root)
            (root/'other.JSON').write_text('{}')
            with self.assertRaisesRegex(ValueError, 'REPORT_SET'):
                h.load(root)

    def test_build_revision_is_not_the_report_commit(self):
        for name in h.PINS:
            if name == 'kpi-real':
                continue
            with self.subTest(name=name):
                docs = deepcopy(self.docs)
                docs[name]['revision'] = h.SNAPSHOT
                self.reject(docs, 'CLAIM_OR_REVISION_DRIFT')
        docs = deepcopy(self.docs)
        docs['result']['recheck']['revision'] = 'a'*40
        self.reject(docs, 'CLAIM_OR_REVISION_DRIFT')

    def test_nested_or_false_positive_claims(self):
        for path, value in (
            (('result', 'links', 'collection', 'prelink_static', 'boot_demonstrated'), True),
            (('result', 'links', 'standalone', 'policy', 'runtime_checked'), True),
            (('final_image', 'products', 'noctf', 'user_space_authorized'), True),
            (('review', 'signature_validation'), 'PASS'), (('review', 'code_signature_qualified'), 0),
            (('input', 'pid1'), 'PASS'), (('intake', 'attempt'), True),
            (('kpi-real', 'signature_validated'), True), (('replay', 'runtime_trust'), 'TRUSTED'),
            (('measurements', 'physical_handoff'), 'PASS'), (('provenance', 'remote_attestation'), True),
        ):
            with self.subTest(path=path):
                docs = deepcopy(self.docs)
                node = docs
                for part in path[:-1]:
                    node = node[part]
                node[path[-1]] = value
                self.reject(docs, 'CLAIM_OR_REVISION_DRIFT')
        docs = deepcopy(self.docs)
        docs['result']['unreviewed_approval'] = True
        self.reject(docs, 'UNREVIEWED_REPORT_FIELDS')

    def test_mixed_job_artifact_or_status(self):
        docs = deepcopy(self.docs)
        docs['provenance']['hashes']['job'] = '0'*64
        self.reject(docs, 'ORIGIN_CHAIN')
        docs = deepcopy(self.docs)
        docs['intake']['artifacts']['prelink']['id'] = docs['intake']['artifacts']['link']['id']
        self.reject(docs, 'ARTIFACT_CHAIN')
        docs = deepcopy(self.docs)
        docs['result']['links']['collection']['static']['sha256'] = 'b'*64
        self.reject(docs, 'STATUS_DIGEST')

    def test_equal_length_envelopes_cannot_be_substituted(self):
        docs = deepcopy(self.docs)
        items = docs['intake']['products']
        self.assertEqual(items['noctf']['encrypted_bytes'], items['collection']['encrypted_bytes'])
        items['noctf']['encrypted_sha256'] = items['collection']['encrypted_sha256']
        self.reject(docs, 'ENVELOPE_RECEIPT')

    def test_missing_policy_or_wrong_image(self):
        docs = deepcopy(self.docs)
        docs['result']['policy_restore']['objects'] -= 1
        self.reject(docs, 'COLD_OBJECTS')
        docs = deepcopy(self.docs)
        images = docs['final_image']['products']
        images['noctf']['sha256'] = images['standalone']['sha256']
        self.reject(docs, 'PRODUCT_IDENTITY')
        docs = deepcopy(self.docs)
        docs['review']['native_sha256'] = 'b'*64
        self.reject(docs, 'PRELINK_COMPARISON')

    def test_wrong_layout_or_lost_hold(self):
        docs = deepcopy(self.docs)
        m = docs['measurements']['outputs']
        m['apfs'], m['pair'] = m['pair'], m['apfs']
        self.reject(docs, 'FILESET_LAYOUT')
        docs = deepcopy(self.docs)
        docs['review']['holds'].pop()
        self.reject(docs, 'UNSUPPORTED_HOLD_LIST')
        docs = deepcopy(self.docs)
        docs['review']['filesets']['pair']['residual_text']['nonzero'] = 0
        self.reject(docs, 'UNSUPPORTED_HOLD_LIST')

    def test_kpi_is_indirectly_bound_to_apfs(self):
        for key in ('apple', 'stock_sha256', 'native_sha256', 'fileset_sha256', 'revision'):
            with self.subTest(key=key):
                docs = deepcopy(self.docs)
                docs['kpi-real'][key] = h.BUILD if key == 'revision' else docs['measurements']['outputs']['pair']
                self.reject(docs, 'INDIRECT_KPI_ORIGIN')
        docs = deepcopy(self.docs)
        docs['kpi-real']['inputs']['declaration_delta']['new_exact_declarations'] = 1
        self.reject(docs, 'KPI_SCOPE')


if __name__ == '__main__':
    unittest.main()
