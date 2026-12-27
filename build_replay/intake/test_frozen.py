"""Use the original encrypted run as a positive fixture and reject mixed package copies."""
from copy import deepcopy
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from build_replay.catalog import REPORT
from build_replay.recheck import PRE_FILE
from . import files, frozen, verify

ARCHIVE_ENV = 'OPD_ENFORCED_52137415235'
RECEIPTS_ENV = 'OPD_ENFORCED_52137415235_RECEIPTS'


class FirstEnforced(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(os.environ.get(ARCHIVE_ENV, frozen.EVIDENCE))
        if ARCHIVE_ENV not in os.environ and not cls.root.exists():
            raise unittest.SkipTest('frozen encrypted fixture absent, set '+ARCHIVE_ENV+' to require it')
        cls.manifest = cls.root/'artifacts.json'
        cls.metadata = frozen.pinned(cls.manifest, frozen.METADATA)
        cls.paths = frozen.paths(cls.root)
        cls.rows = files.select(cls.metadata, frozen.RUN, frozen.ATTEMPT, frozen.REVISION)

    def test_positive_read_only_replay(self):
        receipts = Path(os.environ[RECEIPTS_ENV]) if RECEIPTS_ENV in os.environ else None
        note = frozen.replay(self.root, receipts)
        self.assertEqual(note['status'], 'ENCRYPTED_PACKAGES_MATCH')
        self.assertEqual(note['saved_intake_sha256'], frozen.INTAKE if receipts else None)
        self.assertEqual(sum(item['bytes'] for item in note['artifacts'].values()), 75933819)
        self.assertFalse(note['decrypted'] or note['plaintext_verified'])
        self.assertEqual(sum(note['xcode_path_counts'].values()), 11)
        self.assertNotIn('/', json.dumps(note))

    def test_wrong_attempt_revision_or_run(self):
        for run, attempt, rev, reason in (
            (frozen.RUN, 2, frozen.REVISION, 'INCOMPLETE_OR_REUSED_ATTEMPT'),
            (frozen.RUN+1, 1, frozen.REVISION, 'ARTIFACT_RUN_MISMATCH'),
            (frozen.RUN, 1, '0'*40, 'ARTIFACT_RUN_MISMATCH'),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, '^'+reason+'$'):
                verify(self.paths, self.manifest, run, attempt, rev, metadata_sha256=frozen.METADATA)

    def test_wrong_package_role(self):
        swapped = dict(self.paths, link=self.paths['prelink'], prelink=self.paths['link'])
        with self.assertRaisesRegex(ValueError, '^WRONG_ZIP_FILENAME$'):
            verify(swapped, self.manifest, frozen.RUN, 1, frozen.REVISION, metadata_sha256=frozen.METADATA)

    def test_absent_or_reused_digest(self):
        for item in ('', self.metadata['artifacts'][0]['digest']):
            altered = deepcopy(self.metadata)
            altered['artifacts'][1]['digest'] = item
            expected = 'INCOMPLETE_OR_REUSED_ATTEMPT' if item else 'ARTIFACT_LENGTH_OR_DIGEST_MISSING'
            with self.subTest(reason=expected), self.assertRaisesRegex(ValueError, '^'+expected+'$'):
                files.select(altered, frozen.RUN, 1, frozen.REVISION)

    def read(self, kind, member):
        with files.package(self.paths[kind], kind, self.rows[kind]) as z:
            return z.read(member)

    def refuse_copy(self, kind, member, replacement, reason):
        # Only a single disposable ZIP is rebuilt. Every other file, member
        # and DER byte stream comes directly from the hash-checked original.
        with TemporaryDirectory() as tmp:
            path = Path(tmp)/self.paths[kind].name
            with files.package(self.paths[kind], kind, self.rows[kind]) as source, ZipFile(path, 'x') as z:
                self.assertIn(member, source.namelist())
                for name in source.namelist():
                    z.writestr(name, replacement if name == member else source.read(name))
            copies = dict(self.paths, **{kind: path})
            with self.assertRaisesRegex(ValueError, '^OUTER_ZIP_(LENGTH|DIGEST)$'):
                verify(copies, self.manifest, frozen.RUN, 1, frozen.REVISION, metadata_sha256=frozen.METADATA)
            # Isolate the inner check with a deliberately self-consistent
            # temporary size and digest. Keep the trusted manifest untouched.
            synthetic = deepcopy(self.metadata)
            row, = (r for r in synthetic['artifacts'] if r['id'] == self.rows[kind]['id'])
            with path.open('rb') as f:
                row.update(size_in_bytes=path.stat().st_size, digest='sha256:'+file_digest(f, 'sha256').hexdigest())
            manifest = Path(tmp)/'test-only.json'
            data = json.dumps(synthetic, sort_keys=True).encode()
            manifest.write_bytes(data)
            with self.assertRaisesRegex(ValueError, '^ARTIFACT_METADATA_CHANGED$'):
                verify(copies, manifest, frozen.RUN, 1, frozen.REVISION, metadata_sha256=frozen.METADATA)
            with self.assertRaisesRegex(ValueError, '^'+reason+'$'):
                verify(copies, manifest, frozen.RUN, 1, frozen.REVISION, metadata_sha256=sha256(data).hexdigest())

    def test_reject_same_size_collection_as_prelink(self):
        original = self.read('link', 'collection.der')
        other = self.read('prelink', PRE_FILE)
        self.assertEqual(len(original), len(other))
        self.assertTrue(original != other)
        self.refuse_copy('prelink', PRE_FILE, original, 'CIPHERTEXT_DIGEST')

    def test_reject_equal_json_values_with_different_bytes(self):
        raw = self.read('prelink', REPORT)
        self.assertTrue(raw == self.read('link', 'result.json'))
        self.assertTrue(files.document(raw) == files.document(raw+b'\n'))
        self.refuse_copy('prelink', REPORT, raw+b'\n', 'CROSS_PACKAGE_RECEIPT_BYTES')

    def test_reject_swapped_link_identities_in_status(self):
        summary = files.document(self.read('status', 'summary.json'))
        links = summary['linked_sha256']
        links['standalone'], links['collection'] = links['collection'], links['standalone']
        self.refuse_copy('status', 'summary.json', json.dumps(summary).encode(), 'STATUS_REPORT_MISMATCH')

    def test_unreviewed_locations_are_not_printed(self):
        report = files.document(self.read('link', 'result.json'))
        report['probes']['path'] = '/unexpected/example'
        with self.assertRaisesRegex(ValueError, '^REVIEW_PATH_LOCALLY$'):
            frozen.locations(report)


if __name__ == '__main__':
    unittest.main()
