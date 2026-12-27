"""Test metadata and archive boundaries without authorizing or decrypting a kernel."""
from hashlib import sha256
import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
import warnings
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from build_replay.catalog import REPORT
from . import cms, files, paired, publish, verify

RUN = 123
REV = 'a'*40


def metadata(attempt=2):
    source = dict(id=RUN, head_branch='codex/opd2511-m1', head_sha=REV,
                  repository_id=files.REPO_ID, head_repository_id=files.REPO_ID)
    return [dict(id=i+attempt*10, name=f'opd2511-enforced-{kind}-{RUN}-{attempt}',
                 workflow_run=source.copy(), size_in_bytes=i+1, digest='sha256:'+str(i)*64)
            for i, kind in enumerate(files.KINDS)]


class Identities(unittest.TestCase):
    def test_only_requested_attempt(self):
        rows = metadata(1)+metadata(2)
        selected = files.select({'artifacts': rows}, RUN, 2, REV)
        self.assertEqual({r['id'] for r in selected.values()}, {20, 21, 22})
        with self.assertRaises(ValueError):
            files.select(rows[:-1], RUN, 2, REV)

    def test_mixed_builds(self):
        for key, value in (('id', RUN+1), ('head_sha', 'b'*40), ('repository_id', 1),
                           ('head_repository_id', 1), ('head_branch', 'main')):
            rows = metadata()
            rows[1]['workflow_run'][key] = value
            with self.assertRaisesRegex(ValueError, 'RUN_MISMATCH'):
                files.select(rows, RUN, 2, REV)

    def test_identity_collision(self):
        for key in ('id', 'name', 'digest'):
            rows = metadata()
            rows[0][key] = rows[1][key]
            with self.assertRaises(ValueError):
                files.select(rows, RUN, 2, REV)

    def test_metadata_types(self):
        for key, value in (('id', True), ('size_in_bytes', -1), ('digest', 'sha1:'+'a'*40)):
            rows = metadata()
            rows[1][key] = value
            with self.assertRaises(ValueError):
                files.select(rows, RUN, 2, REV)
        for data in (b'{"a":1,"a":1}', b'{"a":{"b":1,"b":2}}', b'{"a":NaN}'):
            with self.assertRaises(ValueError):
                files.document(data)

    def test_summary_must_match(self):
        fields = dict(revision=REV, status='PASS', phase='archive', physical_handoff='HOLD',
                      boot_demonstrated=False, pid1='HOLD', object_cache_used=False,
                      runtime_trust='UNVERIFIED', code_signature_qualified=False)
        links = {m: dict(static=dict(sha256=m)) for m in ('collection', 'standalone')}
        report = dict(fields, links=links)
        summary = dict(fields, linked_sha256={m:m for m in links})
        paired(summary, report, REV)
        for changes in (dict(object_cache_used=0), dict(linked_sha256={}), dict(status='HOLD'),
                        dict(phase='cold bootstrap'), dict(extra='other')):
            with self.assertRaisesRegex(ValueError, 'STATUS_REPORT'):
                paired(summary | changes, report, REV)

    def test_public_certificate(self):
        self.assertEqual(cms.certificate().public_key().key_size, 3072)


class Containers(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root/'one.zip'
        self.record = dict(name='one')

    def update(self):
        raw = self.path.read_bytes()
        self.record.update(size_in_bytes=len(raw), digest='sha256:'+sha256(raw).hexdigest())

    def write(self, names):
        with warnings.catch_warnings(), ZipFile(self.path, 'w', ZIP_DEFLATED) as z:
            warnings.simplefilter('ignore', UserWarning)
            for name in names:
                z.writestr(name, b'{}')
        self.update()

    def read(self):
        with files.package(self.path, 'status', self.record) as z:
            return z.read('summary.json')

    def test_status_layout_and_outer_pins(self):
        self.write(['summary.json'])
        self.assertEqual(self.read(), b'{}')
        for key, value in (('name', 'other'), ('digest', 'sha256:'+'0'*64), ('size_in_bytes', 9)):
            old = self.record[key]
            self.record[key] = value
            with self.assertRaises(ValueError):
                self.read()
            self.record[key] = old

    def test_duplicate_prefix_traversal_and_extra(self):
        for names in (['summary.json', 'summary.json'], ['a/summary.json'], ['../summary.json'],
                      ['summary.json', 'extra'], ['/summary.json'], ['other\\summary.json']):
            self.write(names)
            with self.assertRaises(ValueError):
                self.read()

    def test_reject_symlink_and_nonfile(self):
        for mode in (stat.S_IFLNK, stat.S_IFBLK, stat.S_IFDIR):
            info = ZipInfo('summary.json')
            info.external_attr = (mode | 0o644) << 16
            self.write([info])
            with self.assertRaisesRegex(ValueError, 'ATTRIBUTES'):
                self.read()
        original = self.path.rename(self.root/'alias.zip')
        self.path.symlink_to(original)
        with self.assertRaises(OSError):
            self.read()

    def test_mismatched_local_record(self):
        self.write(['summary.json'])
        raw = self.path.read_bytes()
        for altered in (raw.replace(b'summary', b'different'[:7], 1), b'prefix'+raw, raw+b'junk'):
            self.path.write_bytes(altered)
            self.update()
            with self.assertRaises(ValueError):
                self.read()

    def test_size_bound_before_inflation(self):
        with ZipFile(self.path, 'w', ZIP_DEFLATED) as z:
            z.writestr('summary.json', bytes(files.JSON_LIMIT+1))
        self.update()
        with self.assertRaisesRegex(ValueError, 'ATTRIBUTES'):
            self.read()

    def test_report_publish_only_once(self):
        dest = self.root/'report.json'
        publish(dest, b'first')
        with self.assertRaises(FileExistsError):
            publish(dest, b'second')
        self.assertEqual(dest.read_bytes(), b'first')
        self.assertEqual(list(self.root.iterdir()), [dest])

    def test_receipt_must_be_byte_identical_before_export(self):
        rows, paths = metadata(), {}
        for row, role in zip(rows, files.KINDS, strict=True):
            path = paths[role] = self.root/(row['name']+'.zip')
            with ZipFile(path, 'w', ZIP_DEFLATED) as z:
                for member in files.LAYOUT[role]:
                    z.writestr(member, b'{}\n' if member == REPORT else b'{}')
            row.update(size_in_bytes=path.stat().st_size, digest='sha256:'+sha256(path.read_bytes()).hexdigest())
        meta = self.root/'meta'
        meta.write_text(json.dumps(rows))
        output = self.root/'report'
        with self.assertRaisesRegex(ValueError, 'CROSS_PACKAGE_RECEIPT_BYTES'):
            verify(paths, meta, RUN, 2, REV, report_out=output)
        with self.assertRaisesRegex(ValueError, 'ARTIFACT_METADATA_CHANGED'):
            verify(paths, meta, RUN, 2, REV, report_out=output, metadata_sha256='b'*64)
        self.assertFalse(output.exists())


if __name__ == '__main__':
    unittest.main()
