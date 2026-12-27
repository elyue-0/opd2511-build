"""Receipt controls need neither GitHub nor Apple archive bytes."""
import copy
from datetime import datetime, timedelta
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from build_replay import receipts as r


class ActionsMetadata(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads(r.MANIFEST.read_bytes())

    def test_attempt_and_repo(self):
        self.assertEqual(len(r.index(self.rows)), 6)
        for mutation in (dict(id=self.rows[1]['id']), dict(name=self.rows[0]['name'][:-1]+'2'),
                         dict(digest='sha256:'+'0'*64), dict(size_in_bytes=0),
                         dict(expires_at=self.rows[0]['created_at'])):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                r.index([self.rows[0] | mutation] + self.rows[1:])
        for key in ('id', 'head_sha', 'repository_id', 'head_repository_id', 'head_branch'):
            changed = copy.deepcopy(self.rows)
            changed[0]['workflow_run'][key] = 'drift'
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.index(changed)
        for rows in (self.rows[:-1], self.rows+self.rows[:1]):
            with self.assertRaises(ValueError):
                r.index(rows)

    def test_expiry_does_not_claim_remote_access(self):
        row = self.rows[0]
        end = datetime.fromisoformat(row['expires_at'])
        self.assertEqual(r.cloud(row, end), 'EXPIRED_BY_SNAPSHOT_OR_CLOCK')
        self.assertIn('UNKNOWN', r.cloud(row, end - timedelta(seconds=1)))
        self.assertIn('EXPIRED', r.cloud(row | {'expired': True}, end - timedelta(seconds=1)))

    def test_supplement_is_used_only_when_absent(self):
        with tempfile.TemporaryDirectory() as td:
            root, second = Path(td), Path(td)/'extra'
            second.mkdir()
            with self.assertRaises(FileNotFoundError):
                r.locations([root, second], 'a.zip')
            fallback = second/'a.zip'
            fallback.touch()
            self.assertEqual(r.locations([root, second], 'a.zip'), fallback)
            (root/'a.zip').symlink_to(fallback)
            with self.assertRaises(ValueError):
                r.locations([root, second], 'a.zip')


class Pairing(unittest.TestCase):
    def test_prelink_checks_both_receipt_and_ciphertext(self):
        data = b'opaque'
        name = 'prelink-input/collection.noctf.der'
        row = dict(prelink_encrypted_sha256=sha256(data).hexdigest())
        report = dict(revision='a', links={'collection': row})
        for other, payload in [(report, data), (report | {'revision': 'b'}, data), (report, data + b'1')]:
            with ZipFile(BytesIO(), 'w') as z:
                z.writestr(r.REPORT, json.dumps(other))
                z.writestr(name, payload)
                r.members(z, [r.REPORT, name])
                if other == report and payload == data:
                    r.check_prelink(z, report)
                else:
                    with self.assertRaises(ValueError):
                        r.check_prelink(z, report)
                z.writestr('extra', b'')
                with self.assertRaises(ValueError):
                    r.members(z, [r.REPORT, name])

    def test_peripheral_receipts_preserve_object_differences(self):
        row = dict(sha256='a', imports=['_required'], exports=['_expected'], bytes=50)
        old = dict(units={'video': row}, target='arm64e')

        def compare(**kwargs):
            right = old | dict(units={'video': row | kwargs})
            return r.compare({r.ORDINARY: old, r.LOGGER: right})

        self.assertEqual(compare(sha256='b'), {'video': ['sha256']})
        for mutation in (dict(imports=[]), dict(exports=[]), dict(bytes=3)):
            with self.assertRaises(ValueError):
                compare(**mutation)


if __name__ == '__main__':
    unittest.main()
