"""No local kernel or remote job needed for these controls."""
import copy
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from build_replay import catalog as c
from build_replay.plan import selection


class Receipts(unittest.TestCase):
    def test_link_requires_each_field(self):
        item = dict(status='PASS', build_rc=0, ld_missing=[], nm_undefined=[], required_missing=[],
                    static=dict(sha256='a', bytes=1, tg0_bytes=4096, tg1_bytes=4096, undefined=0))
        item[c.MACH] = dict(sha256='a', bytes=1)
        c.checked_row(item)
        for key in ('status', 'build_rc', 'ld_missing', 'nm_undefined', 'required_missing', c.MACH):
            with self.subTest(key=key), self.assertRaises(ValueError):
                c.checked_row(item | {key: ['unexpected']})
        for key in ('tg0_bytes', 'tg1_bytes', 'undefined', 'sha256', 'bytes'):
            altered = copy.deepcopy(item)
            altered['static'][key] = 16384
            with self.assertRaises(ValueError):
                c.checked_row(altered)

    def test_interleaved_progress(self):
        log = b'   CC code.o\n  warning context     C++ IOEventSource.cpo\n  AS start.o\n  LD x\n'
        self.assertEqual(c.object_actions(log), [('AS', 'start.o'), ('C++', 'IOEventSource.cpo'), ('CC', 'code.o')])
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            c.object_actions(log + b'   CC code.o\n')

    def test_file_inventory_and_redirect(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t)
            (p / '.git').mkdir()
            (p / '.git/config').touch()
            (p / 'a').write_bytes(b'verified')
            self.assertEqual(c.inventory(p), {'a': c.digest(p / 'a')})
            (p / 'link').symlink_to(p / 'a')
            with self.assertRaises(ValueError):
                c.inventory(p)
            (p / 'link').unlink()
            (p / 'link').symlink_to(p, target_is_directory=True)
            with self.assertRaises(ValueError):
                c.inventory(p)

    def test_container_drift(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t) / 'receipt.zip'
            with ZipFile(path, 'w') as z:
                z.writestr('doc', 'test')
            sha = c.digest(path)
            with c.archive(path, sha) as z:
                self.assertEqual(z.read('doc'), b'test')
            with path.open('ab') as f:
                f.write(b'ignored by the zip reader')
            with self.assertRaisesRegex(ValueError, 'artifact drift'), c.archive(path, sha):
                self.fail('unexpected entry')


class JobSelection(unittest.TestCase):
    def test_peripheral_only_and_unrelated(self):
        paths = {'peripherals/apple_objects.py'}
        self.assertFalse(selection(paths, paths, True)['collection'])
        self.assertTrue(selection(paths, paths, False)['collection'])
        self.assertTrue(selection(paths | {'README.md'}, paths, True)['collection'])
        self.assertFalse(selection({'entry_board/Bridge.inc'}, set(), True)['apple_job'])

    def test_logger_only_in_final_commit(self):
        paths = {'m1/entry_log/bootstrap.inc'}
        key = 'entrylog_if_classic_and_standalone_pass'
        self.assertTrue(selection(paths, paths, True)[key])
        for row in (selection(paths, {'README.md'}, False), selection(paths, paths, True, dispatch=True)):
            self.assertFalse(row[key])
            self.assertTrue(row['collection'])
            self.assertTrue(row['warnings'])

    def test_base_and_seal(self):
        base = selection({'b35/locks.json'}, set(), True)
        self.assertTrue(base['base_tree_key_changes'])
        self.assertFalse(base['apple_job'])
        self.assertTrue(base['warnings'])
        seal = selection({'m1/cache.py'}, set(), True)
        self.assertFalse(seal['base_tree_key_changes'])
        self.assertTrue(seal['apple_job'])
        self.assertTrue(seal['warnings'])


if __name__ == '__main__':
    unittest.main()
