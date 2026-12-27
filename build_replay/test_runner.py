"""Portable tests for the Apple replay boundaries."""
from hashlib import sha1
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from build_replay import runner, source_inputs


class Sources(unittest.TestCase):
    def test_same_tree_different_versions_invalidate(self):
        base = b'tree rows\n'
        with patch.object(source_inputs, 'git', return_value=base):
            a = source_inputs.cache_receipt(base + source_inputs.CACHE_BLOB + b'runner A')
            b = source_inputs.cache_receipt(base + source_inputs.CACHE_BLOB + b'runner B')
            self.assertNotEqual(a['key'], b['key'])
            self.assertIsNone(a['remote_available'])
            self.assertFalse(b['matches_frozen_key'])
            for stale in [b'other' + source_inputs.CACHE_BLOB, base, base + b'new namespace']:
                with self.assertRaises(ValueError):
                    source_inputs.cache_receipt(stale)

    def test_single_path_relocation(self):
        root = Path('/source/uni')
        key = 'UNIXNU_OS_PROFILE'
        local = {key: str(root/runner.PROFILE), 'arch': 'arm64e'}
        apple = local | {key: str(runner.HISTORICAL_ROOT/runner.PROFILE)}
        self.assertEqual(runner.match_configuration(local, apple, root)['entries'], 2)
        for delta in [{key: '/wrong'}, {'arch': 'arm64'}, {'new': '0'}]:
            with self.assertRaises(ValueError):
                runner.match_configuration(local | delta, apple, root)
            with self.assertRaises(ValueError):
                runner.match_configuration(local, apple | delta, root)

    def test_manifest_rejects_drift_preserves_local_modes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root/'sample'
            path.write_bytes(b'file')
            path.chmod(0o600)
            row = dict(path='sample', size=4, mode='100755', sha=sha1(b'blob 4\0file').hexdigest())
            self.assertEqual(source_inputs.check_manifest(root, [row]), ['sample'])
            self.assertFalse(path.stat().st_mode & 0o111)
            for delta in [dict(path='../sample'), dict(mode='120000'), dict(size=7)]:
                with self.assertRaises(ValueError):
                    source_inputs.check_manifest(root, [row | delta])
            path.write_bytes(b'edit')
            with self.assertRaises(RuntimeError):
                source_inputs.check_manifest(root, [row])

    def test_recipe_edits(self):
        edits = runner.validate_recipes()
        self.assertEqual(set(edits), {'b35/bootstrap.py', 'b36/providers-b42.py',
                                      'b39/storage.py', 'b40/native.py'})


class ProbeTests(unittest.TestCase):
    def test_object_target(self):
        expected = [0xfeedfacf, 0x100000c, 0x80000002, 1]
        def header(words):
            return struct.pack('<4I', *words) + bytes(16)
        self.assertEqual(len(runner.validate_pac_object(header(expected))), 64)
        for index in range(4):
            words = expected.copy()
            words[index] = 0
            with self.assertRaises(ValueError):
                runner.validate_pac_object(header(words))
        with self.assertRaises(ValueError):
            runner.validate_pac_object(bytes(20))

    @patch('build_replay.runner.subprocess.run')
    def test_known_failure_is_never_apple_success(self, run):
        run.return_value.returncode = 1
        run.return_value.stderr = (str(runner.PROBE) + ":4:12: error: '__ptrauth' qualifier must "
                                   "take between 1 and 3 arguments\n")
        self.assertFalse(runner.pac_probe(['cc'], Path('.'), apple=False)['accepted'])
        with self.assertRaises(ValueError):
            runner.pac_probe(['cc'], Path('.'), apple=True)
        run.return_value.stderr += 'error: no disk space\n'
        with self.assertRaises(ValueError):
            runner.pac_probe(['cc'], Path('.'), apple=False)

    @patch('build_replay.runner.sys.platform', 'linux')
    def test_live_probe_rejects_linux(self):
        with self.assertRaisesRegex(ValueError, 'Intel macOS'):
            runner.live_apple(Path('.'))


if __name__ == '__main__':
    unittest.main()
