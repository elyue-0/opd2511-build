"""Exercise native source preparation locally. No link or successful guest claim."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from . import derive as d, native


def fixture(rd):
    """Copy only the locked source replica, five public headers and reviewed patch inputs."""
    uni = rd / 'unixnu'
    repo = rd / 'xnu'
    src = uni / '.cache/xnu-work'
    subprocess.run(['/usr/bin/git', 'clone', '--shared', '--no-checkout', '--quiet',
                    d.ROOT.parent / 'b33-xnu-work/source-cache/xnu', repo],
                   env=dict(PATH='/usr/bin:/bin', GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='file',
                            GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull), check=True, timeout=30)
    shutil.copytree(d.BASE, src, symlinks=True, ignore=shutil.ignore_patterns('.git'))
    folder = Path('EXTERNAL_HEADERS/TrustCache')
    shutil.copytree(d.UPSTREAM / '.cache/xnu-work' / folder, src / folder)
    rows = json.loads(d.checked(d.ROOT / 'b35/locks.json', d.LOCK))['patches']
    paths = [rows[i - 1]['path'] for i in d.ORDER]
    for name in paths + ['scripts/build-xnu-4k-baseline.sh', 'scripts/prepare-xnu-source.py']:
        (uni / name).parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(d.UPSTREAM / name, uni / name)
    return src, repo, uni / native.OBJECT_ROOT


class Callbacks(unittest.TestCase):
    def test_disposable_apple_layout(self):
        with tempfile.TemporaryDirectory() as td:
            rd = Path(td).resolve()
            src, apple, obj = fixture(rd)
            obj.mkdir(parents=True)
            with self.assertRaisesRegex(ValueError, 'cold object root'):
                native.prepare(src, apple, obj, report={})
            obj.rmdir()
            alias = rd / 'alias'
            alias.symlink_to(src, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'layout'):
                native.prepare(alias, apple, obj, report={})
            header = src / 'EXTERNAL_HEADERS/TrustCache/API.h'
            moved = rd / 'API.h'
            header.rename(moved)
            with self.assertRaisesRegex(ValueError, 'TrustCache'):
                native.prepare(src, apple, obj, report={})
            moved.rename(header)
            self.assertFalse((rd / 'policy-restore-v1.json').exists())
            report = {'control': True}
            result = native.prepare(src, apple, obj, report=report)
            self.assertEqual(report, dict(control=True, policy_restore=result))
            self.assertEqual(result['stage'], 'SOURCE_PREPARED')
            self.assertEqual(result['source_sha256'], native.AFTER)
            self.assertFalse(obj.exists())
            with self.assertRaisesRegex(ValueError, 'duplicate preparation'):
                native.prepare(src, apple, obj, report=report)
            with self.assertRaisesRegex(ValueError, 'cold object root'):
                native.prepare(src, apple, obj, report={})
            with self.assertRaisesRegex(ValueError, 'missing cold preparation'):
                native.verify(src, obj, report={})
            with self.assertRaises(FileNotFoundError):
                native.verify(src, obj, report=report)
            self.assertEqual(report['policy_restore'], dict(stage='HOLD', status='HOLD'))

    def test_object_format_and_age(self):
        with self.assertRaisesRegex(ValueError, 'arm64e object'):
            native._symbols(bytes(32))
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            earlier = base / 'prior'
            earlier.write_bytes(d.checked(d.ROOT / 'm1/derived.json', d.M1))
            with self.assertRaisesRegex(ValueError, 'unclean object'):
                native._objects(base, [earlier.name], earlier.stat().st_mtime_ns + 1)
            with self.assertRaisesRegex(ValueError, 'invalid object'):
                native._objects(base, [earlier.name], 0)

    def test_unknown_header_set(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError, 'TrustCache header inventory'):
                native._manifest(Path(td), native.BEFORE)


if __name__ == '__main__':
    unittest.main()
