"""Rehearse a minimal restoration without a checkout or network, using only pinned public inputs."""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from build_replay.catalog import ROOT, digest, regular
from build_replay.source_inputs import offline
from . import frozen, portable as p, provenance
from .test_frozen import ARCHIVE_ENV

BUNDLE_ENV = ARCHIVE_ENV+'_BUNDLE'
MANIFEST = Path(__file__).with_name('runtime.sha256')


class Portable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = Path(os.environ.get(ARCHIVE_ENV, frozen.EVIDENCE))
        cls.bundle = Path(os.environ.get(BUNDLE_ENV, p.BUNDLE))
        if not any(k in os.environ for k in (ARCHIVE_ENV, BUNDLE_ENV)) and not (
                (cls.folder/'job.json').exists() and cls.bundle.exists()):
            raise unittest.SkipTest('local frozen bundle or job absent, set '+BUNDLE_ENV+' to require both')

    def test_changed_or_redirected_bundle(self):
        with TemporaryDirectory() as temp:
            path = Path(temp)/'alternate.bundle'
            raw = regular(self.bundle).read_bytes()
            self.assertEqual(sha256(raw).hexdigest(), p.BUNDLE_HASH)
            for change in (raw[:-1], raw.replace(b'codex/', b'other/', 1), raw[:-1]+bytes([raw[-1] ^ 1])):
                path.write_bytes(change)
                with self.assertRaisesRegex(ValueError, '^CHECKPOINT_BUNDLE_DRIFT$'):
                    p.read_pack(path)
            other = Path(temp)/'indirect'
            other.symlink_to(self.bundle.resolve())
            with self.assertRaises(OSError):
                p.read_pack(other)

    def test_exact_projection_and_cleanup(self):
        with p.workflow_view(self.bundle) as repo:
            self.assertEqual(list(repo.parent.iterdir()), [repo])
            self.assertEqual(offline(repo, 'rev-parse', '--is-bare-repository').strip(), b'true')
            self.assertEqual(len(offline(repo, 'cat-file', '--batch-check', '--batch-all-objects').splitlines()), 5)
            self.assertEqual(provenance.git_source(repo)[0]['name'], 'OPD2511 enforced native links')
            ids = ''.join(oid+'\n' for _, _, oid, _ in p.OBJECTS[:-1]).encode('ascii')
            partial = offline(repo, 'pack-objects', '--stdout', '--window=0', '--threads=1', data=ids)
            missing_blob = p.init(repo.parent/'missing')
            offline(missing_blob, 'index-pack', '--stdin', data=partial)
            with self.assertRaisesRegex(ValueError, '^WORKFLOW_OBJECT_SET$'):
                p.check_objects(missing_blob)
            offline(repo, 'hash-object', '-w', '--stdin', data=b'unrelated public test input')
            with self.assertRaisesRegex(ValueError, '^WORKFLOW_OBJECT_SET$'):
                p.check_objects(repo)
        self.assertFalse(repo.parent.exists())

    def test_changed_public_replay(self):
        with TemporaryDirectory() as temp:
            target = Path(temp)/'replay.json'
            target.write_bytes((p.RECEIPTS/'replay.json').read_bytes()+b'\n')
            with self.assertRaisesRegex(ValueError, '^FROZEN_DOCUMENT_CHANGED$'):
                p.replay(self.folder, target.parent, self.bundle)

    def test_replay_record_bound_to_admission(self):
        saved = frozen.pinned(p.RECEIPTS/'replay.json', p.REPLAY_HASH)
        saved['artifacts']['prelink']['id'] = saved['artifacts']['link']['id']
        with p.workflow_view(self.bundle) as repo, self.assertRaisesRegex(ValueError, '^SAVED_REPLAY_MISMATCH$'):
            provenance.replay(self.folder, p.RECEIPTS, repo, expected_replay=saved)

    def test_isolated_runtime(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            work, runtime, artifacts, scratch = (root/n for n in ('empty', 'runtime', 'evidence', 'temporary'))
            for path in (work, runtime, artifacts, scratch):
                path.mkdir()
            manifest = MANIFEST.read_text().splitlines()
            self.assertEqual(len(manifest), 36)
            for row in manifest:
                expected, name = row.split('  ')
                target = runtime/name
                self.assertTrue(target.resolve() == target and target.is_relative_to(runtime))
                self.assertFalse(target.exists())
                target.parent.mkdir(exist_ok=True, parents=True)
                shutil.copyfile(regular(ROOT/name), target)
                self.assertEqual(digest(target), expected)
            for source in (*frozen.paths(self.folder).values(), self.folder/'artifacts.json', self.folder/'job.json'):
                shutil.copyfile(regular(source), artifacts/source.name)
            bundle = root/'history.bundle'
            shutil.copyfile(regular(self.bundle), bundle)
            self.assertFalse(any(root.rglob('.git')))
            self.assertEqual(list(work.iterdir()), [])
            # -I excludes the calling worktree and user site packages.
            code = ('import sys,runpy;sys.path.insert(0,sys.argv.pop(1));'
                    'runpy.run_module("build_replay.intake.portable",run_name="__main__")')
            env = dict(PATH='/usr/bin:/bin', HOME=str(work), TMPDIR=str(scratch), LC_ALL='C.UTF-8',
                       GIT_ALLOW_PROTOCOL='', GIT_TERMINAL_PROMPT='0')
            args = [sys.executable, '-I', '-B', '-c', code, runtime, '--bundle', bundle, '--evidence', artifacts]
            job = subprocess.run(args, cwd=work, env=env, capture_output=True, check=True)
            note = json.loads(job.stdout)
            self.assertEqual(job.stderr, b'')
            self.assertEqual(note['status'], 'SAVED_OBSERVATIONS_MATCH')
            self.assertEqual(note['saved_replay_sha256'], p.REPLAY_HASH)
            self.assertEqual(note['historical_objects'], 5)
            self.assertTrue(note['full_checkpoint_fsck'])
            self.assertEqual(list(work.iterdir()), [])
            self.assertEqual(list(scratch.iterdir()), [])
            self.assertFalse(any(root.rglob('.git')))


if __name__ == '__main__':
    unittest.main()
