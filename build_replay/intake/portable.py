"""Replay the saved job from a checksum-pinned public Git bundle, without an existing repository."""
import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from build_replay.catalog import ROOT, require
from build_replay.source_inputs import offline
from . import files, frozen, provenance

BUNDLE = Path('/mnt/e/OPD2511/evidence/checkpoint-20261228-0022/opd2511-final.bundle')
BUNDLE_BYTES = 1785940
BUNDLE_HASH = '97fe59c89a1a5f895e67f2c29d71c5e9535d7f706141ce42c3694aeaf4e43c39'
HEAD = f'# v2 git bundle\n{frozen.REVISION} refs/heads/codex/opd2511-m1\n\n'.encode('ascii')
REPLAY_HASH = '9cd64677e4cae181846126537667a2095c46330603e6a4c6f529f0e202901ca5'
RECEIPTS = ROOT/'policy_restore/receipts'/str(frozen.RUN)
# Exact path closure for git cat-file <commit>:<workflow>. Hash the
# uncompressed data, independently of pack ordering or compression version.
OBJECTS = (
    ('', 'commit', frozen.REVISION, provenance.COMMIT_HASH),
    ('^{tree}', 'tree', provenance.TREE, 'f8453ca6b143c0258a1b73f9214111faeec7eeb581e68fdb3c9af7d16449a14b'),
    (':.github', 'tree', '0ad60ffad2a5e7d144ceb2b54327ba7c91666b2c',
     'f70c019b611377c324e16590ed07cdbd2aaf4a7074fd40d477e396b2edde6d2d'),
    (':.github/workflows', 'tree', '4d3817556149a6539cbf042fbbcade47fdaddb99',
     '775f3dbe4e1907e169d4285649c6c2e07fb001721fc5b8d026890538a49bcb69'),
    (':'+provenance.WORKFLOW, 'blob', '5f8b4918959e6b36455b1f5b5f7a05e184feb6cc', provenance.WORKFLOW_HASH),
)


def read_pack(path):
    # Bound and authenticate one read before invoking any Git command.
    # Only this complete v2 bundle with one fixed head and no prerequisites
    # is recognized. A later checkpoint requires a separate review.
    with files.ordinary(path, BUNDLE_BYTES) as source:
        raw = source.read(BUNDLE_BYTES+1)
    require(len(raw) == BUNDLE_BYTES and sha256(raw).hexdigest() == BUNDLE_HASH and
            raw.startswith(HEAD+b'PACK'), 'CHECKPOINT_BUNDLE_DRIFT')
    return raw[len(HEAD):]


def init(path):
    path.mkdir()
    offline(path, 'init', '--bare', '--quiet', '--template=', '--object-format=sha1')
    return path


def check_objects(repo):
    actual = offline(repo, 'cat-file', '--batch-check=%(objectname) %(objecttype)', '--batch-all-objects')
    expected = sorted(f'{oid} {kind}' for _, kind, oid, _ in OBJECTS)
    require(sorted(actual.decode('ascii').splitlines()) == expected and
            not offline(repo, 'for-each-ref').strip() and
            not (repo/'objects/info/alternates').exists(), 'WORKFLOW_OBJECT_SET')
    for suffix, kind, oid, digest in OBJECTS:
        resolved = frozen.REVISION+suffix
        require(offline(repo, 'rev-parse', '--verify', resolved).strip() == oid.encode() and
                sha256(offline(repo, 'cat-file', kind, resolved)).hexdigest() == digest,
                'WORKFLOW_OBJECT_IDENTITY')


@contextmanager
def workflow_view(bundle):
    pack = read_pack(bundle)
    with TemporaryDirectory() as scratch:
        root = Path(scratch)
        small = init(root/'workflow')
        with TemporaryDirectory(dir=root) as tmp:
            # The original pack remains bare and is checked as a complete
            # repository. Never check out a file or create a branch or remote.
            full = init(Path(tmp)/'index')
            offline(full, 'index-pack', '--stdin', '--strict', data=pack)
            offline(full, 'fsck', '--strict', '--full', '--no-reflogs', '--no-dangling', frozen.REVISION)
            ids = ''.join(oid+'\n' for _, _, oid, _ in OBJECTS).encode('ascii')
            selected = offline(full, 'pack-objects', '--stdout', '--no-reuse-delta', '--window=0',
                               '--threads=1', data=ids)
        # The full temporary store is gone before the second store is opened.
        # This view is intentionally not a complete clone. Only five objects
        # may be present and all five path resolutions and hashes must match.
        offline(small, 'index-pack', '--stdin', data=selected)
        check_objects(small)
        yield small


def replay(folder, receipts, bundle):
    saved = frozen.pinned(receipts/'replay.json', REPLAY_HASH)
    with workflow_view(bundle) as repo:
        proof = provenance.replay(folder, receipts, repo, expected_replay=saved)
    return dict(proof, bundle_sha256=BUNDLE_HASH, saved_replay_sha256=REPLAY_HASH,
                historical_objects=len(OBJECTS), full_checkpoint_fsck=True,
                scope='OFFLINE_BUNDLE_AND_ENCRYPTED_RECEIPTS')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--bundle', type=Path, default=BUNDLE)
    cli.add_argument('--evidence', type=Path, default=frozen.EVIDENCE)
    cli.add_argument('--receipts', type=Path, default=RECEIPTS)
    args = cli.parse_args()
    try:
        note = replay(args.evidence, args.receipts, args.bundle)
    except Exception as exc:
        reason = str(exc) if type(exc) is ValueError and re.fullmatch('[A-Z0-9_]{1,80}', str(exc)) else type(exc).__name__
        print(json.dumps(dict(status='HOLD', reason=reason, decrypted=False)))
        return 2
    print(json.dumps(note, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
