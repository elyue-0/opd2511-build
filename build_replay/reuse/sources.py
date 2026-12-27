"""Recover a public UniXNU shallow snapshot in temporary storage using only local pinned inputs."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from build_replay.catalog import ROOT, require
from build_replay.source_inputs import board_identity, check_manifest, offline, uni_inputs

LOCK = json.loads((ROOT/'b35/locks.json').read_bytes())
PINS = LOCK['pins'] | json.loads((ROOT/'b36/providers.json').read_bytes())
TRUST_TREE = '778f0b98fa60a3f079d43e5d286a27e47fc41445'


def entries(repo, commit):
    raw = offline(repo, 'ls-tree', '-r', '-t', '-z', commit)
    for entry in filter(None, raw.split(b'\0')):
        meta, rel = entry.decode().split('\t', 1)
        mode, kind, oid = meta.split()
        yield dict(mode=mode, kind=kind, sha=oid, path=rel)


def missing(repo, pin):
    require(offline(repo, 'rev-parse', pin['commit']+'^{tree}').decode().strip() ==
            (pin['tree'] or TRUST_TREE), 'public source tree drift')
    lines = offline(repo, 'rev-list', '--objects', '--missing=print', pin['commit']).splitlines()
    return {row[1:].decode() for row in lines if row.startswith(b'?')}


def bare(path, pin):
    # A new scratch object store. No references or files in either original
    # repository are touched. Only the exact original shallow commit is named.
    path.mkdir()
    offline(path, 'init', '-q', '--bare', '--template=', '--object-format=sha1')
    (path/'shallow').write_text(pin['commit']+'\n')


def validate(repo, pin):
    offline(repo, 'update-ref', '--no-deref', 'HEAD', pin['commit'])
    offline(repo, 'fsck', '--full', '--no-reflogs')
    require(not missing(repo, pin) and offline(repo, 'rev-list', '--count', 'HEAD').strip() == b'1',
            'incomplete restored public Git snapshot')


def reproduce(cache, source, scratch):
    start = perf_counter()
    pin = PINS['unixnu']
    snapshot, _ = uni_inputs(cache, source, pin)
    rows = list(entries(cache, pin['commit']))
    blobs = [row for row in rows if row['kind'] == 'blob']
    absent = missing(cache, pin)
    require(absent <= {row['sha'] for row in blobs}, 'missing commit or tree objects')
    require(all(not any(c in b['path'] for c in '\t\r\n"') for b in blobs), 'unsupported list path')
    total = sum((source/b['path']).stat().st_size for b in blobs)
    checked = perf_counter()
    with TemporaryDirectory(dir=scratch) as tmp:
        repo = Path(tmp)/'objects-only'
        bare(repo, pin)
        paths = ''.join(str(source/row['path'])+'\n' for row in blobs).encode()
        actual = offline(repo, 'hash-object', '-w', '--no-filters', '--stdin-paths', data=paths)
        require(actual.decode().splitlines() == [b['sha'] for b in blobs], 'staged blobs changed')
        # Use the original, authenticated commit and tree bytes. Do not
        # synthesize a replacement commit from a clean-looking checkout.
        trees = {pin['tree']} | {row['sha'] for row in rows if row['kind'] == 'tree'}
        for kind, ids in (('tree', sorted(trees)), ('commit', [pin['commit']])):
            for oid in ids:
                data = offline(cache, 'cat-file', kind, oid)
                actual = offline(repo, 'hash-object', '-w', '-t', kind, '--stdin', data=data).decode().strip()
                require(actual == oid, 'unexpected Git metadata identity')
        validate(repo, pin)
        built = perf_counter()
        packed = offline(repo, 'pack-objects', '--stdout', '--revs', '--threads=1', data=b'HEAD\n')
        finished = perf_counter()
        other = Path(tmp)/'probe'
        bare(other, pin)
        offline(other, 'index-pack', '--stdin', data=packed)
        validate(other, pin)
        require(list(entries(other, 'HEAD')) == rows, 'round-trip Git entries changed')
        loaded = perf_counter()
    return dict(**snapshot, commit=pin['commit'], missing_filtered_objects=len(absent), source_bytes=total,
                pack_bytes=len(packed), pack_sha256=sha256(packed).hexdigest(),
                seconds=dict(verify_replica=round(checked-start, 3), build_and_fsck=round(built-checked, 3),
                             pack=round(finished-built, 3), import_and_fsck=round(loaded-finished, 3)),
                packed_tree_verified=True, pack_saved=False, submodule_payloads_included=False)


def reference(repo, key):
    pin = PINS[key]
    require(not missing(repo, pin), 'partial reference '+key)
    rows = [r for r in entries(repo, pin['commit']) if r['kind'] == 'blob']
    require(not check_manifest(repo, rows), 'tracked mode drift '+key)
    return dict(files=len(rows), bytes=sum((repo/r['path']).stat().st_size for r in rows),
                commit=pin['commit'], state='TRACKED_BLOBS_MATCH')


def survey(workspace, scratch):
    local = workspace/'m1-work'
    xnu = workspace/'b33-xnu-work'
    refs = xnu/'source-cache'
    paths = {k: refs/k for k in ('xnu', 'libdispatch', 'libplatform', 'AvailabilityVersions')}
    paths.update(trustcache=refs/'xnu-trustcache', ArmCpu=local/'ArmCpu', ArmDTPlatform=local/'cpu-lab/ArmDTPlatform')
    results = {k: reference(v, k) for k,v in paths.items()}
    headers = list((paths['trustcache']/'EXTERNAL_HEADERS/TrustCache').glob('*.h'))
    require(len(headers) == 5, 'public header set')
    results['trustcache']['headers_bytes'] = sum(p.stat().st_size for p in headers)
    board = workspace/'upstream-references/canoe-kernel'
    lock = json.loads((workspace/'b33-xnu-bootstrap-v1/data/board-lock.json').read_bytes())
    info = board_identity(board, lock, PINS['board'])
    results['board'] = dict(state='TREE_CONTENT_ONLY', files=info['regular_files'],
                            executable_mode_differences=len(info['local_mode_deltas']),
                            bytes=sum((board/r['path']).stat().st_size for r in lock['files']))
    results['unixnu'] = reproduce(local/'peripherals/cache/UniXNU', xnu/'b33-49gdmrso/UniXNU', scratch)
    results['corecrypto-2023'] = dict(state='METADATA_ONLY_NO_PROVIDER_REUSE',
                                      missing_objects=len(missing(local/'corecrypto-meta', PINS['corecrypto-2023'])))
    results['libpthread'] = dict(state='NO_COMPLETE_REFERENCE_IN_SURVEY')
    return results
