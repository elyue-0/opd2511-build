"""Read the frozen checkout, source caches and B33 lock files without network or rebuilds."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile

from build_replay.catalog import B33, BASE, JOBS, LOGGER, ROOT, WORK, digest, regular, require
from build_replay.plan import BASE_DIRS, WORKFLOW, git
from b35.bootstrap import checked_file

CACHE_BLOB = b'100644 blob 0a8206793203a700e2e79c6c34978be8e987c17a\tm1/cache.py\n'
CACHE_SUFFIX = '-1a37395724a0cfb029adf26563477f87972435c2-e80230d6d98546158ae4384779fe55c80a0b9651'
SOURCES = tuple(p.rstrip('/') for p in BASE_DIRS)
ANCHOR = JOBS[LOGGER][0]
HEADERS = {
    'xnu-driverkit-12377.121.6.json': ('xnu', 'iokit/DriverKit', 17,
        'aaa4b34b5405091712b1346da210f3898cf003d6bd11c3308fd112fc7ad438d5'),
    'xnu-driverkit-crypto-12377.121.6.json': ('xnu', 'iokit/DriverKit/crypto', 4,
        '3c7c67911a1d7112b71d34ad0c3fbe61131268feae49d2ec91c99c7b4a7a4d12'),
    'xnu-trustcache-8796.101.5.json': ('trustcache', 'EXTERNAL_HEADERS/TrustCache', 5,
        '0375c8b117891ebdbfb9f9398eadfa201e8f42c24baccc10baa7fc38c38080d6'),
}


def offline(path, *args, data=None):
    # No credentials, alternate object directories, optional index refresh or on-demand fetch.
    env = dict(PATH=os.environ['PATH'], LC_ALL='C', GIT_OPTIONAL_LOCKS='0', GIT_CONFIG_NOSYSTEM='1',
               GIT_CONFIG_GLOBAL=os.devnull, GIT_NO_REPLACE_OBJECTS='1', GIT_NO_LAZY_FETCH='1',
               GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='')
    return subprocess.check_output(['git', *args], cwd=path, env=env, input=data)


def checkout():
    # The v2 key includes a historical cache.py blob. Audit the active handlers separately.
    kernel = (*SOURCES, 'm1', 'peripherals', WORKFLOW)
    require(git('ls-tree', 'HEAD', *kernel) == git('ls-tree', ANCHOR, *kernel),
            'workflow, base, M1 or peripheral trees differ from the diagnostic run')
    entries = git('ls-tree', '-r', 'HEAD', *kernel).decode().splitlines()
    for entry in entries:
        fields, rel = entry.split('\t', 1)
        mode, kind, oid = fields.split()
        path = checked_file(ROOT/rel, ROOT, oid)
        require(kind == 'blob' and mode in ('100644', '100755') and
                bool(path.stat().st_mode & 0o111) == (mode == '100755'), 'checkout mode drift ' + rel)
    return len(entries)


def cache_receipt(raw):
    prefix = git('ls-tree', 'HEAD', *SOURCES) + CACHE_BLOB
    require(raw.startswith(prefix), 'base tree or historical namespace drift')
    key = sha256(raw).hexdigest()
    return dict(key='opd-base-v2-' + key + CACHE_SUFFIX, matches_frozen_key=key == BASE,
                remote_available=None)


def check_manifest(root, rows):
    require(root.is_dir() and not root.is_symlink(), 'wrong staged source root')
    differences = []
    for row in rows:
        name, mode = row['path'], row['mode']
        require(not Path(name).is_absolute() and '..' not in Path(name).parts and
                mode in ('100644', '100755'), 'invalid staged file')
        path = checked_file(root/name, root, row['sha'])
        if 'size' in row:
            require(path.stat().st_size == row['size'], 'source size changed')
        if bool(path.stat().st_mode & 0o111) != (mode == '100755'):
            differences.append(name)
    return differences


def board_identity(root, lock, pin):
    # GitHub source archives can lose executable bits. Rebuild only the *index* in
    # private scratch space, with the pinned mode and independently verified blob of each file.
    rows = lock['files']
    require(all(lock[k] == pin[k] for k in ('commit', 'tree', 'repo')) and
            len({row['path'] for row in rows}) == len(rows) == 153, 'wrong board snapshot')
    differences = check_manifest(root, rows)
    with tempfile.TemporaryDirectory() as t:
        offline(t, 'init', '-q', '--object-format=sha1')
        data = ''.join(f"{r['mode']} {r['sha']}\t{r['path']}\0" for r in rows)
        offline(t, 'update-index', '-z', '--index-info', data=data.encode())
        tree = offline(t, 'write-tree', '--missing-ok').decode().strip()
    require(tree == pin['tree'], 'board metadata does not yield the B35 tree')
    return dict(regular_files=len(rows), tree_with_pinned_modes=tree, local_mode_deltas=differences)


def git_reference(repo, pin):
    tree = offline(repo, 'rev-parse', '--verify', pin['commit']+'^{tree}').decode().strip()
    require(tree == pin['tree'], 'source tree drift: ' + pin['repo'])
    return tree


def uni_inputs(repo, root, pin):
    tree = git_reference(repo, pin)
    entries = offline(repo, 'ls-tree', '-r', '-z', pin['commit']).split(b'\0')
    rows, submodules = [], {}
    for raw in filter(None, entries):
        fields, name = raw.decode().split('\t', 1)
        mode, kind, oid = fields.split()
        if mode == '160000' and kind == 'commit':
            submodules[name] = oid
        else:
            require(kind == 'blob' and mode in ('100644', '100755'), 'unexpected UniXNU entry')
            rows.append(dict(path=name, sha=oid, mode=mode))
    require(len(rows) == 2706 and not check_manifest(root, rows), 'UniXNU tracked source drift')
    return dict(tree=tree, regular_files=len(rows), gitlinks=len(submodules)), submodules


def headers(uni, pins):
    result = {}
    for name, (ref, directory, count, expected) in HEADERS.items():
        manifest = uni/'.cache/sources'/name
        require(digest(manifest) == expected, 'header recovery manifest drift ' + name)
        rows = json.loads(manifest.read_bytes())
        require(len({r['name'] for r in rows}) == len(rows) == count, 'wrong header count')
        base = f"https://raw.githubusercontent.com/{pins[ref]['repo']}/{pins[ref]['commit']}/"
        source = uni/'.cache/xnu-work'
        for row in rows:
            rel = directory + '/' + row['name']
            require(row['download_url'] == base + rel and Path(row['name']).name == row['name'],
                    'restored header provenance')
            checked_file(source/rel, source, row['sha'])
        result[directory] = count
    return result


def patch_order(lock, uni, board, lists):
    lookup = {'unixnu': uni, 'canoe-kernel': board}
    rows = lock['patches']
    require(len(rows) == 185 and [r['index'] for r in rows] == list(range(1, 186)) and
            len(lock['series']) == 4, 'B35 patch plan')
    for row in lock['series'] + rows:
        root = lookup[row['role']]
        f = checked_file(root/row['path'], root, row['sha'])
        if 'size' in row:
            require(f.stat().st_size == row['size'], 'patch size')
    ordered = ''.join(f"{x['index']} {x['role']}:{x['path']} {x['sha']}\n" for x in rows).encode()
    for path in lists:
        require(regular(path).read_bytes() == ordered, 'patch order changed ' + str(path))
    return dict(series=4, count=len(rows), ordered_sha256=sha256(ordered).hexdigest())


def source_inputs(b33=B33, work=WORK, board=ROOT.parent/'upstream-references/canoe-kernel',
                  board_lock=ROOT.parent/'b33-xnu-bootstrap-v1/data/board-lock.json'):
    lock = json.loads((ROOT/'b35/locks.json').read_bytes())
    pins = lock['pins']
    providers = json.loads((ROOT/'b36/providers.json').read_bytes())
    uni = b33/'UniXNU'
    cache = work/'peripherals/cache'
    trees = {k: git_reference(uni/'refer'/k, pins[k])
             for k in ('xnu', 'libplatform', 'libdispatch', 'AvailabilityVersions')}
    upstream, modules = uni_inputs(cache/'UniXNU', uni, pins['unixnu'])
    for k in ('ArmCpu', 'ArmDTPlatform', 'SoftwareAES', 'RamBlock'):
        require(providers[k]['commit'] == modules['drivers/'+k], 'B36 gitlink drift ' + k)
    trees['ArmCpu'] = git_reference(work/'ArmCpu', providers['ArmCpu'])
    trees['RamBlock'] = git_reference(cache/'RamBlock', providers['RamBlock'])
    return dict(unixnu=upstream, git_tree_refs=trees,
                board=board_identity(board, json.loads(regular(board_lock).read_bytes()), pins['board']),
                patch_order=patch_order(lock, uni, board, [b33/'patch-list.txt', work/'check-devices/patch-list.txt']),
                recovered_headers=headers(uni, pins),
                provider_trees_unchecked=sorted(set(providers)-set(trees)))
