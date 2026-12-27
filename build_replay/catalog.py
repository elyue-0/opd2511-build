"""Audit the frozen Apple links, local XNU sources and pre-CTF input without a rebuild."""
import argparse
from collections import Counter
from contextlib import contextmanager
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
from zipfile import ZipFile

from m1.diagnostic import cold_probe, instrument, verify
from m1.kernel_audit import audit_kernel, require

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT.parent / 'm1-work'
B33 = ROOT.parent / 'b33-xnu-work/b33-49gdmrso'
ORDINARY = '52076903323'
LOGGER = '52109868284'
JOBS = {
    ORDINARY: ('8ae7f35cf5b0754d7cc13f57c0aa614e3c6f4971',
               'f39e31ae2aab3d35724807682c970802f376b0b910ef019b61909f2964a1fa7b'),
    LOGGER: ('1505c6d7519059e1fcf3fd25a30c4c70126d25ef',
             '9a072188370d038a6914c88493dbbc34826fc275dc1995b11194b9d997826967'),
}
PRELINK = '3d5b0fad3bc4d71dcf11f2168d54b026c42d00087351b9bf516b2d68dd20007f'
BASE = '74e15370841047aca4c636a2c10dfea0d96ec698a94c5d9d162458f4c83e7885'
PATCHED = 'c7d86f9e38fd951d039dd35ab57136bcea120d8613c03f341ca746935714d012'
CPU = 'c93480a51ae3ff5e0796a4475564ea7b217f57d68b8129b3fc7fdcb4f6d7ab75'
REPORT = 'm1-evidence/result.json'
MACH = 'mach.development.bcm2837.unstripped'


def jsonsha(record):
    return sha256(json.dumps(record, separators=(',', ':'), sort_keys=True).encode()).hexdigest()


def regular(path):
    require(not path.is_symlink() and path.is_file(), 'expected regular file: ' + str(path))
    return path


def digest(path):
    with regular(path).open('rb') as f:
        return file_digest(f, 'sha256').hexdigest()


@contextmanager
def archive(path, expected):
    # Verify the complete artifact with its separately pinned digest
    # before interpreting any member. Never extract or decrypt a member here.
    with regular(path).open('rb') as f:
        require(file_digest(f, 'sha256').hexdigest() == expected, 'artifact drift: ' + str(path))
        f.seek(0)
        with ZipFile(f) as z:
            yield z


def checked_row(row):
    require(row['status'] == 'PASS' and row['build_rc'] == 0 and
            row['ld_missing'] == row['nm_undefined'] == row['required_missing'] == [],
            'incomplete Apple link')
    audit = row['static']
    require(audit['undefined'] == 0 and audit['tg0_bytes'] == audit['tg1_bytes'] == 4096 and
            row[MACH] == dict(sha256=audit['sha256'], bytes=audit['bytes']),
            'inconsistent Mach-O receipt')


def object_actions(raw):
    # Parallel make occasionally interleaves a progress marker after a warning
    # on the same line. Match the complete action at the end of each line.
    marker = re.compile(rb'(?:^|[ \t])(CC|C\+\+|AS)[ \t]+([^\s/]+\.(?:o|cpo))[ \t]*$')
    actions = [(m[1].decode(), m[2].decode()) for line in raw.splitlines() if (m := marker.search(line))]
    require(len(actions) == len(set(actions)), 'duplicate object action')
    return sorted(actions)


def link_report(z, job, revision):
    require(sha256(z.read('base-inputs')).hexdigest() == BASE, 'unexpected Apple cache inputs')
    record = json.loads(z.read(REPORT))
    modes = {'collection', 'standalone'} | ({'entrylog'} if job == LOGGER else set())
    require(record['revision'] == revision and record['status'] == 'PASS' and
            record['classic_available'] is True and record['boot_demonstrated'] is False and
            record['physical_handoff'] == 'HOLD' and set(record['links']) == modes,
            'wrong Apple receipt')
    actions = {}
    for mode, row in record['links'].items():
        checked_row(row)
        actions[mode] = object_actions(z.read(f'm1-evidence/{mode}.log'))
        for suffix, key in [('log', 'log_sha256'), ('der', 'encrypted_sha256')]:
            with z.open(f'm1-evidence/{mode}.{suffix}') as f:
                require(file_digest(f, 'sha256').hexdigest() == row[key], 'Apple member drift')
    return record, actions


def check_prelink(z, report):
    require(json.loads(z.read(REPORT)) == report, 'prelink provenance')
    with z.open('prelink-input/collection.noctf.der') as f:
        require(file_digest(f, 'sha256').hexdigest() == report['links']['collection']['prelink_encrypted_sha256'],
                'prelink container drift')


def reports(evidence):
    records, actions = {}, {}
    for job, (revision, expected) in JOBS.items():
        with archive(evidence / f'link-{job}.zip', expected) as z:
            records[job], actions[job] = link_report(z, job, revision)
    first, second = records[ORDINARY], records[LOGGER]
    for key in ('config', 'derived', 'armcpu', 'invalidated'):
        require(first[key] == second[key], 'Apple input mismatch: ' + key)
    for mode in ('collection', 'standalone'):
        for field in ('static', MACH, MACH + '.noctf', 'devices'):
            require(first['links'][mode][field] == second['links'][mode][field],
                    'Apple output mismatch: ' + mode + ' ' + field)
    with archive(evidence / f'prelink-{ORDINARY}.zip', PRELINK) as z:
        check_prelink(z, first)
    full = actions[LOGGER]['collection']
    require(full == actions[ORDINARY]['collection'] and len(full) == 1086 and
            set(second['invalidated']) <= {name for _, name in full}, 'unexpected collection compile set')
    require(actions[LOGGER]['standalone'] == actions[ORDINARY]['standalone'] == [] and
            actions[LOGGER]['entrylog'] == [('AS', 'start.o')], 'unexpected Apple relink actions')
    return second, dict(explicit_invalidations=len(second['invalidated']),
                        collection=dict(Counter(kind for kind, _ in full)),
                        collection_actions_sha256=jsonsha(full), standalone=[],
                        entrylog=['AS start.o'])


def inventory(root):
    require(root.is_dir() and not root.is_symlink(), 'missing source directory: ' + str(root))
    files = {}

    def fail(error):
        raise error

    for here, dirs, names in os.walk(root, onerror=fail):
        current = Path(here)
        if current == root and '.git' in dirs:
            dirs.remove('.git')
        require(not any((current / d).is_symlink() for d in dirs), 'redirected source directory')
        for name in names:
            path = current / name
            files[path.relative_to(root).as_posix()] = digest(path)
    return files


def sources(source, b33, report):
    base = json.loads(regular(b33 / 'patched-tree-sha256.json').read_bytes())
    require(jsonsha(base) == PATCHED and len(base) == 6124, 'B33/B42 source inventory drift')
    delta = json.loads(regular(source / 'derived.json').read_bytes())
    require(jsonsha(delta) == report['derived'], 'M1 differential drift')
    expected = base | delta['source_changes']
    actual = inventory(source / 'xnu')
    if actual != expected:
        diff = [k for k in sorted(actual.keys() | expected.keys()) if actual.get(k) != expected.get(k)]
        raise ValueError('XNU source drift: ' + repr(diff[:10]))
    cpu = inventory(source / 'ArmCpu')
    require(jsonsha(cpu) == CPU, 'ArmCpu source drift')
    # The archived source tree remains ordinary. Recreate the opt-in variant
    # only in memory, then match the exact instrumented source from Apple.
    source_bytes = regular(source / 'xnu/osfmk/arm64/start.s').read_bytes()
    derived = report['links']['entrylog']['derivative']
    require(sha256(source_bytes).hexdigest() == derived['source'] and
            sha256(instrument(cold_probe(source_bytes.decode())).encode()).hexdigest() == derived['instrumented'],
            'entry logger source drift')
    return dict(source=str(source), xnu_files=len(actual), xnu_inventory=jsonsha(actual),
                armcpu_files=len(cpu), armcpu_inventory=jsonsha(cpu), derived=jsonsha(delta),
                instrumented_start=derived['instrumented'])


def local_links(work, report):
    result = {}
    for mode, row in report['links'].items():
        job = LOGGER if mode == 'entrylog' else ORDINARY
        path = work / 'kernel' / job / ('mach.opd2511.' + mode)
        require(digest(path) == row['static']['sha256'], 'wrong kernel: ' + str(path))
        audit = audit_kernel(path, require_standalone=mode != 'collection')
        require(audit == row['static'], 'Apple and WSL audit disagree: ' + mode)
        if mode == 'entrylog':
            require(verify(path, audit) == row['entrylog'], 'cold path drift')
        result[mode] = dict(path=str(path), sha256=audit['sha256'], bytes=audit['bytes'],
                            undefined=audit['undefined'], job=job)
    pre = work / 'stock/pair-1weyw4v7' / (MACH + '.noctf')
    expected = report['links']['collection'][MACH + '.noctf']
    require(digest(pre) == expected['sha256'] and pre.stat().st_size == expected['bytes'], 'wrong pre-CTF input')
    result['prelink_input'] = dict(path=str(pre), job=ORDINARY, **expected)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=Path('/mnt/e/OPD2511/evidence'))
    parser.add_argument('--work', type=Path, default=WORK)
    parser.add_argument('--b33', type=Path, default=B33)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--links-only', action='store_true', help='omit the local source inventory')
    args = parser.parse_args()
    report, actions = reports(args.evidence)
    result = dict(status='FROZEN_LINKS_VERIFIED', physical_handoff='HOLD', apple_base_inputs=BASE,
                  revisions={k: v[0] for k, v in JOBS.items()}, links=local_links(args.work, report),
                  source_inventory=None, remote_cache_available=None, boot_demonstrated=False,
                  observed_object_actions=actions)
    if not args.links_only:
        result['source_inventory'] = sources(args.source or args.work / 'check-devices', args.b33, report)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
