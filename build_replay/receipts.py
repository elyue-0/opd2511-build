"""Pair the six original GitHub Actions ZIPs without extraction, network access or decryption."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import re

from build_replay.catalog import (JOBS, LOGGER, MACH, ORDINARY, PRELINK, REPORT, ROOT,
                                  archive, check_prelink, digest, link_report, regular, require)

MANIFEST = Path(__file__).with_name('artifacts.json')
KINDS = ('link', 'prelink', 'peripherals')
REPO_ID = 1513029916


def index(rows):
    """Only the two audited attempts, never a fallback to a same-name or latest artifact."""
    entries = {}
    for row in rows:
        run = row['workflow_run']
        job = str(run['id'])
        require(job in JOBS and run['head_sha'] == JOBS[job][0] and
                run['repository_id'] == run['head_repository_id'] == REPO_ID and
                run['head_branch'] == 'codex/opd2511-m1', 'wrong source run')
        key = next(((job, k) for k in KINDS if row['name'] == f'opd2511-{k}-{job}-1'), None)
        require(key and key not in entries and row['size_in_bytes'] > 0 and row['id'] > 0 and
                re.fullmatch('sha256:[a-f0-9]{64}', row['digest']), 'artifact identity or duplicate')
        require(datetime.fromisoformat(row['created_at']) < datetime.fromisoformat(row['expires_at']),
                'invalid retention interval')
        entries[key] = row
    require(len({r['id'] for r in entries.values()}) == len(entries) == len(JOBS)*len(KINDS),
            'missing or reused artifact')
    for job, (_, expected) in JOBS.items():
        require(entries[job, 'link']['digest'] == 'sha256:' + expected, 'wrong link digest')
    require(entries[ORDINARY, 'prelink']['digest'] == 'sha256:' + PRELINK, 'wrong ordinary prelink')
    return entries


def locations(roots, filename):
    paths = [root / filename for root in roots]
    # An invalid object in the first location is never hidden by a good copy.
    for path in paths:
        if path.is_symlink() or path.exists():
            return regular(path)
    raise FileNotFoundError('original ZIP needed: ' + str(paths))


def cloud(row, now):
    if row['expired'] or now >= datetime.fromisoformat(row['expires_at']):
        return 'EXPIRED_BY_SNAPSHOT_OR_CLOCK'
    return 'BEFORE_EXPIRY_AVAILABILITY_UNKNOWN'


def members(z, expected):
    require(sorted(z.namelist()) == sorted(expected), 'extra, duplicate or missing ZIP member')


def board(z):
    report = json.loads(z.read('result.json'))
    pins = ROOT / 'peripherals'
    for rel, key in [('pins.json', 'pins_sha256'), ('Opd2511WifiAbi.h', 'wifi_abi_sha256'),
                     ('wifi.patch', 'wifi_patch_sha256')]:
        require(digest(pins / rel) == report[key], 'frozen peripheral input changed: ' + rel)
    units = set(json.loads((pins / 'pins.json').read_bytes())['units'])
    spec = json.loads((ROOT / 'b42/spec.json').read_bytes())['units']
    require(report['linked'] is False and report['physical_handoff'] == 'HOLD' and
            report['host_abi'] == 'PASS' and report['status'] == 'OBJECTS_PASS' and
            report['target'] == 'arm64e-apple-ios27.0' and report['passed'] == len(units) == 4 and
            set(report['units']) == units, 'wrong peripheral phase or target')
    members(z, ['result.json'] + [Path(k).stem + '.log' for k in units])
    for rel, row in report['units'].items():
        require(row['rc'] == 0 and row['status'] == 'OBJECT_PASS' and row['bytes'] > 0 and
                row['original_blob'] == spec[rel]['sha'] and row['expected'] == spec[rel]['expected'] and
                set(row['expected']) <= set(row['exports']) and
                row['log'] == Path(rel).stem + '.log', 'wrong peripheral object receipt: ' + rel)
        raw = z.read(row['log'])
        require(sha256(raw).hexdigest() == row['log_sha256'] and
                raw.count(b'warning:') == row['warnings'], 'wrong peripheral log: ' + rel)
    return report


def compare(boards):
    left, right = boards[ORDINARY], boards[LOGGER]
    require(left | {'units': None} == right | {'units': None}, 'peripheral recipe drift')
    changes = {}
    for rel, row in left['units'].items():
        other = right['units'][rel]
        diff = {key for key in row.keys() | other.keys() if row.get(key) != other.get(key)}
        require(diff <= {'command_sha256', 'log_sha256', 'sha256'}, 'peripheral ABI/source drift: ' + rel)
        changes[rel] = sorted(diff)
    return changes


def verify(roots, now):
    # The manifest is reviewable repository data, never supplied by an archive.
    entries = index(json.loads(regular(MANIFEST).read_bytes()))
    checked, boards, records = [], {}, {}

    @contextmanager
    def read(job, kind):
        receipt = entries[job, kind]
        path = locations(roots, f'{kind}-{job}.zip')
        require(path.stat().st_size == receipt['size_in_bytes'], 'wrong ZIP length: ' + str(path))
        with archive(path, receipt['digest'][7:]) as z:
            yield z
        checked.append(dict(id=receipt['id'], name=receipt['name'], path=str(path),
                            bytes=receipt['size_in_bytes'], digest=receipt['digest'],
                            expires_at=receipt['expires_at'], remote=cloud(receipt, now)))

    for job, (revision, _) in JOBS.items():
        with read(job, 'link') as z:
            record, _ = link_report(z, job, revision)
            members(z, [REPORT, 'base-inputs', 'm1-evidence/armcpu.log'] +
                    [f'm1-evidence/{m}.{s}' for m in record['links'] for s in ('log', 'der')])
            records[job] = record
        with read(job, 'prelink') as z:
            members(z, [REPORT, 'prelink-input/collection.noctf.der'])
            check_prelink(z, record)
        with read(job, 'peripherals') as z:
            boards[job] = board(z)
    for mode in ('collection', 'standalone'):
        a, b = (records[k]['links'][mode] for k in (ORDINARY, LOGGER))
        for key in ('static', MACH, MACH + '.noctf', 'devices'):
            require(a[key] == b[key], 'ordinary output drift: ' + mode)
    return dict(status='TWO_COMPLETE_ARTIFACT_SETS', as_of=now.isoformat(), artifacts=checked,
                revisions={k: v[0] for k, v in JOBS.items()}, peripheral_receipt_deltas=compare(boards),
                captures_board_object_bytes=False, captures_runner_cache=False,
                remote_cache_available=None, decrypted=False, physical_handoff='HOLD')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=Path('/mnt/e/OPD2511/evidence'))
    parser.add_argument('--supplement', type=Path, default=ROOT.parent / 'round4/a12/runner')
    args = parser.parse_args()
    print(json.dumps(verify([args.evidence, args.supplement], datetime.now(timezone.utc)),
                     indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
