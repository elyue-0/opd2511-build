"""Read-only evidence check after an Apple job, or offline against three archived jobs."""
import argparse
from contextlib import ExitStack
from hashlib import file_digest
import json
from pathlib import Path
import re

from build_replay.catalog import (JOBS, LOGGER, ORDINARY, PRELINK, REPORT, archive, checked_row,
                                  digest, regular, require)
from m1 import diagnostic, pseudo

FAILED = '52040536012'
CASES = JOBS | {FAILED: ('881d09b2777ce9ecca28efdeabea80d3eadd4623',
                       '13927b0a876873c65d43ce63626f15cd3207545242f04f185ae2afd957dcea82')}
LOGGER_PRELINK = 'c7e217b3565d01bfc0e5093b809d51378acf248d37f41247cb716818db0e2681'
PRE_FILE = 'prelink-input/collection.noctf.der'
ERRORS = (KeyError, ValueError, OSError, TypeError)


def expected_links(record, revision, entrylog):
    require(re.fullmatch('[0-9a-f]{40}', revision) and record['revision'] == revision,
            'REVISION_MISMATCH')
    require(record['boot_demonstrated'] is False and record['physical_handoff'] == 'HOLD',
            'WRONG_EVIDENCE_SCOPE')
    require(record['classic_available'] is True, 'LD_CLASSIC_MISSING')
    require(record.get('entrylog_requested', False) is entrylog, 'WRONG_ENTRYLOG_SELECTION')
    expected = ('collection', 'standalone', 'entrylog') if entrylog else ('collection', 'standalone')
    require(set(record['links']) == set(expected), 'MISSING_OR_EXTRA_LINK_MODE')
    return expected


def validate_mode(mode, row, member):
    require(member('m1-evidence/' + mode + '.log') == row['log_sha256'], 'LOG_MISMATCH')
    require(row['status'] == 'PASS' and row['build_rc'] == 0, 'LINK_FAILED')
    checked_row(row)
    require(member('m1-evidence/' + mode + '.der') == row['encrypted_sha256'], 'MISSING_OR_WRONG_PACKAGE')
    if mode == 'collection':
        require(member(PRE_FILE) == row['prelink_encrypted_sha256'], 'PRELINK_MISMATCH')
    else:
        require(row['static']['standalone_fixups'] == 'STRUCTURE_PASS', 'STANDALONE_FIXUP_HOLD')
    if mode == 'entrylog':
        info = row['entrylog']
        require(info['file_sha256'] == row['static']['sha256'] and info['code_sha256'] == diagnostic.TEXT_SHA
                and info['cold_sha256'] == diagnostic.COLD_SHA and info['debug_lock_untouched'] is True,
                'LOGGER_AUDIT_DRIFT')
    board = row['devices']
    require(board['deferred'] == sorted(pseudo.DEFER) and pseudo.KEEP <= set(board['initializers']) and
            not set(board['deferred']).intersection(board['initializers']), 'DEVICE_TABLE_DRIFT')


def check(record, revision, entrylog, member):
    result = dict(status='HOLD', physical_handoff='HOLD', request_entrylog=entrylog,
                  revision=revision, modes={}, errors=[])
    try:
        modes = expected_links(record, revision, entrylog)
    except ERRORS as exc:
        result['errors'].append(str(exc))
        return result
    for mode in modes:
        row = record['links'][mode]
        try:
            require(isinstance(row, dict), 'MALFORMED_ROW')
            validate_mode(mode, row, member)
            result['modes'][mode] = 'RECORDED'
        except ERRORS as exc:
            result['modes'][mode] = 'HOLD'
            issue = dict(mode=mode, reason=str(exc))
            if isinstance(row, dict) and str(exc) == 'LINK_FAILED':
                issue.update(build_rc=row.get('build_rc'), ld_missing=row.get('ld_missing', []))
            result['errors'].append(issue)
    if record.get('status') != 'PASS':
        result['errors'].append('AGGREGATE_HOLD')
    if not result['errors']:
        tables = [record['links'][k]['devices'] for k in modes]
        if all(table == tables[0] for table in tables):
            result['status'] = 'ALL_REQUESTED_ROWS_RECORDED'
        else:
            result['errors'].append('CROSS_MODE_DEVICE_TABLE_DRIFT')
    return result


def historical(job, evidence, supplement):
    revision, expected = CASES[job]
    with ExitStack() as stack:
        link = stack.enter_context(archive(evidence/f'link-{job}.zip', expected))
        report = json.loads(link.read(REPORT))
        pre = None
        if job != FAILED:
            path = evidence/f'prelink-{job}.zip'
            if not path.exists() and not path.is_symlink():
                path = supplement/path.name
            pre = stack.enter_context(archive(path, PRELINK if job == ORDINARY else LOGGER_PRELINK))
            require(json.loads(pre.read(REPORT)) == report, 'prelink run mismatch')

        def member(name):
            source = pre if name == PRE_FILE else link
            require(source is not None and source.namelist().count(name) == 1, 'MISSING_OR_DUPLICATE_MEMBER')
            with source.open(name) as f:
                return file_digest(f, 'sha256').hexdigest()

        return check(report, revision, job == LOGGER, member)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--historical', choices=CASES)
    mode.add_argument('--runner-temp', type=Path, help='the current job before archive upload')
    p.add_argument('--revision')
    p.add_argument('--entrylog', choices=('true', 'false'))
    p.add_argument('--evidence', type=Path, default=Path('/mnt/e/OPD2511/evidence'))
    p.add_argument('--supplement', type=Path, default=Path(__file__).resolve().parents[2]/'round4/a12/runner')
    args = p.parse_args()
    if args.historical:
        if args.revision is not None or args.entrylog is not None:
            p.error('historical run inputs are pinned')
        result = historical(args.historical, args.evidence, args.supplement)
    else:
        if args.revision is None or args.entrylog is None:
            p.error('provide the requested --revision and --entrylog independently of the report')
        root = args.runner_temp
        require(all(not (root/name).is_symlink() for name in ('m1-evidence', 'prelink-input')),
                'redirected evidence directory')
        record = json.loads(regular(root/REPORT).read_bytes())
        result = check(record, args.revision, args.entrylog == 'true', lambda name: digest(root/name))
    print(json.dumps(result, indent=2, sort_keys=True))
    if result['status'] == 'HOLD':
        raise SystemExit(2)


if __name__ == '__main__':
    main()
