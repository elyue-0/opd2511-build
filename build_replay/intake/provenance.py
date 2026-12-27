"""Cross-check the saved first enforced job against local Git, the encrypted set and both receipts."""
import argparse
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import posixpath
import re
import struct

from build_replay.catalog import ROOT, require
from build_replay.source_inputs import offline
from . import files, frozen, strict_equal

JOB_HASH = 'a50f4695d32b5ef31cc4c45e9393a08a87697e10ac05fb545841756f230625ef'
COMMIT_HASH = '16fd35e1f472e4be30c63242e8eced8eadbcd8a55ab3d156fb149dd474677a34'
TREE = 'be22a6c22307230ec3828ad81fe97933e50b8402'
WORKFLOW = '.github/workflows/opd2511-enforced.yml'
WORKFLOW_HASH = '04c14b46865ce3dc72a008d25c773147eca0d3cc7859e82d75b59a622ed8f042'
JOB = 161218166308
WORKFLOW_ID = 470527352
RECEIPTS = ROOT.parent/'round4/main/enforced'/str(frozen.RUN)


def git_source(repo):
    import yaml

    # No replacement objects, private configuration, lazy fetch or network.
    rev = frozen.REVISION
    raw = offline(repo, 'cat-file', 'commit', rev)
    require(sha256(raw).hexdigest() == COMMIT_HASH and raw.startswith(('tree '+TREE+'\n').encode()),
            'COMMIT_OR_TREE_DRIFT')
    stamp, = re.findall(rb'^committer .* (\d+) [+-]\d{4}$', raw.partition(b'\n\n')[0], re.M)
    committed = datetime.fromtimestamp(int(stamp), timezone.utc)
    source = offline(repo, 'cat-file', 'blob', rev+':'+WORKFLOW)
    require(sha256(source).hexdigest() == WORKFLOW_HASH, 'WORKFLOW_SOURCE_DRIFT')
    # BaseLoader leaves "on" and runner expressions as literal strings.
    return yaml.load(source, Loader=yaml.BaseLoader), committed


def workflow(spec, saved, selected):
    job, run = saved['job'], saved['run']
    require(saved['verified_commit'] == frozen.REVISION and
            job['run_id'] == run['id'] == frozen.RUN and job['id'] == JOB and
            run['workflow_id'] == WORKFLOW_ID and run['run_number'] == 1, 'RUN_IDENTITY')
    root = 'https://api.github.com/repos/elyue-0/opd2511-build/actions/runs/'+str(run['id'])
    require(run['jobs_url'] == root+'/jobs' and run['logs_url'] == root+'/logs', 'RUN_LINKS')
    require(spec['name'] == run['name'] and list(spec['jobs']) == [job['name']] and
            spec['on']['push'] == dict(branches=['codex/opd2511-m1'], paths=[WORKFLOW]), 'WORKFLOW_JOB')
    definition = spec['jobs'][job['name']]
    steps = definition['steps']
    recorded = job['steps']
    expected = ['Set up job', *[step['name'] for step in steps], 'Complete job']
    require([step['name'] for step in recorded] == expected and
            [step['number'] for step in recorded] == list(range(1, len(expected)+1)), 'WORKFLOW_STEPS')
    require(all(item['status'] == 'completed' and item['conclusion'] == 'success'
                for item in (run, job, *recorded)), 'INCOMPLETE_JOB')
    uploads = [step for step in steps if step.get('uses', '').startswith('actions/upload-artifact@')]
    require(len(uploads) == len(files.KINDS), 'UPLOAD_COUNT')
    retention = {}
    for role, step in zip(files.KINDS, uploads, strict=True):
        config = step['with']
        name = config['name'].replace('${{ github.run_id }}', str(frozen.RUN))
        name = name.replace('${{ github.run_attempt }}', str(frozen.ATTEMPT))
        require(name == selected[role]['name'] and config['if-no-files-found'] == 'error', 'UPLOAD_IDENTITY')
        paths = config['path'].splitlines()
        # A single file contributes its basename. For multiple paths the
        # common parent is stripped by the upload action.
        common = posixpath.commonpath([posixpath.dirname(p) for p in paths])
        members = sorted(posixpath.relpath(p, common) for p in paths)
        require(members == sorted(files.LAYOUT[role]), 'WORKFLOW_ZIP_LAYOUT')
        retention[role] = int(config['retention-days'])
    return retention, int(definition['timeout-minutes'])


def zip_evidence(folder, rows):
    times = []
    for role, path in frozen.paths(folder).items():
        with files.package(path, role, rows[role]) as z:
            if role == 'status':
                summary = z.read('summary.json')
                require(sha256(summary).hexdigest() == frozen.SUMMARY, 'SUMMARY_DRIFT')
            for info in z.infolist():
                z.fp.seek(info.header_offset+10)
                clock, day = struct.unpack('<HH', z.fp.read(4))
                local = (1980+(day >> 9), (day >> 5) & 15, day & 31,
                         clock >> 11, (clock >> 5) & 63, (clock & 31)*2)
                require(local == info.date_time, 'ZIP_TIME_DISAGREEMENT')
                times.append(local)
    return summary, times


def chronology(excerpt, committed, timeout, raw, zip_dates, rows, retention):
    # Keep the seventh fractional digit for strict ordering. Compare REST
    # timestamps only at their recorded whole-second precision.
    require(len(excerpt) == 16 and all(re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z .+', line)
                                       for line in excerpt), 'EXCERPT_FORMAT')
    stamps = [line[:28] for line in excerpt]
    require(all(a < b for a, b in zip(stamps, stamps[1:])), 'EXCERPT_ORDER')
    times = [datetime.fromisoformat(stamp) for stamp in stamps]
    require(committed <= times[0] and times[-1]-times[0] < timedelta(minutes=timeout), 'EXCERPT_BOUNDS')
    logs = [line[29:] for line in excerpt]
    require(sum('ENFORCED_SUMMARY ' in line for line in logs) == 1 and
            logs[9] == 'ENFORCED_SUMMARY '+json.dumps(files.document(raw), sort_keys=True), 'LOG_VS_STATUS')
    previous = times[9].replace(microsecond=0)
    dos = previous.replace(second=previous.second & ~1).timetuple()[:6]
    require(len(zip_dates) == sum(map(len, files.LAYOUT.values())) and
            all(t == dos for t in zip_dates), 'ZIP_TIME_BUCKET')
    result = {}
    for i, role in enumerate(files.KINDS):
        row = rows[role]
        name, aid, size = row['name'], row['id'], row['size_in_bytes']
        j = 10+2*i
        require(logs[j] == f'Artifact {name}.zip successfully finalized. Artifact ID {aid}' and
                logs[j+1] == f'Artifact {name} has been successfully uploaded! Final size is {size} bytes. '
                             f'Artifact ID is {aid}', 'UPLOAD_VS_METADATA')
        created = datetime.fromisoformat(row['created_at'])
        require(previous <= created == datetime.fromisoformat(row['updated_at']) ==
                times[j].replace(microsecond=0) == times[j+1].replace(microsecond=0), 'UPLOAD_TIME')
        inferred = datetime.fromisoformat(row['expires_at']) - timedelta(days=retention[role])
        require(previous <= inferred <= created, 'RETENTION_WINDOW')
        result[role] = dict(id=aid, bytes=size, sha256=row['digest'][7:], finalized=stamps[j], uploaded=stamps[j+1])
        previous = created
    return dict(commit_utc=committed.isoformat(), first_excerpt=stamps[0], summary=stamps[9],
                final_excerpt=stamps[-1], zip_dos_wall_clock_matches=len(zip_dates), uploads=result)


def replay(folder, receipts, repo, *, expected_replay=None):
    require(receipts is not None, 'BOTH_SAVED_RECEIPTS_REQUIRED')
    saved = frozen.pinned(folder/'job.json', JOB_HASH)
    metadata = frozen.pinned(folder/'artifacts.json', frozen.METADATA)
    selected = files.select(metadata, frozen.RUN, frozen.ATTEMPT, frozen.REVISION)
    spec, committed = git_source(repo)
    retention, timeout = workflow(spec, saved, selected)
    # All original outer digests, layouts, three CMS products, approval
    # metadata and both local public JSON receipts remain mandatory.
    admission = frozen.replay(folder, receipts)
    require(admission['saved_intake_sha256'] == frozen.INTAKE, 'SAVED_INTAKE_MISSING')
    if expected_replay is not None:
        require(strict_equal(admission, expected_replay), 'SAVED_REPLAY_MISMATCH')
    summary, dates = zip_evidence(folder, selected)
    by_name = {item['name']: item for item in metadata['artifacts']}
    rows = {role: by_name[row['name']] for role, row in selected.items()}
    timeline = chronology(saved['log_excerpt'], committed, timeout, summary, dates, rows, retention)
    return dict(scope='OFFLINE_ENFORCED_PROVENANCE', status='SAVED_OBSERVATIONS_MATCH',
                revision=admission['revision'], run_id=admission['run_id'], job_id=saved['job']['id'],
                workflow_id=saved['run']['workflow_id'], artifact_attempt=admission['attempt'],
                successful_steps=len(saved['job']['steps']), timeline=timeline,
                hashes=dict(job=JOB_HASH, git_commit_bytes=COMMIT_HASH, git_tree_id=TREE,
                            workflow=WORKFLOW_HASH, artifacts=admission['metadata_sha256'],
                            summary=admission['summary_sha256'], report=admission['report_sha256'],
                            saved_intake=admission['saved_intake_sha256']),
                independent_run_attempt_recorded=False, full_job_times_recorded=False,
                independent_workflow_path_recorded=False, remote_attestation=False,
                decrypted=admission['decrypted'], plaintext_verified=admission['plaintext_verified'],
                pid1=admission['pid1'], physical_handoff=admission['physical_handoff'])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--evidence', type=Path, default=frozen.EVIDENCE)
    cli.add_argument('--receipts', type=Path, default=RECEIPTS)
    cli.add_argument('--repository', type=Path, default=ROOT, help='local Git store containing the frozen commit')
    args = cli.parse_args()
    try:
        result = replay(args.evidence, args.receipts, args.repository)
    except Exception as exc:
        reason = str(exc) if type(exc) is ValueError and re.fullmatch('[A-Z0-9_]{1,80}', str(exc)) else type(exc).__name__
        print(json.dumps(dict(status='HOLD', reason=reason, decrypted=False)))
        return 2
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
