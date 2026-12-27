"""Read-only provenance checks for pinned jobs using the delayed stack entry."""
import argparse
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
from typing import NamedTuple

from build_replay.catalog import ROOT, require
from build_replay.source_inputs import offline
from . import files, frozen, provenance as old, strict_equal, verify

RUN, JOB = 52161155235, 161294168863
REV = '86ad2de0e0c33f1ba6623807ff0bdcbf68f4bf3a'
TREE = 'f9f56e61853f43e3a53ebfea16ab7661550319fb'
COMMIT = '65a137996a6182d2db0cb07c7477286c09ef01cf35b62ee161be2a861ff05017'
YAML = 'f1c6601a8e82eececf7099ca7e4971c591765482bfb8ee0f4b73670a63283225'
JOB_HASH = 'e5a586eb2ba90da91d3051eca7044493c63ba75eae97cb5f6516fa3001e1653e'
META = '0a5d7ea7da110e13ec9ddf3847b36762ffb9d698d7ec97e9de950763b5c3d914'
SUMMARY = 'dc84970a522b466196282bf41bd7efd5445888702234fd83ae3d1062d4137cd1'
REPORT = 'ed7def87a059a3905fcd3b77110e7222fb13d1fbffee2e0fda4a238ad7ca7236'
INTAKE = 'bbc12976c66772d7f6c2e8d893a64ae3337c3ec97c52f3ee0ae70c3180cf2145'
EVIDENCE = frozen.EVIDENCE.parent/f'enforced-{RUN}'
RECEIPTS = ROOT/'policy_restore/receipts'/str(RUN)


class Capture(NamedTuple):
    run: int
    job: int
    number: int
    revision: str
    tree: str
    commit_sha256: str
    workflow_sha256: str
    job_sha256: str
    meta_sha256: str
    summary_sha256: str
    report_sha256: str
    intake_sha256: str
    platform_inputs: bool
    early_members: frozenset[str]


DELAYED = Capture(RUN, JOB, 2, REV, TREE, COMMIT, YAML, JOB_HASH, META, SUMMARY, REPORT, INTAKE, False,
                  frozenset({"collection.der", "standalone.der", "prelink-input/collection.noctf.der"}))


def workflow(repo, saved, *, pin=DELAYED):
    import yaml
    raw = offline(repo, 'cat-file', 'commit', pin.revision)
    require(sha256(raw).hexdigest() == pin.commit_sha256 and raw.startswith(('tree '+pin.tree+'\n').encode()),
            'COLD_COMMIT_DRIFT')
    stamp, = re.findall(rb'^committer .* (\d+) [+-]\d{4}$', raw.partition(b'\n\n')[0], re.M)
    blob = offline(repo, 'cat-file', 'blob', pin.revision+':'+old.WORKFLOW)
    require(sha256(blob).hexdigest() == pin.workflow_sha256, 'COLD_WORKFLOW_DRIFT')
    spec = yaml.load(blob, Loader=yaml.BaseLoader)
    run, job = saved['run'], saved['job']
    require(saved['verified_commit'] == pin.revision and run['id'] == job['run_id'] == pin.run
            and job['id'] == pin.job and run['workflow_id'] == old.WORKFLOW_ID and run['run_number'] == pin.number
            and spec['name'] == run['name'] and list(spec['jobs']) == [job['name']], 'COLD_RUN_IDENTITY')
    steps = spec['jobs'][job['name']]['steps']
    expected = ['Set up job', *[step['name'] for step in steps], 'Complete job']
    require([s['name'] for s in job['steps']] == expected and
            [s['number'] for s in job['steps']] == list(range(1, 8)) and
            all(v['status'] == 'completed' and v['conclusion'] == 'success'
                for v in (run, job, *job['steps'])), 'COLD_JOB_STEPS')
    command = 'python3 -Bu -m build_replay.enforced --apple-build'
    selected = command+' --cold-stacks'+(' --platform-inputs' if pin.platform_inputs else '')
    calls = [line.strip() for line in steps[1]['run'].splitlines() if command in line]
    require(calls == [selected, command] and
            all(s['with']['retention-days'] == '7' for s in steps[2:]), 'COLD_WORKFLOW_PROFILE')
    return datetime.fromtimestamp(int(stamp), timezone.utc)


def member_time(filename, central, date, clock, summary, *, pin=None):
    # The six local headers must agree with the corresponding central records.
    # Each archive has its own fixed set of members in the previous two-second bucket.
    local = (1980+(date >> 9), (date >> 5) & 15, date & 31, clock >> 11, (clock >> 5) & 63, (clock & 31)*2)
    bucket = summary.replace(second=summary.second & ~1, microsecond=0)
    previous = filename.endswith('.der') if pin is None else filename in pin.early_members
    expected = bucket-timedelta(seconds=2 if previous else 0)
    require(central == local == expected.timetuple()[:6], 'COLD_ZIP_TIME')
    return expected.isoformat()


def replay(folder=EVIDENCE, receipts=RECEIPTS, repo=ROOT, *, pin=DELAYED):
    saved = frozen.pinned(folder/'job.json', pin.job_sha256)
    stamp = workflow(repo, saved, pin=pin)
    meta = frozen.pinned(folder/'artifacts.json', pin.meta_sha256)
    archives = {k:folder/f'opd2511-enforced-{k}-{pin.run}-1.zip' for k in files.KINDS}
    result = verify(archives, folder/'artifacts.json', pin.run, 1, pin.revision, metadata_sha256=pin.meta_sha256,
                    cold_stacks=True, platform_inputs=pin.platform_inputs)
    require(result['report_sha256'] == pin.report_sha256 and result['report_written'] is False and
            result['status'] == 'ENCRYPTED_PACKAGES_MATCH' and
            strict_equal(frozen.pinned(receipts/'intake.json', pin.intake_sha256), dict(result, report_written=True)),
            'COLD_INTAKE_DRIFT')
    report = frozen.pinned(receipts/'result.json', pin.report_sha256)
    locations = frozen.locations(report)
    metadata = frozen.snapshot(meta, result['artifacts'])
    logs = saved['log_excerpt']
    dates = [datetime.fromisoformat(line[:28]) for line in logs]
    require(len(logs) == 16 and stamp <= dates[0] < dates[-1] < dates[0]+timedelta(minutes=65)
            and all(a < b for a,b in zip(dates, dates[1:])), 'COLD_TIMELINE')
    times = {}
    for i, role in enumerate(files.KINDS):
        entry = result['artifacts'][role]
        name, aid, size = entry['name'], entry['id'], entry['size_in_bytes']
        j = 10+i*2
        require(logs[j][29:] == f'Artifact {name}.zip successfully finalized. Artifact ID {aid}' and
                logs[j+1][29:] == f'Artifact {name} has been successfully uploaded! Final size is {size} bytes. '
                                  f'Artifact ID is {aid}', 'COLD_LOG_METADATA')
        created = datetime.fromisoformat(metadata[role]['created_at'])
        provision = datetime.fromisoformat(metadata[role]['expires_at'])-timedelta(days=7)
        require(dates[9] <= provision <= created == dates[j].replace(microsecond=0) ==
                dates[j+1].replace(microsecond=0), 'COLD_REST_TIME')
        with files.package(archives[role], role, entry) as z:
            if role == 'status':
                data = z.read('summary.json')
                require(sha256(data).hexdigest() == pin.summary_sha256 and
                        logs[9][29:] == 'ENFORCED_SUMMARY '+json.dumps(files.document(data), sort_keys=True),
                        'COLD_SUMMARY')
            for info in z.infolist():
                z.fp.seek(info.header_offset+10)
                clock, date = struct.unpack('<HH', z.fp.read(4))
                times[role+'/'+info.filename] = member_time(info.filename, info.date_time, date, clock, dates[9], pin=pin)
    return dict(status='SAVED_OBSERVATIONS_MATCH', scope='encrypted receipts and local commit',
                revision=pin.revision, run=pin.run, job=pin.job, commit_sha256=pin.commit_sha256,
                workflow_sha256=pin.workflow_sha256,
                summary_sha256=pin.summary_sha256, report_sha256=pin.report_sha256,
                metadata_sha256=pin.meta_sha256, artifacts=metadata,
                zip_member_times=times, xcode_paths=locations, remote_attestation=False, decrypted=False,
                plaintext_verified=False, pid1='HOLD', physical_handoff='HOLD')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--evidence', type=Path, default=EVIDENCE)
    cli.add_argument('--receipts', type=Path, default=RECEIPTS)
    cli.add_argument('--repository', type=Path, default=ROOT)
    args = cli.parse_args()
    print(json.dumps(replay(args.evidence, args.receipts, args.repository), indent=2, sort_keys=True))
