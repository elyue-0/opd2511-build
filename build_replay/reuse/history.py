"""Quantify frozen Apple observations. No current run, service or cache is contacted."""
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from build_replay.catalog import (JOBS, LOGGER, MACH, ORDINARY, PRELINK, REPORT, archive,
                                  checked_row, object_actions, regular, require)
from build_replay.recheck import LOGGER_PRELINK, PRE_FILE
from build_replay.enforced import receipt

PINS = json.loads(Path(__file__).with_name('pins.json').read_bytes())
PROVIDERS = ('ArmCpu', 'ArmDTPlatform', 'corecrypto-plain', 'corecrypto-namespace', 'libpthread')
COLD = ('b42-job-160889990466', 'base-job-160903695685', 'link-job-160913268932')
MIGRATION = 'link-job-160910615284'
WARM = ('link-job-160924533155', 'link-job-160931632037', 'link-job-160953852123')
PAIRS = dict(zip((MIGRATION, COLD[-1], *WARM), ('52040536012', '52042191864', '52045663383',
                                               '52047863141', '52054760086'), strict=True))
LIST = '2e39679b93fd269ab51241bb6c62f40235ec13acab70ee8ef1580aad37bcf450'


def events(root, job):
    path = root/(job+'.log')
    with regular(path).open('rb') as f:
        raw = f.read(1 << 20)
        require(not f.read(1) and sha256(raw).hexdigest() == PINS[path.name], 'historical log changed')
    return [(datetime.fromisoformat(line[:28]), line[29:]) for line in
            raw.decode('utf-8-sig').splitlines() if re.match(r'^\d{4}-.*?Z ', line)]


def unique(rows, prefix):
    match, = (value for _, value in rows if value.startswith(prefix))
    return match[len(prefix):]


def elapsed(rows, start, finish):
    a, = (t for t, s in rows if s.startswith(start))
    b, = (t for t, s in rows if s.startswith(finish))
    require(b > a, 'bad build interval')
    return round((b-a).total_seconds(), 3)


def marker(rows, command, version):
    prefix = 'M1_BASE '+command+' opd-base-'+version+'-'
    key, count, seal = unique(rows, prefix).split()
    require(re.fullmatch('[a-f0-9]{64}', seal), 'bad seal')
    return dict(key='opd-base-'+version+'-'+key, files=int(count), manifest_sha256=seal)


def cold(rows):
    xnu = json.loads(unique(rows, 'B35_RESULT '))
    require(xnu['status'] == 'B35_XNU_BOOTSTRAP_OBJECTS_PASS_LINK_HOLD' and xnu['link_objects'] == 1086
            and xnu['link_missing'] == 0 and xnu['link_sha256'] == LIST, 'unexpected old bootstrap')
    providers = {p['name']: p for _, s in rows if s.startswith('B36_PROVIDER_SYMBOLS ')
                 if (p := json.loads(s.partition(' ')[2]))['name'] in PROVIDERS}
    steps = {}
    for provider in PROVIDERS:
        require(providers[provider]['arch'] == 'arm64e' and unique(rows, 'B36_STEP_EXIT '+provider+' ') == '0',
                'failed historical provider')
        steps[provider] = elapsed(rows, 'B36_STEP_BEGIN '+provider, 'B36_STEP_EXIT '+provider)
    return dict(bootstrap_s=elapsed(rows, 'B35_NATIVE_XNU_BOOTSTRAP_BEGIN', 'B35_BUILD_EXIT '),
                provider_s=steps, provider_subset_s=round(sum(steps.values()), 3),
                provider_sha256={k: v['sha256'] for k, v in providers.items()},
                startup_sha256=xnu['startup']['sha256'], filelist_sha256=xnu['link_sha256'])


def warm(rows, original, crypto):
    require(marker(rows, 'verify', 'v2') == original and
            unique(rows, 'Cache restored from key: ') == original['key'], 'cache provenance drift')
    require(unique(rows, 'M1_LOCAL_PROVIDER rebuild ') == crypto, 'rebuilt provider mismatch')
    start = '##[group]Run actions/cache/restore@'
    return dict(bytes=int(re.search(r'\((\d+) B\)', unique(rows, 'Cache Size: '))[1]),
                restore_s=elapsed(rows, start, 'Cache restored successfully'),
                restored_to_verified_s=elapsed(rows, 'Cache restored successfully', 'M1_BASE verify '),
                restore_through_verify_s=elapsed(rows, start, 'M1_BASE verify '),
                verified_to_crypto_s=elapsed(rows, 'M1_BASE verify ', 'M1_LOCAL_PROVIDER rebuild '))


def transitions(logs, crypto):
    migration = logs[MIGRATION]
    before = marker(migration, 'verify', 'v1')
    after = marker(migration, 'seal', 'v2')
    other = marker(logs[COLD[-1]], 'seal', 'v2')
    require(marker(logs[COLD[1]], 'seal', 'v1') == before and
            marker(migration, 'verify', 'v2') == after and
            marker(logs[COLD[-1]], 'verify', 'v2') == other, 'seal evidence mismatch')
    require(other['key'] == after['key'] and other['manifest_sha256'] != after['manifest_sha256'] and
            any(s.startswith('Failed to save: Unable to reserve cache') for _, s in logs[COLD[-1]]),
            'missing same-key counterexample')
    observed = {job: warm(logs[job], after, crypto) for job in WARM}
    sizes = {r['bytes'] for r in observed.values()}
    v2, = sizes
    v1 = int(re.search(r'\((\d+) B\)', unique(migration, 'Cache Size: '))[1])
    return dict(v1=before, v2=after, alternate_v2_not_saved=other, v1_bytes=v1, v2_bytes=v2,
                size_change_bytes=v2-v1, entry_change=after['files']-before['files'],
                warm=observed, median_warm_s=median(r['restore_through_verify_s'] for r in observed.values()))


def link(job, z, rows):
    record = json.loads(z.read(REPORT))
    result = dict(revision=record['revision'], status=record['status'], source_delta=record['derived'],
                  explicit_invalidations=len(record['invalidated']), links={})
    require('policy_restore' not in record and
            not any(n.endswith(('.o', '.cpo', '.a')) for n in z.namelist()), 'unexpected staged objects')
    for mode in ('collection', 'standalone'):
        row = record['links'][mode]
        log = z.read(f'm1-evidence/{mode}.log')
        require(row['log_sha256'] == sha256(log).hexdigest(), 'link action log mismatch')
        item = result['links'][mode] = dict(actions=len(object_actions(log)), log_sha256=row['log_sha256'],
                                             rc=row['build_rc'], unresolved=row['ld_missing'])
        if rows is not None:
            logged = json.loads(unique(rows, 'M1_RESULT '+mode+' '))
            require(logged == row, 'wrong runner/ZIP pairing '+job)
            item['observed_s'] = int(unique(rows, f'{mode}.log rc {row["build_rc"]} seconds '))
        if row['status'] == 'PASS':
            checked_row(row)
            item.update(sha256=row[MACH]['sha256'], encrypted_sha256=row['encrypted_sha256'])
    return result


def package(job, z, pre, scratch):
    record = json.loads(z.read(REPORT))
    require(pre.read(REPORT) == z.read(REPORT) and record['revision'] == JOBS[job][0], 'prelink did not pair')
    started = perf_counter()
    sizes = {}
    for mode in ('collection', 'standalone', 'noctf'):
        row = record['links']['collection' if mode == 'noctf' else mode]
        if mode == 'noctf':
            source, name, expected, plain = pre, PRE_FILE, row['prelink_encrypted_sha256'], row[MACH+'.noctf']
        else:
            source, name, expected, plain = z, 'm1-evidence/'+mode+'.der', row['encrypted_sha256'], row[MACH]
        # Replay the existing staging gate using only an encrypted historical
        # artifact member. Never create a new envelope or load a certificate.
        with TemporaryDirectory(dir=scratch) as tmp:
            encrypted = Path(tmp)/'check.der'
            with source.open(name) as src, encrypted.open('xb') as out:
                shutil.copyfileobj(src, out, 1 << 20)
            receipt.check_envelope(encrypted, expected, plain)
            try:
                receipt.check_envelope(encrypted, expected, dict(plain, bytes=plain['bytes']+16))
            except ValueError as exc:
                require(str(exc) == 'CMS profile drift', 'unexpected envelope rejection')
            else:
                raise ValueError('wrong receipt length accepted')
        sizes[mode] = dict(claimed_plaintext_bytes=plain['bytes'], claimed_sha256=plain['sha256'],
                           cms_bytes=source.getinfo(name).file_size, encrypted_sha256=expected)
    total = sum(r['cms_bytes'] for r in sizes.values())
    return dict(envelopes=sizes, cms_bytes=total, receipt_bytes=len(z.read(REPORT)),
                zip_copy_and_profile_checks_s=round(perf_counter()-started, 4),
                mismatched_lengths_rejected=len(sizes), authenticated_or_decrypted=False)


def analyze(root, supplemental, scratch):
    logs = {job: events(root, job) for job in (*COLD, MIGRATION, *WARM)}
    require(len(PINS) == len(logs) + 8 and all(PINS['link-'+k+'.zip'] == v[1] for k, v in JOBS.items()),
            'historical input set drift')
    old = {job: cold(logs[job]) for job in COLD}
    crypto, = {row['provider_sha256']['corecrypto-namespace'] for row in old.values()}
    versions = transitions(logs, crypto)
    previous, packages = {}, {}
    references = {run: logs[job] for job, run in PAIRS.items()}
    for filename, pin in sorted(PINS.items()):
        if not filename.endswith('.zip'):
            continue
        job = filename[5:-4]
        with archive(root/filename, pin) as z:
            previous[job] = link(job, z, references.get(job))
            if job in JOBS:
                path = root/f'prelink-{job}.zip'
                if job == LOGGER and not path.exists() and not path.is_symlink():
                    path = supplemental/path.name
                with archive(path, PRELINK if job == ORDINARY else LOGGER_PRELINK) as pre:
                    packages[job] = package(job, z, pre, scratch)
    for role in ('collection', 'standalone', 'noctf'):
        pair = [packages[j]['envelopes'][role] for j in (ORDINARY, LOGGER)]
        require(pair[0]['claimed_sha256'] == pair[1]['claimed_sha256'] and
                pair[0]['encrypted_sha256'] != pair[1]['encrypted_sha256'], 'unexpected package pairing')
    passed = [r['links']['standalone'] for r in previous.values() if r['status'] == 'PASS']
    core_before = previous['52042191864']
    core_after = previous['52045663383']
    require(len(passed) == 7 and len({r['log_sha256'] for r in passed}) == 1 and
            len({r['sha256'] for r in passed}) == 5 and
            core_before['source_delta'] == core_after['source_delta'] and
            core_before['links']['collection']['actions'] == core_after['links']['collection']['actions'] == 118 and
            core_before['links']['standalone']['sha256'] != core_after['links']['standalone']['sha256'],
            'missing action-log or source-delta counterexample')
    return dict(cold=old, median_cold_s=median(r['bootstrap_s'] for r in old.values()), cache=versions,
                old_links=previous, encrypted_sets=packages, standalone_runs=len(passed),
                distinct_standalone_logs=len({r['log_sha256'] for r in passed}),
                distinct_standalone_kernels=len({r['sha256'] for r in passed}), eligible_old_objects=0)
