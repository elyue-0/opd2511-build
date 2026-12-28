"""Cold compiler stage, followed by isolated provider builds and two audited links."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

from build_replay import pac, runner as host
from build_replay.catalog import MACH, PATCHED, ROOT, digest, jsonsha, require
from build_replay.source_inputs import HEADERS
from . import platform_inputs as board
from . import (CONFIG, DERIVED, OBJ, REFERENCES, b35, check_patch_list, checkout, cold_log, configuration,
               devices, diagnostics, link, policy_module, policy_step, providers, receipt, stacks)

GIT = dict(GIT_TERMINAL_PROMPT='0', GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
           GIT_NO_REPLACE_OBJECTS='1', GIT_NO_LAZY_FETCH='1')
TRUST_TREE = '778f0b98fa60a3f079d43e5d286a27e47fc41445'


def reserve(temp):
    require(temp.is_absolute() and temp.is_dir() and not temp.is_symlink(), 'need RUNNER_TEMP directory')
    work = temp.resolve() / 'opd2511-enforced'
    require(not work.is_relative_to(ROOT) and not any(c.isspace() for c in str(work)), 'unsafe build path')
    work.mkdir(mode=0o700)
    return work


def native_headers(uni):
    # B35 emits compact dictionaries. B33 serializes the same rows sorted
    # and indented. Check the native encoding and the locked B33 data.
    counts = {}
    source = uni / '.cache/xnu-work'
    for filename, (_, folder, count, expected) in HEADERS.items():
        manifest = uni / '.cache/sources' / filename
        raw = b35.checked_file(manifest, uni).read_bytes()
        rows = json.loads(raw)
        normalized = (json.dumps(rows, sort_keys=True, indent=2) + '\n').encode()
        require(raw == json.dumps(rows).encode() and sha256(normalized).hexdigest() == expected and
                len(rows) == count, 'public header manifest drift')
        for row in rows:
            b35.checked_file(source / folder / row['name'], source, row['sha'])
        counts[folder] = count
    return counts


def prepare(rd, refs, native, report):
    """Shared by the Apple build and the isolated WSL source-only test."""
    uni, board = refs['unixnu'], refs['board']
    require(uni == rd / 'unixnu' and not os.path.lexists(uni / 'build'), 'cold workspace required')
    require(b35.git(refs['trustcache'], 'rev-parse', 'HEAD^{tree}', capture=True).strip() == TRUST_TREE,
            'TrustCache header tree changed')
    cfg = configuration(uni, board)
    (uni / 'refer').mkdir(exist_ok=True)
    (uni / '.cache').mkdir()
    for key in REFERENCES:
        b35.git(uni, 'clone', '--shared', '--quiet', refs[key], uni / 'refer' / key)
    source = uni / '.cache/xnu-work'
    b35.git(uni, 'clone', '--shared', '--quiet', refs['xnu'], source)
    require(b35.patch_all({'unixnu': uni, 'canoe-kernel': board}, source, rd) == PATCHED, 'patch chain drift')
    b35.restore_headers(uni, source, refs)
    report['headers'] = native_headers(uni)
    changes = link.derive(uni, board, source)
    expected = json.loads((ROOT/'m1/derived.json').read_bytes())
    require(jsonsha(expected) == DERIVED and changes == expected['source_changes'], 'M1 derivation drift')
    policy_step(native, source, uni / OBJ, report, upstream=refs['xnu'])
    report.update(config_sha256=CONFIG, patched_sha256=PATCHED, patch_list_sha256=digest(rd/'patch-list.txt'))
    (uni / 'build/generated').mkdir(parents=True)
    env = {k: os.environ[k] for k in ('PATH', 'HOME', 'TMPDIR', 'DEVELOPER_DIR') if k in os.environ}
    env.update(cfg, **GIT, LC_ALL='C', JOBS='3', ZERO_AR_DATE='1', GIT_ALLOW_PROTOCOL='file',
               UNIXNU_PATCH_LIST=str(rd/'patch-list.txt'), UNIXNU_GENERATED_DIR=str(uni/'build/generated'))
    check_patch_list(rd, env)
    return changes, env


def bootstrap(rd, env, native, report):
    uni = rd / 'unixnu'
    obj = uni / OBJ
    log = rd / 'bootstrap.log'
    check_patch_list(rd, env)
    require(not os.path.lexists(obj), 'unexpected prebuilt objects')
    rc, raw = link.run(['/bin/bash', uni/'scripts/build-xnu-4k-baseline.sh'], uni,
                       dict(env, XNU_BOOTSTRAP='1'), log)
    record = report['bootstrap'] = b35.evidence(uni, rc, raw)
    expected = native.generated(obj)
    native.link_inputs(obj, expected)
    report['cold'] = cold_log(log.read_bytes(), record, expected)
    check_patch_list(rd, env)


def links(work, rd, env, native, report, *, cold_stacks=False, platform_inputs=False, optical=False):
    uni = rd / 'unixnu'
    obj = uni / OBJ
    logs = work / 'm1-evidence'
    logs.mkdir()
    cold_audit = stacks.linked
    if optical:
        from .optical_link import linked as cold_audit
    report['links'] = {}
    for mode in receipt.MODES:
        report['phase'] = mode
        check_patch_list(rd, env)
        providers.verify(uni, report)
        row = report['links'][mode] = dict(status='HOLD')
        link.attempt(uni, obj, env, logs, mode, row)
        require(row['status'] == 'PASS', mode + ' failed')
        row['devices'] = devices(obj)
        row['policy'] = receipt.binary_policy(obj / MACH, native)
        receipt.verify_mode(mode, row)
        if cold_stacks:
            row['cold_start'] = cold_audit(obj / MACH, row['static']['sha256'], platform_inputs=platform_inputs)
        if mode == 'collection':
            pre = obj / (MACH + '.noctf')
            audit = link.audit_kernel(pre)
            require(audit['sha256'] == row[pre.name]['sha256'] and audit['lc_dyld_chained_fixups_bytes'] and
                    not audit['threaded_starts'] and receipt.binary_policy(pre, native) == row['policy'],
                    'pre-CTF policy or format drift')
            row['prelink_static'] = audit
            if cold_stacks:
                row['prelink_cold_start'] = cold_audit(pre, audit['sha256'], platform_inputs=platform_inputs)
        # Both links must see exactly the same source and policy object set.
        names = native.link_inputs(obj, native.generated(obj))
        row['objects_sha256'] = jsonsha({rel: digest(obj / rel) for rel in names})
    report['phase'] = 'verify'
    check_patch_list(rd, env)
    providers.verify(uni, report)
    if optical:
        from . import optical_provenance
        optical_provenance.verify(native, uni, report)
    elif cold_stacks:
        stacks.verify(native, uni, report, platform_inputs=platform_inputs)
    else:
        policy_step(native, uni / '.cache/xnu-work', obj, report)
    require(all(r['objects_sha256'] == report['policy_restore']['object_manifest_sha256']
                for r in report['links'].values()), 'policy objects changed between links')


def compile_job(work, revision, report, *, cold_stacks=False, platform_inputs=False, optical=False):
    board.select(cold_stacks, platform_inputs)
    require(type(optical) is bool and (not optical or platform_inputs), 'optical needs strict platform')
    checkout(revision)
    native = policy_module()
    host.validate_recipes()
    report['phase'] = 'Apple tools'
    tools = work / 'probes'
    tools.mkdir()
    apple = host.live_apple(tools)
    probes = pac.compile_probes(Path(apple['tools']['clang']), tools / 'pac')
    require(apple['apple_runner_checked'] and probes['meets_probe_contract'], 'Apple PAC probe failed')
    report.update(classic_available=True, entrylog_requested=False, tools=apple['tools'],
                  compiler=probes['version'], compiler_sha256=probes['compiler_sha256'], probes=probes)
    subprocess.run([sys.executable, '-B', '-m', 'unittest', '-v'], cwd=ROOT/'m1', check=True)
    report['phase'] = 'pinned sources'
    rd = work / 'build'
    rd.mkdir()
    refs = {k: b35.checkout(rd, k) for k in ('unixnu', 'board', *REFERENCES, 'trustcache')}
    report['pins'] = providers.stage(rd)
    report['phase'] = 'prepare'
    changes, env = prepare(rd, refs, native, report)
    if cold_stacks:
        report['phase'] = 'cold entry'
        stacks.prepare(native, refs['unixnu'], report)
        if platform_inputs:
            report['phase'] = 'platform inputs'
            board.prepare(native, refs['unixnu'], report)
    if optical:
        from . import optical_provenance
        report['phase'] = 'optical'
        optical_provenance.prepare(native, refs['unixnu'], report)
    env['UNIXNU_LIBPTHREAD_COMMIT'] = report['pins']['libpthread']
    report['phase'] = 'cold bootstrap'
    bootstrap(rd, env, native, report)
    report['phase'] = 'providers'
    logs = rd / 'provider-logs'
    logs.mkdir()
    providers.build(refs['unixnu'], env, logs, report, changes)
    links(work, rd, env, native, report, cold_stacks=cold_stacks, platform_inputs=platform_inputs, optical=optical)
    report['phase'] = 'archive'
    checkout(revision)
    return receipt.stage(work, work / 'success', report, revision)


def run(*, cold_stacks=False, platform_inputs=False, optical=False):
    require(sys.platform == 'darwin' and os.uname().machine == 'x86_64' and os.geteuid() != 0,
            'nonroot Intel Apple Runner required')
    ref = 'refs/heads/codex/opd2511-optical-s8' if optical else 'refs/heads/codex/opd2511-m1'
    require(os.environ['GITHUB_REPOSITORY'] == 'elyue-0/opd2511-build' and
            os.environ['GITHUB_REF'] == ref, 'wrong repository or branch')
    revision = os.environ['GITHUB_SHA']
    work = reserve(Path(os.environ['RUNNER_TEMP']))
    clean = {k: os.environ[k] for k in ('PATH', 'HOME', 'TMPDIR', 'DEVELOPER_DIR', 'RUNNER_TEMP') if k in os.environ}
    os.environ.clear()
    os.environ.update(clean, **GIT, LC_ALL='C', GIT_ALLOW_PROTOCOL='https:file')
    report = dict(status='HOLD', phase='checkout', revision=revision, boot_demonstrated=False,
                  object_cache_used=False, physical_handoff='HOLD', runtime_trust='UNVERIFIED',
                  pid1='HOLD', desktop='HOLD', code_signature_qualified=False)
    try:
        with diagnostics.private_output(work / 'orchestration.log'):
            report = compile_job(work, revision, report, cold_stacks=cold_stacks, platform_inputs=platform_inputs, optical=optical)
    except (Exception, SystemExit) as exc:
        report['failure'] = diagnostics.failure(work, report['phase'], exc)
        raise SystemExit(2) from None
    finally:
        # Always emit minimal diagnostics. Raw logs, object files and build
        # directories are never in either upload path.
        fields = ('revision', 'status', 'phase', 'physical_handoff', 'boot_demonstrated', 'pid1',
                  'object_cache_used', 'runtime_trust', 'code_signature_qualified')
        summary = {k: report[k] for k in fields}
        if 'failure' in report:
            summary['failure'] = report['failure']
        summary['linked_sha256'] = {m: row['static']['sha256'] for m, row in report.get('links', {}).items()
                                    if row.get('status') == 'PASS' and 'static' in row}
        (work/'summary.json').write_text(json.dumps(summary, sort_keys=True, indent=2) + '\n')
        print('ENFORCED_SUMMARY', json.dumps(summary, sort_keys=True), flush=True)
