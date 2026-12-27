"""Exercise the Apple source preparation and reject old M1 binaries on WSL, offline."""
import argparse
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from build_replay.catalog import JOBS, MACH, ORDINARY, PRELINK, REPORT, ROOT, archive, digest, link_report, require
from build_replay.recheck import PRE_FILE
from build_replay.source_inputs import board_identity, offline, uni_inputs
from . import (ACTIONS, OBJ, REFERENCES, b35, check_patch_list, policy_module, policy_step,
               receipt, runner, stacks, target_actions)


def inputs(rd, workspace, report):
    pins = b35.LOCK['pins']
    cache = workspace / 'b33-xnu-work'
    board = workspace / 'upstream-references/canoe-kernel'
    board_lock = workspace / 'b33-xnu-bootstrap-v1/data/board-lock.json'
    report['board'] = board_identity(board, json.loads(board_lock.read_bytes()), pins['board'])
    # The local UniXNU bare repository is filtered. Read its pinned tree,
    # then use only the verified tracked files of the B33 source replica.
    repo = workspace / 'm1-work/peripherals/cache/UniXNU'
    base = cache / 'b33-49gdmrso/UniXNU'
    report['unixnu'], _ = uni_inputs(repo, base, pins['unixnu'])
    uni = rd / 'unixnu'
    entries = offline(repo, 'ls-tree', '-r', '-z', pins['unixnu']['commit'])
    for line in filter(None, entries.split(b'\0')):
        meta, name = line.decode().split('\t', 1)
        if ' blob ' in meta:
            (uni/name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(base/name, uni/name)
    refs = {'board': board, 'unixnu': uni}
    for key in (*REFERENCES, 'trustcache'):
        pin = pins[key]
        ref = cache / 'source-cache' / ('xnu-trustcache' if key == 'trustcache' else key)
        dest = rd / key
        subprocess.run(['git', 'clone', '--shared', '--quiet', '--no-checkout', ref, dest], check=True)
        b35.git(dest, 'checkout', '--quiet', '--detach', pin['commit'])
        require(b35.git(dest, 'rev-parse', 'HEAD^{tree}', capture=True).strip() ==
                (pin['tree'] or runner.TRUST_TREE), 'reference mismatch')
        refs[key] = dest
    return refs


def history(workspace, rd, evidence, native):
    revision, expected = JOBS[ORDINARY]
    host = (workspace / 'b33-xnu-work/b33-49gdmrso/kernel-bootstrap.log').read_bytes()
    result = dict(envelopes=[], rejected_kernels=[])
    with archive(evidence / f'link-{ORDINARY}.zip', expected) as z:
        record, actions = link_report(z, ORDINARY, revision)
        row = record['links']['collection']
        raw = z.read('m1-evidence/collection.log')
        names = [name for _, name in actions['collection']]
        require(target_actions(host + b'\n' + raw, names) == actions['collection'], 'unrelated host actions')
        result['target_actions'] = ACTIONS
        for mode in receipt.MODES:
            row = record['links'][mode]
            kernel = workspace / f'm1-work/kernel/{ORDINARY}/mach.opd2511.{mode}'
            require(digest(kernel) == row['static']['sha256'], 'unrecognized historical kernel')
            try:
                receipt.binary_policy(kernel, native)
            except ValueError as exc:
                require(str(exc) == 'linked policy initializers', 'unexpected historical rejection')
                result['rejected_kernels'].append(mode)
            else:
                raise ValueError('old policy accepted')
            path = rd / (mode+'.der')
            path.write_bytes(z.read('m1-evidence/'+path.name))
            receipt.check_envelope(path, row['encrypted_sha256'], row[MACH])
            result['envelopes'].append(path.name)
    with archive(evidence / f'prelink-{ORDINARY}.zip', PRELINK) as z:
        require(json.loads(z.read(REPORT)) == record, 'prelink receipt drift')
        path = rd / 'collection.noctf.der'
        path.write_bytes(z.read(PRE_FILE))
        row = record['links']['collection']
        receipt.check_envelope(path, row['prelink_encrypted_sha256'], row[MACH+'.noctf'])
        result['envelopes'].append(path.name)
    return result


def replay(workspace, scratch, evidence, *, cold_stacks=False, platform_inputs=False):
    runner.board.select(cold_stacks, platform_inputs)
    require(sys.platform == 'linux', 'WSL source-only test')
    native = policy_module()
    report = dict(apple_compilation=False, physical_handoff='HOLD', boot_demonstrated=False)
    env = dict(PATH='/usr/bin:/bin', LC_ALL='C', GIT_ALLOW_PROTOCOL='file', **runner.GIT)
    os.environ.clear()
    os.environ.update(env)
    with TemporaryDirectory(dir=scratch) as tmp:
        rd = Path(tmp).resolve()
        with redirect_stdout(sys.stderr):
            refs = inputs(rd, workspace, report)
            _, config = runner.prepare(rd, refs, native, report)
        check_patch_list(rd, config)
        # Verify the outputs of the unmodified B35 public-header step in the
        # populated offline tree. The three manifests must remain unchanged.
        uni = refs['unixnu']
        require(runner.native_headers(uni) == report['headers'], 'missing recovery headers')
        current = report['policy_restore']
        negative = dict(policy_restore=current)
        try:
            policy_step(native, uni/'.cache/xnu-work', uni/OBJ, negative)
        except FileNotFoundError:
            require(negative['policy_restore']['stage'] == 'HOLD', 'missing inputs did not revoke verification')
            report['missing_objects_refused'] = True
        else:
            raise ValueError('empty object tree accepted')
        if cold_stacks:
            stacks.prepare(native, uni, report)
            if platform_inputs:
                runner.board.prepare(native, uni, report)
            negative = dict(report)
            try:
                stacks.verify(native, uni, negative, platform_inputs=platform_inputs)
            except FileNotFoundError as error:
                require(negative['policy_restore']['stage'] == 'HOLD' and
                        Path(error.filename).is_relative_to(uni/'build'), 'unexpected missing inputs')
                report['missing_cold_objects_refused'] = True
            else:
                raise ValueError('empty cold object tree accepted')
            try:
                stacks.prepare(native, uni, report)
            except ValueError as error:
                require(str(error) == 'cold stack workspace reused', 'wrong rejection reason')
                report['duplicate_overlay_refused'] = True
            else:
                raise ValueError('cold overlay reuse')
        report['historical'] = history(workspace, rd, evidence, native)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, default=ROOT.parent)
    parser.add_argument('--scratch', type=Path, required=True)
    parser.add_argument('--evidence', type=Path, default=Path('/mnt/e/OPD2511/evidence'))
    parser.add_argument('--platform-inputs', action='store_true')
    parser.add_argument('--cold-stacks', action='store_true')
    args = parser.parse_args()
    print(json.dumps(replay(args.workspace.resolve(), args.scratch.resolve(), args.evidence.resolve(),
                            cold_stacks=args.cold_stacks, platform_inputs=args.platform_inputs),
                     sort_keys=True, indent=2))
