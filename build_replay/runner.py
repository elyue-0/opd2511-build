"""Offline Apple-recipe checks, or a separate non-linking probe on an Intel Apple Runner."""
import argparse
import ast
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import sys
import tempfile

from build_replay.catalog import (B33, JOBS, LOGGER, ROOT, WORK, archive, digest, jsonsha,
                                  link_report, require)
from build_replay.source_inputs import CACHE_BLOB, SOURCES, cache_receipt, checkout, git, source_inputs

B31 = ROOT.parent/'b31-llvm-work/install/bin/clang'
B31_SHA = 'e01d984c6a5dc0e76c210802434a4665ca1b0183035e9b8424ae7d17e3577c00'
PROBE = ROOT/'b40-intel/pac_probe.c'
TARGET = 'arm64e-apple-ios27.0'
DEVELOPER = '/Applications/Xcode_26.6.app/Contents/Developer'
HISTORICAL_ROOT = Path('/Users/runner/work/_temp/b40-intel-work/unixnu')
PROFILE = 'profiles/os/macos-27.3-26C5035r/profile.toml'


def output(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True)


def literal(path, name):
    matches = [node.value for node in ast.parse(path.read_bytes()).body if
               isinstance(node, ast.Assign) and len(node.targets) == 1 and
               isinstance(node.targets[0], ast.Name) and node.targets[0].id == name]
    require(len(matches) == 1, 'unrecognized upstream recipe')
    return ast.literal_eval(matches[0])


def validate_recipes():
    # Check the Intel source guards as data. Never run a Darwin-only build script on Linux.
    changes = literal(ROOT/'b40-intel/prepare.py', 'changes')
    edits = {}
    for rel, (expected, old, new) in changes.items():
        raw = (ROOT/rel).read_bytes()
        require(sha256(raw).hexdigest() == expected and raw.count(old.encode()) == 1,
                'host recipe drift ' + rel)
        derived = raw.replace(old.encode(), new.encode())
        require(derived.replace(new.encode(), old.encode()) == raw, 'non-reversible host change')
        compile(derived, rel, 'exec')
        edits[rel] = sha256(derived).hexdigest()
    original = ROOT/'b36/providers.py'
    flag = b",'-Wno-unused-but-set-global'"
    require(digest(original) == literal(ROOT/'b42/native.py', 'EXPECTED_B36') and
            original.read_bytes().count(flag) == 1, 'B42 provider input drift')
    derived = original.read_bytes().replace(flag, b'')
    compile(derived, 'b36/providers-b42.py', 'exec')
    edits['b36/providers-b42.py'] = sha256(derived).hexdigest()
    return edits


def match_configuration(config, recorded, uni):
    require(config['UNIXNU_OS_PROFILE'] == str(uni/PROFILE), 'wrong local profile')
    mapped = config | {'UNIXNU_OS_PROFILE': str(HISTORICAL_ROOT/PROFILE)}
    require(mapped == recorded, 'M1 configuration drift')
    return dict(entries=len(mapped), relocated_field='UNIXNU_OS_PROFILE', sha256=jsonsha(mapped))


def validate_pac_object(raw):
    require(len(raw) >= 32, 'short PAC probe')
    magic, cpu, subtype, kind = struct.unpack_from('<4I', raw)
    require((magic, cpu, subtype & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 1),
            'wrong PAC object target')
    return sha256(raw).hexdigest()


def pac_probe(cc, work, *, apple):
    require(digest(PROBE) == '3aa604c1a4cf835a140fab8b016789e8413b3a95fc6eec9343463d9c2a1b4cea',
            'B40 probe source drift')
    obj, ir = work/'probe.o', work/'probe.ll'
    args = [*cc, '-target', TARGET, '-mkernel', '-O0', '-Werror']
    result = subprocess.run([*args, '-c', PROBE, '-o', obj], cwd=ROOT,
                            capture_output=True, text=True)
    if result.returncode:
        known = "error: '__ptrauth' qualifier must take between 1 and 3 arguments"
        require(not apple and result.returncode == 1 and
                [s for s in result.stderr.splitlines() if 'error:' in s] ==
                [str(PROBE) + ':4:12: ' + known], 'unexpected PAC probe failure: ' + result.stderr[:600])
        return dict(accepted=False, target=TARGET, reason=known)
    output(*args, '-S', '-emit-llvm', PROBE, '-o', ir)
    require(ir.stat().st_size > 0, 'empty LLVM probe')
    if apple:
        require(output('xcrun', 'lipo', '-archs', obj).strip() == 'arm64e', 'lipo architecture')
        names = output('xcrun', 'nm', '-g', obj)
        require(all(s in names.split() for s in ('_get_pointer', '_set_null')), 'probe symbols')
    return dict(accepted=True, target=TARGET, object_sha256=validate_pac_object(obj.read_bytes()),
                ir_sha256=digest(ir))


def host_checks(cxx, work):
    archive_result = output(sys.executable, '-B', ROOT/'b39/ar_member.py').strip()
    require(archive_result == 'B39_AR_MEMBER_SELFTEST_PASS 25', 'archive validation failed')
    test = work/'readv'
    output(*cxx, '-std=c++17', '-Wall', '-Wextra', '-Werror', ROOT/'b40/readv.cpp',
           ROOT/'b40/readv_test.cpp', '-o', test)
    result = output(test).strip()
    require(result == 'B40_READV_HOST_TEST_PASS 10/10 (mock I/O only)', 'readv adapter test failed')
    return dict(archive=archive_result, readv=result)


def wsl(args, scratch):
    count = checkout()
    inputs = source_inputs(args.b33, args.work, args.board, args.board_lock)
    with archive(args.evidence/f'link-{LOGGER}.zip', JOBS[LOGGER][1]) as z:
        cached = cache_receipt(z.read('base-inputs'))
        require(cached['matches_frozen_key'], 'Apple base metadata drift')
        record, _ = link_report(z, LOGGER, JOBS[LOGGER][0])
    uni = args.b33.resolve()/'UniXNU'
    code = ('import json,sys;sys.path.insert(0,"m1");from minimal import configuration;'
            'from pathlib import Path;print(json.dumps(configuration(*map(Path,sys.argv[1:]))))')
    cfg = json.loads(output(sys.executable, '-I', '-B', '-c', code, uni, args.board.resolve()))
    checked = match_configuration(cfg, record['config'], uni)
    require(jsonsha(json.loads((ROOT/'m1/derived.json').read_bytes())) == record['derived'],
            'derived source record drift')
    compiler = args.compiler.resolve(strict=True)
    require(digest(compiler) == B31_SHA, 'unverified B31 compiler')
    return dict(status='FROZEN_RECIPE_CHECKED_OFFLINE', archived_cache=cached, source_inputs=inputs,
                tracked_orchestration_files=count, derived_recipe_sha256=validate_recipes(),
                configuration=checked, host=host_checks(['clang++-22'], scratch),
                local_clang=output(compiler, '--version').splitlines()[0],
                canonical_pac_probe=pac_probe([compiler], scratch, apple=False),
                apple_runner_checked=False, local_xnu_rebuild_qualified=False)


def live_apple(scratch):
    # An explicit preflight on a provisioned Runner. It never installs tools or modifies the cache.
    require(sys.platform == 'darwin' and platform.machine() == 'x86_64' and os.geteuid() != 0,
            'non-root Intel macOS Runner required')
    require(os.environ.get('DEVELOPER_DIR') == DEVELOPER and Path(DEVELOPER).is_dir(),
            'Xcode selection')
    tools = ('cmake', 'ninja', 'unifdef', 'llvm-objcopy', 'openssl', 'git', 'make', 'python3')
    for tool in tools:
        require(shutil.which(tool), 'unavailable host tool: ' + tool)
    cert = ROOT/'m1/recipient.pem'
    require(digest(cert) == '1f339e6fed49dec270f3371525a82dfc9a09b588ff07a38786293a2536915a4a',
            'unreviewed public recipient')
    output('openssl', 'x509', '-in', cert, '-noout', '-checkend', '0')
    sdk = ['xcrun', '--sdk', 'iphoneos']
    resolved = {name: output(*sdk, '--find', name).strip()
                for name in ('clang', 'ld', 'ld-classic', 'mig', 'iig', 'nm', 'ar', 'lipo')}
    require(all(os.access(path, os.X_OK) for path in resolved.values()), 'unavailable Xcode tool')
    macsdk = output('xcrun', '--sdk', 'macosx', '--show-sdk-path').strip()
    require((Path(macsdk)/'usr/include/assert.h').is_file(), 'macOS host SDK missing')
    version = output('xcodebuild', '-version')
    build = output(*sdk, '--show-sdk-build-version')
    clang = output(*sdk, 'clang', '--version')
    require(version.splitlines() == ['Xcode 26.6', 'Build version 17F113'] and
            build.strip() == '23F81a' and 'Apple clang version 21.0.0 (clang-2100.1.1.101)' in clang,
            'unsupported Xcode, SDK or Apple Clang for this replay')
    require(sys.version_info >= (3, 11) and Path(shutil.which('python3')).resolve() == Path(sys.executable).resolve(),
            'workflow Python mismatch')
    header = git('ls-tree', 'HEAD', *SOURCES) + CACHE_BLOB
    metadata = (f"{os.environ['RUNNER_TEMP']} {DEVELOPER}\n" + version + build + clang +
                output('llvm-objcopy', '--version') + output('python3', '--version'))
    report = cache_receipt(header + metadata.encode())
    return dict(status='APPLE_PREREQUISITES_CHECKED', cache=report, tools=resolved,
                apple_runner_checked=True, host=host_checks(['xcrun', 'clang++'], scratch),
                canonical_pac_probe=pac_probe([*sdk, 'clang'], scratch, apple=True))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--live-apple', action='store_true', help='probe an already provisioned Intel Mac')
    p.add_argument('--evidence', type=Path, default=Path('/mnt/e/OPD2511/evidence'))
    p.add_argument('--b33', type=Path, default=B33)
    p.add_argument('--work', type=Path, default=WORK)
    p.add_argument('--board', type=Path, default=ROOT.parent/'upstream-references/canoe-kernel')
    p.add_argument('--board-lock', type=Path, default=ROOT.parent/'b33-xnu-bootstrap-v1/data/board-lock.json')
    p.add_argument('--compiler', type=Path, default=B31)
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as t:
        result = live_apple(Path(t)) if args.live_apple else wsl(args, Path(t))
    result.update(link_performed=False, physical_handoff='HOLD')
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
