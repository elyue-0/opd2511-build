"""Compile and statically inspect the public Swift metadata probe. Never launch it."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
SOURCE = 'pid1_trace/vz_host/Probe.swift'
PIN = 'fc757a21a9c6471cb950e57db4176b4ee63bea163e2bf172cb5fa997baa5d153'
TARGETS = {'arm64': (0x0100000C, 0), 'x86_64': (0x01000007, 3)}
XCRUN = ('/usr/bin/xcrun', '--sdk', 'macosx')
MH_OBJECT, MH_EXECUTE = 1, 2
LC_LOAD_DYLIB, LC_CODE_SIGNATURE, LC_MAIN, LC_BUILD_VERSION = 12, 29, 0x80000028, 50
FLOOR = 13 << 16
BOUNDARY = dict(probe_executed=False, guest_executed=False, restore_image_read=False,
                signature_policy_evaluated=False, physical_handoff='HOLD', pid1='HOLD')


def need(ok, why):
    if not ok:
        raise ValueError(why)


def source(root):
    path = root / SOURCE
    need(path.is_file() and path.resolve() == path and path.stat().st_size == 5389, 'probe path or size')
    data = path.read_bytes()
    need(sha256(data).hexdigest() == PIN, 'probe changed')
    return data


def steps(arch, sdk, cache='<scratch>/modules'):
    """Two separate targets exercise both branches of #if arch(arm64) even on Intel."""
    need(arch in TARGETS, 'unknown architecture')
    swift = [*XCRUN, 'swiftc', '-target', arch + '-apple-macosx13.0', '-sdk', sdk]
    return {
        'compile': [*swift, '-swift-version', '5', '-parse-as-library', '-module-name', 'HostProbe',
                    '-module-cache-path', cache, '-emit-object', 'Probe.swift', '-o', 'Probe.o'],
        'object_arch': [*XCRUN, 'lipo', '-archs', 'Probe.o'],
        'imports': [*XCRUN, 'nm', '-u', '-j', 'Probe.o'],
        # The system frameworks are dynamic. Suppress ld's implicit ad-hoc signature
        # when resolving this disposable object against the macOS SDK.
        'link': [*swift, '-emit-executable', 'Probe.o', '-framework', 'Foundation',
                 '-framework', 'Virtualization', '-Xlinker', '-no_adhoc_codesign', '-o', 'Probe.link'],
        'linked_arch': [*XCRUN, 'lipo', '-archs', 'Probe.link'],
    }


def inspect(data, arch, kind):
    """Check the thin Mach-O header and relevant load commands without loading code."""
    need(arch in TARGETS and kind in (MH_OBJECT, MH_EXECUTE) and len(data) >= 32, 'missing header')
    magic, cpu, subtype, filetype, count, size = struct.unpack_from('<6I', data)
    need(magic == 0xFEEDFACF and (cpu, subtype & 0xffffff) == TARGETS[arch]
         and filetype == kind, 'wrong Mach-O target')
    pos, end = 32, 32 + size
    need(0 < count <= size // 8 and end < len(data), 'invalid command table')
    versions, entries, frameworks = [], [], set()
    for _ in range(count):
        need(pos + 8 <= end, 'truncated command')
        cmd, n = struct.unpack_from('<II', data, pos)
        need(n >= 8 and n % 8 == 0 and pos + n <= end, 'invalid command size')
        need(cmd != LC_CODE_SIGNATURE, 'unexpected code signature')
        if cmd == LC_BUILD_VERSION:
            need(n >= 24, 'short platform command')
            osid, minimum, sdk, ntools = struct.unpack_from('<4I', data, pos + 8)
            need(n == 24 + 8 * ntools and osid == 1 and minimum == FLOOR, 'wrong platform or minimum')
            versions.append(sdk)
        elif cmd == LC_MAIN:
            need(n == 24, 'bad entry command')
            entries.append(struct.unpack_from('<Q', data, pos + 8)[0])
        elif cmd == LC_LOAD_DYLIB:
            need(n >= 24, 'short dependency')
            offset, = struct.unpack_from('<I', data, pos + 8)
            need(24 <= offset < n, 'bad dependency offset')
            name, sep, _ = data[pos+offset:pos+n].partition(b'\0')
            need(sep, 'unterminated dependency')
            match = re.fullmatch(rb'/System/Library/Frameworks/(Foundation|Virtualization)'
                                 rb'\.framework/(?:Versions/[^/]+/)?\1', name)
            if match:
                frameworks.add(match[1].decode())
        pos += n
    need(pos == end and len(versions) == 1, 'missing or duplicated platform command')
    if kind == MH_EXECUTE:
        need(versions[0] >= FLOOR and len(entries) == 1 and end <= entries[0] < len(data),
             'linked entry or SDK')
        need(frameworks == {'Foundation', 'Virtualization'}, 'framework linkage')
    else:
        need(not entries and not frameworks, 'unexpected linked object')
    return dict(sha256=sha256(data).hexdigest(), bytes=len(data), arch=arch, macos_minimum='13.0',
                sdk_packed=versions[0], frameworks=sorted(frameworks), code_signature=False)


def imports(output, arch):
    """An autolink directive alone does not prove compilation of the restore branch."""
    symbols = output.splitlines()
    need(any('VZVirtualMachine' in s for s in symbols), 'missing host API')
    restore = any('VZMacOSRestoreImage' in s for s in symbols)
    need(restore == (arch == 'arm64'), 'unexpected restore branch')
    return restore


def invoke(argv, cwd, env, record):
    result = subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=180)
    if result.stderr or result.returncode:
        # Limit public diagnostics to source coordinates. Never copy paths or arbitrary output.
        coords = re.findall(rb'Probe\.swift:(\d{1,6}):(\d{1,6}): (error|warning):', result.stderr)
        record['diagnostics'].append(dict(step=record['phase'], rc=result.returncode,
                                          stderr_sha256=sha256(result.stderr).hexdigest(),
                                          coordinates=[[int(l), int(c), k.decode()] for l, c, k in coords[:12]]))
    need(result.returncode == 0, 'tool failed')
    return result.stdout.decode().strip()


def build(report):
    need(sys.platform == 'darwin' and platform.machine() in TARGETS and os.geteuid() != 0,
         'non-root macOS builder required')
    data = source(ROOT)
    developer = Path(os.environ.get('DEVELOPER_DIR', '/Applications/Xcode.app/Contents/Developer'))
    need(developer.is_absolute() and developer.is_dir(), 'select Xcode with DEVELOPER_DIR')
    report.update(builder=platform.machine(), diagnostics=[], slices={})
    with TemporaryDirectory(prefix='vz-compile-') as work:
        root = Path(work).resolve()
        env = dict(PATH='/usr/bin:/bin:/usr/sbin:/sbin', DEVELOPER_DIR=str(developer),
                   HOME=str(root), TMPDIR=str(root), LC_ALL='C')

        def command(name, argv):
            report['phase'] = name
            return invoke(argv, root, env, report)

        sdk = command('sdk', [*XCRUN, '--show-sdk-path'])
        need(Path(sdk).is_absolute() and Path(sdk).is_dir(), 'macOS SDK missing')
        report['sdk'] = command('sdk_version', [*XCRUN, '--show-sdk-version'])
        report['sdk_build'] = command('sdk_build', [*XCRUN, '--show-sdk-build-version'])
        version = command('swift_version', [*XCRUN, 'swiftc', '--version'])
        lines = [s for s in version.splitlines() if 'Swift version' in s]
        need(len(lines) == 1 and 'Apple Swift' in lines[0], 'expected Apple Swift')
        report['swift'] = lines[0]
        for arch in TARGETS:
            folder = root / arch
            folder.mkdir()
            (folder / 'Probe.swift').write_bytes(data)
            row = report['slices'][arch] = {}
            for name, args in steps(arch, sdk, str(folder/'modules')).items():
                report['phase'] = arch + '/' + name
                output = invoke(args, folder, env, report)
                if name in ('compile', 'link'):
                    obj = name == 'compile'
                    path = folder / ('Probe.o' if obj else 'Probe.link')
                    need(path.is_file() and path.resolve() == path, 'missing output')
                    path.chmod(0o600)
                    row[name] = inspect(path.read_bytes(), arch, MH_OBJECT if obj else MH_EXECUTE)
                elif name == 'imports':
                    row['restore_api_import'] = imports(output, arch)
                else:
                    need(output == arch, 'lipo target mismatch')
    report.update(status='SDK_COMPILE_AND_LINK_ONLY', phase='complete')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apple-build', action='store_true', help='compile with selected macOS SDK')
    args = parser.parse_args()
    result = dict(**BOUNDARY, source=SOURCE, required_sha256=PIN, status='HOLD', phase='preflight')
    if not args.apple_build:
        result.update(status='PLAN_ONLY', phase='plan',
                      commands={a: steps(a, '<macosx-sdk>') for a in TARGETS})
    else:
        try:
            build(result)
        except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
            result['failure'] = str(exc) if type(exc) is ValueError else type(exc).__name__
    print(json.dumps(result, sort_keys=True))
    return int(result['status'] == 'HOLD')
