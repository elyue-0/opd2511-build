"""Generate the pinned osfmk/mach MIG source targets using B31 and B32, entirely offline."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

from build_replay.catalog import ROOT, WORK, digest, inventory, jsonsha, require
from build_replay.doconf import XNU
from build_replay.object_cache import locked, private
from build_replay.pac import APPLES
from build_replay.runner import B31, B31_SHA, TARGET

B32 = ROOT.parent/'b32-tools-work/b32-iqsjf6mo/install/CommandLineTools/usr'
TOOLS = {'bin/mig': '72210518ef314ef0517869283f6fe1cf990844eefaa15e76c007f9b97d4abcdd',
         'libexec/migcom': 'ad08c33e340a5a4f22d1273fe137af92853667e6118ac59b220acfab3029436f'}
OUTPUT = '1e87150b795c40673ba3628079b7731c967834c5a1c6e5ab9ba07d8caee9ee68'
NOTIFY = '1b45d732724dbb321139850c5a7aee6824e214a2939c3f4c7ac2ba7a56467fbe'
FLAGS = ['-arch', 'arm64e', '-target', TARGET, '-DAPPLE', '-DKERNEL', '-DKERNEL_PRIVATE',
         '-DXNU_KERNEL_PRIVATE', '-DPRIVATE', '-D__MACHO__=1', '-Dvolatile=__volatile',
         '-DXNU_KERN_EVENT_DATA_IS_VLA', '-DCURRENT_MACHINE_CONFIG_LC=bcm2837',
         '-DXNU_TARGET_OS_OSX=1', '-novouchers']


def assignment(raw, key):
    matches = re.findall('^' + key + r'\s*=\s*([^\n]+)$', raw.replace('\\\n', ' '), re.M)
    require(len(matches) == 1, 'missing or ambiguous assignment: ' + key)
    return matches[0].split()


def plan(src):
    make = (src/'osfmk/mach/Makefile').read_text()
    flags = (src/'makedefs/MakeInc.def').read_text()
    rules, declared = {}, set()
    for side, direction, count in (('U', 'user', 21), ('S', 'server', 20)):
        extra = assignment(flags, 'MIGK'+side+'FLAGS')
        names = assignment(make, 'MIG_K'+side+'SRC')
        declared.update(assignment(make, 'MIG_K'+side+'HDRS'))
        require(len(names) == len(set(names)) == count, 'source count drift')
        for item in names:
            require(re.fullmatch(r'\w+_' + direction + r'\.c', item), 'unexpected MIG name')
            stem = item.rsplit('_', 1)[0]
            header = stem + ('.h' if side == 'U' else '_server.h')
            targets = [item, header, os.devnull, os.devnull]
            if side == 'S':
                targets = targets[2:] + targets[:2]
            outputs = [v for pair in zip(('-user', '-header', '-server', '-sheader'), targets) for v in pair]
            rules[item] = dict(header=header, defs=stem+'.defs', options=extra+outputs)
    require(declared - {r['header'] for r in rules.values()} == {'host_security_server.h'},
            'header list or active generation rules changed')
    return rules


def tools(src, usr, clang):
    require(jsonsha(inventory(src)) == XNU, 'M1 source drift')
    require(digest(clang.resolve()) == B31_SHA and all(digest(usr/k) == v for k, v in TOOLS.items()),
            'MIG toolchain drift')


def generate(folder, src, usr, clang, rules):
    folder.mkdir()
    env = dict(PATH='/usr/bin:/bin', LC_ALL='C', TMPDIR=str(folder), MIGCC=str(clang.resolve()),
               MIGCOM=str(usr/'libexec/migcom'))
    base = ['/bin/bash', '-o', 'pipefail', usr/'bin/mig', *FLAGS, '-I'+str(src/'osfmk'), '-I'+str(src)]
    for item, rule in rules.items():
        inputs = src/'osfmk/mach'/rule['defs']
        proc = subprocess.run([*base, *rule['options'], inputs], env=env, cwd=folder,
                              text=True, capture_output=True, timeout=30)
        require(proc.returncode == 0 and not proc.stderr, 'MIG failed: ' + item + ' ' + proc.stderr[:500])


def verify(folder, src, rules):
    expected = set(rules) | {value['header'] for value in rules.values()}
    require(len(expected) == 82 and {p.name for p in folder.iterdir()} == expected, 'MIG output set')
    files = inventory(folder)
    require(jsonsha(files) == OUTPUT and files['resource_notify.h'] == NOTIFY, 'generated content drift')
    check = src/'tools/vm_sanitize_enforcement.py'
    servers = [name for name in rules if name.endswith('_server.c')]
    # Preserve the XNU Makefile invocation and reject any reported error.
    proc = subprocess.run([sys.executable, '-I', '-B', check, *servers], cwd=folder, timeout=30,
                          env=dict(PATH='/usr/bin:/bin', LC_ALL='C'), text=True, capture_output=True)
    require(proc.returncode == 0 and not proc.stderr, 'upstream VM check: ' + proc.stderr[:500])
    return files


def cross_check(folder, work, rules):
    senders, servers, notify = set(), set(), set()
    for name in rules:
        source = (folder/name).read_text()
        if name.endswith('_user.c'):
            symbols = set(re.findall(r'^mig_external\s+\w+\s+(\w+)\s*$', source, re.M))
            require(symbols, 'no generated sender names')
            senders.update(symbols)
            if name == 'resource_notify_user.c':
                notify = symbols
        else:
            subsystem, = re.findall(r'^const struct \w+ (\w+_subsystem) = \{', source, re.M)
            servers.add(subsystem)
    require((len(senders), len(servers), len(notify)) == (88, 20, 6), 'generated declarations')
    result = {}
    for mode, (job, expected) in APPLES.items():
        kernel = work/'kernel'/job/('mach.opd2511.'+mode)
        require(digest(kernel) == expected, 'wrong Apple reference')
        nm = subprocess.check_output(['llvm-nm-22', '-j', '-U', kernel], text=True)
        names = {name[1:] for name in nm.splitlines() if name.startswith('_')}
        require(notify <= names, 'resource notification sender absent')
        result[mode] = dict(sender_names_found=len(names & senders), subsystem_names_found=len(names & servers),
                            missing_sender_names=sorted(senders-names), missing_subsystems=sorted(servers-names))
    require(len({jsonsha(v) for v in result.values()}) == 1, 'kernel mode name set mismatch')
    return dict(send_names=len(senders), subsystem_names=len(servers), resource_notify_names=len(notify),
                compared=sorted(result), **next(iter(result.values())))


def materialize(base, src, usr, clang):
    tools(src, usr, clang)
    rules = plan(src)
    identity = dict(source=XNU, clang=B31_SHA, mig=TOOLS, flags=FLAGS, plan=rules,
                    generator=digest(Path(__file__)), output=OUTPUT)
    key = jsonsha(identity)
    home = private(base)
    dest = home/key
    with locked(home/(key+'.lock')):
        require(not dest.is_symlink(), 'redirected MIG cache')
        reused = dest.exists()
        if reused:
            require(dest.is_dir() and {p.name for p in dest.iterdir()} == {'mach'}, 'MIG cache structure')
            files = verify(dest/'mach', src, rules)
        else:
            with TemporaryDirectory(dir=home) as tmp:
                staging = Path(tmp)/'inputs'
                staging.mkdir(mode=0o700)
                generate(staging/'mach', src, usr, clang, rules)
                tools(src, usr, clang)
                files = verify(staging/'mach', src, rules)
                staging.rename(dest)
    return dest, rules, files, reused


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cache', type=Path, required=True, help='dedicated private WSL cache outside Git')
    p.add_argument('--work', type=Path, default=WORK)
    p.add_argument('--tools', type=Path, default=B32)
    p.add_argument('--clang', type=Path, default=B31)
    args = p.parse_args()
    src = (args.work/'check-devices/xnu').resolve()
    dest, rules, files, reused = materialize(args.cache, src, args.tools.resolve(), args.clang)
    result = dict(status='MIG_SOURCE_RULES_VERIFIED', include_root=str(dest), cache_hit=reused,
                  user_sources=21, server_sources=20, headers=41, output_inventory_sha256=jsonsha(files),
                  declared_outside_active_rules=['host_security_server.h'], vm_sanitize_enforcement=True,
                  apple_name_comparison=cross_check(dest/'mach', args.work, rules),
                  code_compiled=False, abi_qualified=False, physical_handoff='HOLD')
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
