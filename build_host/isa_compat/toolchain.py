"""Offline arm64e assembler and disassembler controls. Never link or execute an object."""
import argparse
from hashlib import file_digest, sha256
import json
from os.path import abspath
from pathlib import Path
import re
import shlex
from struct import unpack_from
import subprocess
import tempfile
import zipfile

from .aarch64 import DYLD, INIT, LLVM, OP, need
from .review import OBJDUMP, checked

WORK = Path(__file__).resolve().parents[3]
B31 = WORK/'b31-llvm-work'
B32 = WORK/'b32-tools-work'
UPSTREAM = WORK/'b33-xnu-work/b33-49gdmrso/UniXNU'
ARCHIVE = Path('/mnt/e/OPD2511/evidence')
UPSTREAM_COMMIT = '0531d414fd04dcf60a3019e6e247547c8b33a326'
B33_ENV = '485ba3e10254652362562c4a0d3d29d4efd38af79720ffe3ac65ced3703b5734'
B31_PIN = '5aa6591683c277ed2ba27df403ccd295c34bef862792951828bc6c4ade0f7951'
B32_PIN = 'de4e684b39769b10dd5418bee5a386b94b891d9a7b16881d888948b85344d772'
SETUP = '82a4bae15dfaa680c081e32ca3143d593abe9b9be307a5a498e39ed19f0c5415'
WRAPPER = 'f9374d4fee38f59f73f6f19c0fad2b0bf4bb5f65a6f74afb8820502368b4a96a'
CLANG22 = '9dff149140cff7484c1efd85a5cfe0e3f046edcf71c63b42b5501c4a2ee462ae'
OTOOL = '695a98d1b7f2e09a6653a28bec863c88290646dfa0be4a6d4642f15cc3ef774e'
BASE_INPUTS = '74e15370841047aca4c636a2c10dfea0d96ec698a94c5d9d162458f4c83e7885'
SAMPLES = 'd1001350e1f9306748e9784fe294ff30b355515cb97c01c7fff7119499bcd031'

# Each is an isolated synthetic control. No bytes from either recovery image.
PROBES = {
    'base': 'mov x0, x1', 'hint': 'pacibsp', 'branch': 'braa x0, x1',
    'data': 'autda x0, x1', 'return': 'retab', 'lse': 'ldadd x0, x1, [x2]',
    'cas': 'casal x0, x1, [x2]', 'rcpc': 'ldapr x0, [x1]', 'bti': 'bti c',
    'sb': 'sb', 'dit': 'mrs x0, DIT', 'ecv': 'mrs x0, CNTVCTSS_EL0',
    'irg': 'irg x0, x1', 'stg': 'stg x0, [x1]', 'fp': 'fmov d0, x0',
    'simd': 'add v0.4s, v1.4s, v2.4s', 'sha1': 'sha1h s0, s1',
    'sha256': 'sha256h q0, q1, v2.4s', 'sha512': 'sha512h q0, q1, v2.2d',
    'sve': 'ptrue p0.s',
}
# Mach-O syntax emitted by LLVM 22. Verify even the register operands.
PRINTED = PROBES | {'simd': 'add.4s v0, v1, v2', 'sha256': 'sha256h.4s q0, q1, v2',
                    'sha512': 'sha512h.2d q0, q1, v2'}
MAC = 'arm64e-apple-macosx27.3'
IOS = 'arm64e-apple-ios27.0'
FALLBACK = 'arm64e-apple-macos26.0'
TARGETS = {MAC: (1, 0x1b0300), IOS: (2, 0x1b0000), FALLBACK: (1, 0x1a0000)}
EXTRA = '-march=armv8.6-a+memtag+sha3+sve'
REJECT = {'ecv': 'expected readable system register', 'irg': 'instruction requires: mte',
          'stg': 'instruction requires: mte', 'sve': 'instruction requires: sve or sme'}
IOS_REJECT = REJECT | {'sb': 'instruction requires: sb', 'dit': REJECT['ecv'],
                       'sha512': 'instruction requires: sha3'}


def pinned(path, digest):
    with path.open('rb') as f:
        need(file_digest(f, 'sha256').hexdigest() == digest, 'tool drift: '+path.name)


def hosts():
    """Read receipts and hash installed binaries, without invoking upstream setup or shims."""
    compiler = json.loads(checked(B31/'result.json', B31_PIN))
    tools = json.loads(checked(B32/'result.json', B32_PIN))
    setup = checked(UPSTREAM/'scripts/linux/setup-toolchain.py', SETUP)
    wrapper = checked(UPSTREAM/'scripts/linux/clang', WRAPPER)
    env = json.loads(checked(UPSTREAM.parent/'build-env.json', B33_ENV))
    b33 = {k:env[k] for k in ('DARWIN_TRIPLE', 'UNIXNU_XNU_ARCH', 'UNIXNU_XNU_TAG')}
    need(b33['DARWIN_TRIPLE'] != FALLBACK, 'review wrapper override')
    linux = UPSTREAM/'scripts/linux'
    pinned(linux/'llvm-xnu-builtin-type.patch', compiler['patch_sha256'])
    refs = dict(re.findall(r"^([A-Z_]+) = '([^']+)'$", setup, re.M))
    deps = {k: v['commit'] for k, v in tools['sources'].items()}
    need(refs['LLVM_COMMIT'] == compiler['commit'] and
         refs['IIG_PORT_COMMIT'] == deps['iig-port'] and refs['LZFSE_COMMIT'] == deps['lzfse']
         and 'DARWIN_TRIPLE:-'+FALLBACK in wrapper, 'upstream reference')
    bins = {Path(k).name: v for k, v in tools['binaries'].items()}
    need(compiler['compiler_sha256'] == tools['b31_sha256'] == bins['clang'], 'compiler chain')
    b = B32/'b32-iqsjf6mo/install/CommandLineTools/usr/bin'
    cc = {'b31': B31/'install/bin/clang', 'ubuntu': Path('/usr/bin/clang-22')}
    hashes = {'b31': bins['clang'], 'ubuntu': CLANG22, 'objdump': OBJDUMP, 'otool': OTOOL,
              'nm': bins['nm'], 'lipo': bins['lipo']}
    for name, path in (cc | {'objdump': Path(LLVM), **{k: b/k for k in ('nm','otool','lipo')}}).items():
        pinned(path, hashes[name])
    versions = {'b31': 'clang version 24.0.0git', 'ubuntu': 'Ubuntu clang version 22.1.8',
                'objdump': 'Ubuntu LLVM version 22.1.8'}
    for name, path in (cc | {'objdump': LLVM}).items():
        actual = run([path, '--version']).stdout.splitlines()[0].split(' (', 1)[0]
        need(actual == versions[name], 'version drift: '+name)
    return cc, b, dict(unixnu=UPSTREAM_COMMIT, b33_environment=b33,
                       versions=versions, compiler=compiler['commit'], patch=compiler['patch_sha256'],
                       dependencies=deps, tools=hashes, setup=SETUP, wrapper=WRAPPER,
                       tags={k: refs[k] for k in ('CCTOOLS_PORT_REF','LIBDISPATCH_REF','BOOTSTRAP_CMDS_TAG')})


def build_version(data, kind):
    need(len(data) >= 32, 'missing header')
    magic, cpu, abi, filetype, count, size = unpack_from('<6I', data)
    need((magic, cpu, abi, filetype) == (0xfeedfacf, 0x100000c, 0x80000002, kind),
         'not expected user arm64e Mach-O')
    pos, end, rows = 32, 32+size, []
    need(end <= len(data) and count <= size//8, 'load command bounds')
    for _ in range(count):
        need(pos+8 <= end, 'short load command')
        cmd, length = unpack_from('<2I', data, pos)
        need(length >= 8 and length % 8 == 0 and pos+length <= end, 'command extent')
        if cmd == 0x32:
            need(length >= 24, 'short LC_BUILD_VERSION')
            platform, minimum, sdk, n = unpack_from('<4I', data, pos+8)
            need(length == 24+8*n, 'invalid tools table')
            tools = [unpack_from('<2I', data, pos+24+i*8) for i in range(n)]
            rows.append((platform, minimum, sdk, tools))
        pos += length
    need(pos == end and len(rows) == 1, 'expected single build version')
    return rows[0]


def decode(text, names):
    rows = []
    for line in text.splitlines():
        m = OP.fullmatch(line)
        if m:
            rows.append((int(m[1], 16), ' '.join((m[2]+m[3]).split())))
    need(rows == [(4*i, PRINTED[name]) for i, name in enumerate(names)], 'decoder coverage or operands')
    return len(rows)


def run(args, source='', strict=True):
    p = subprocess.run(args, input=source, text=True, capture_output=True, timeout=20,
                       env={'PATH':'/usr/bin:/bin', 'LC_ALL':'C'})
    if strict:
        need(p.returncode == 0 and not p.stderr, 'unexpected tool diagnostics: '+p.stderr[:160])
    return p


def profile(cc, target):
    args = [cc, '-target', target]
    p = run([*args, '-###', '-x', 'assembler', '-c', '-', '-o', '/dev/null'], strict=False)
    need(p.returncode == 0, 'clang driver probe')
    line, = [s for s in p.stderr.splitlines() if '"-cc1as"' in s]
    words = shlex.split(line)
    cpu = words[words.index('-target-cpu')+1]
    features = sorted(words[i+1] for i, option in enumerate(words) if option == '-target-feature')
    p = run([*args, '--print-enabled-extensions'], strict=False)
    extensions = sorted(set(re.findall(r'FEAT_\w+', p.stdout)))
    expected = ('apple-a12', '+v8.3a', 23) if target == IOS else ('apple-m1', '+v8.4a', 47)
    need(p.returncode == 0 and cpu == expected[0] and expected[1] in features and
         len(extensions) == expected[2] and {'FEAT_PAuth','FEAT_LSE','FEAT_LRCPC'} <= set(extensions),
         'review target changes')
    return dict(cpu=cpu, features=features, extensions=extensions)


def assembly(names):
    return '.text\n.globl _isa\n_isa:\n' + ''.join(PROBES[n]+'\n' for n in names)


def b32_report(b, path):
    need(run([b/'lipo', '-archs', path]).stdout.strip() == 'arm64e', 'lipo architecture')
    need(run([b/'nm', '-g', path]).stdout.split() == ['0000000000000000', 'T', '_isa'], 'nm symbol')
    header = run([b/'otool', '-hv', path]).stdout.splitlines()[-1]
    need(header.split()[:5] == ['MH_MAGIC_64','ARM64','E','USR00','OBJECT'], 'B32 header')
    p = run([b/'otool', '-tvV', path])
    reason = "can't create arm64 llvm disassembler"
    need(p.stdout.splitlines() == [str(path)+':', '(__TEXT,__text) section', reason],
         'B32 disassembler behavior changed, review required')
    return dict(architecture='arm64e', global_symbol='_isa', header='ARM64 E USR00 OBJECT',
                otool_tvV_exit=p.returncode, decoded=0, diagnostic=reason)


def probe(cc, target, b, folder):
    info = profile(cc, target)
    expected = IOS_REJECT if target == IOS else REJECT
    rejected, decoded = {}, 0
    for key in [*PROBES, 'all']:
        # Use a distinct path for each compile. A failed assembly cannot reuse an old output.
        path = folder / (key+'.o')
        extended = key == 'all'
        names = list(PROBES) if extended else [key]
        p = run([cc, '-target', target, *([EXTRA] if extended else []),
                 '-x', 'assembler', '-c', '-', '-o', path], assembly(names), strict=False)
        if key in expected:
            message = expected[key]
            need(p.returncode == 1 and not path.exists() and not p.stdout and
                 re.findall(r'error: (.+)', p.stderr) == [message], 'rejection drift: '+key)
            rejected[key] = message
            continue
        need(p.returncode == 0 and not p.stdout and not p.stderr, 'assembly: '+key+' '+p.stderr[:120])
        need(build_version(path.read_bytes(), 1) == (*TARGETS[target], 0, []), 'synthetic target drift')
        result = run([LLVM, '-d', '--no-show-raw-insn', '--disassemble-zeroes', path])
        count = decode(result.stdout, names)
        if extended:
            info.update(extended_decoded=count, b32=b32_report(b, path))
        else:
            decoded += count
    need(decoded + len(rejected) == len(PROBES), 'control count')
    return info | dict(default_decoded=decoded, rejected=rejected)


def apple_receipts():
    lines = ['Xcode 26.6','Build version 17F113','23F81a',
             'Apple clang version 21.0.0 (clang-2100.1.1.101)',
             'Target: x86_64-apple-darwin25.6.0','Homebrew LLVM version 20.1.8']
    runs = (52076903323, 52109868284)
    for number in runs:
        with zipfile.ZipFile(ARCHIVE/f'link-{number}.zip') as archive:
            entries = [i for i in archive.infolist() if i.filename == 'base-inputs']
            need(len(entries) == 1 and entries[0].file_size == 951, 'version receipt')
            data = archive.read(entries[0])
        need(sha256(data).hexdigest() == BASE_INPUTS and set(lines) <= set(data.decode().splitlines()),
             'Apple receipt drift')
    return dict(link_runs=runs, base_inputs_sha256=BASE_INPUTS, version_lines=lines,
                sample_probe_on_apple=False)


def recovery(path):
    """Explicit opt-in. Recheck build metadata, reuse the sealed aggregate for ISA counts."""
    from pid1_trace.entry_profile import identify
    from root_path.volume import open_tree
    from .verify_samples import verify
    inventory = json.loads(checked(path, SAMPLES))
    verify(inventory)
    figures = {}
    with open_tree() as (tree, meta):
        need(meta['sha256'] == inventory['volume_sha256'], 'different recovery volume')
        for name, kind in ((DYLD, 7), (INIT, 2)):
            row = inventory['images'][name]
            blob = tree.read(name, tree.find(name), binary=True)
            identify(blob, name)
            need(row['file_sha256'] == sha256(blob).hexdigest(), 'different image')
            start, length = unpack_from('>2I', blob, 16)
            version = build_version(memoryview(blob)[start:start+length], kind)
            need(version == (1, 0x1b0300, 0x1b0300, [(3, 0x6a400000)]), 'review Apple build metadata')
            keys = ('from_entry', 'from_all_starts', 'all_words')
            figures[name] = dict(platform='macOS', minimum='27.3', sdk='27.3', tools={'LD':'27200.0.0'},
                                 prefix=row['prefix']['classes'], file_sha256=row['file_sha256'],
                                 unknown_words={k:row[k]['classes'].get('decode_unknown', 0) for k in keys},
                                 seen_from_function_starts=row['from_all_starts']['classes'])
    return dict(aggregate_sha256=SAMPLES, images=figures, apple_receipts=apple_receipts())


def report(archive=None):
    compilers, b, inputs = hosts()
    results = {}
    for name, compiler in compilers.items():
        results[name] = {}
        for target in TARGETS:
            with tempfile.TemporaryDirectory() as temp:
                results[name][target] = probe(compiler, target, b, Path(temp))
    need(results['b31'] == results['ubuntu'], 'review cross-compiler differences')
    return dict(scope='SYNTHETIC_ASSEMBLER_CONTROLS_ONLY', dependencies=inputs, probes=PROBES,
                extended_control=EXTRA, results=results, apple_execution=False, pid1='HOLD',
                compatibility_proven=False, recovery=recovery(archive) if archive else None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--inventory', type=Path, help='Opt in to sealed archive and Apple receipt checks')
    group.add_argument('--source', choices=PROBES, help='Emit one synthetic source without reading any cache')
    args = parser.parse_args()
    if args.source:
        print(assembly([args.source]), end='')
    else:
        print(json.dumps(report(Path(abspath(args.inventory)) if args.inventory else None), sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
