"""Replay the public B34/B40 probes with unmodified compilers and original Apple evidence."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory
from textwrap import dedent

from build_replay.catalog import LOGGER, ORDINARY, ROOT, WORK, digest, regular, require
from build_replay.runner import B31, B31_SHA, PROBE, TARGET, validate_pac_object

WORKFLOW = ROOT/'.github/workflows/b34-apple-clang.yml'
B34 = 'cada162a1fda374a39f003c7470e3d816a0288102e69df740af8ccefb960b142'
B40 = '3aa604c1a4cf835a140fab8b016789e8413b3a95fc6eec9343463d9c2a1b4cea'
ARCHIVE = ROOT.parent/'round4/a12/pac'
# Normalized stdout from GitHub job 160809559442. No changes to directives or attributes.
EVIDENCE = {
    'pac-O0.ll': '1394d9a51b116378b9fb7ad15e47b52d3b549ea5285c7c9083803b4c05a1ea74',
    'pac-O0.s': 'cdc06635b2889bb5d6031bf53fcbe132683892ae77812179f989708ff020d7d7',
    'pac-O2.ll': '8bf275a192d7aa32e7ac0e485ea3b810c636d82ec17be0de67cc97c5a400550a',
    'pac-O2.s': '213b101e726ec36ae84bee9e18f634ef201c7406e2c73a986ad35f6593cc91c8',
}
C_INPUTS = {
    'pac.c': 'ec28683fb9eb84d9d82d67badc28ffbd6d786bbd7d86c113498e8ca94f98f58b',
    'types.c': '66e562efee5309c3374321cb2ba208d79cb3cd75672b11e4fe11d8662574e9ac',
    'negative.c': '182f4e49f8bfdc0939792e96fe5fb56e384bd85e76adc8c541017bc3c68b494a',
}
# Apple published these object digests in stdout, not the original objects.
APPLE_OBJECTS = {
    'pac-O0.o': '82af74b723d90bc2328b2f5f47474a6e7ff07b9301ccf5466d9dfbdd64a3004b',
    'pac-O2.o': '684a661992b99af941d5d5d4caec7991ca17c4969aa7f7a116bae1b5e98bc83b',
    'types.o': 'b8949611c9289c6d90987c840fa8dcf975e4a7ccda59eac3cc0d7bed543027be',
}
APPLES = {
    'collection': (ORDINARY, '25abfcdba92c31cc04b493962bdf8ad299609452635fc7670a513b31abe468a2'),
    'standalone': (ORDINARY, 'f9c8e4f5a2c50b4b5723ebd8371dbcdb6669dfdc74ac52e2d927ad55174e7b71'),
    'entrylog': (LOGGER, '08f716faee828e879e0ea7f797e2475310988c4dc8da132ffd8cd3a8a5e75f51'),
}
SOURCES = {
    'libkern/os/base.h': 'a671fc6fc89d3b1bf40bb8580fa8fd6be02e422c5a7453cf9c182e463d1bc240',
    'bsd/sys/ucred.h': '25b62ef73d2cc2c58c5081e4fea84906d4bffeff428d60f9111ed67c280a6f0b',
    'security/mac_process.c': '651d59fdfc0352c15ab7a67e0ea282ed913f499454c02a72995c2b9d5d427541',
}
FUNCTIONS = {
    '_mac_cred_label_init': '4a4a452a06bfc42c5c27fbe27f7946e9293d51def917f321c82eeabfae999579',
    '_mac_cred_label': '2eb65b8751921db79dfb243014bd33bd1820bfe1d7e35dadde810c14fb30bd38',
    '_mac_cred_label_destroy': '86f6e5dea0b893d431a31044549b4f8dbc35a44e50bb3061b84aec33677b675a',
}
TARGET_FLAGS = ['-target', TARGET, '-mkernel']
B34_FLAGS = [*TARGET_FLAGS, '-ffreestanding']
ARITY = "'__ptrauth' qualifier must take between 1 and 3 arguments"
INVALID = "unknown __ptrauth authentication option 'invalid-option-b34'"


def examples(folder):
    require(digest(WORKFLOW) == B34 and digest(PROBE) == B40, 'changed B34/B40 inputs')
    source = WORKFLOW.read_text()
    for name, expected in C_INPUTS.items():
        start = f"cat > {name} <<'EOF'\n"
        require(source.count(start) == 1, 'changed workflow heredoc')
        body = dedent(source.split(start, 1)[1].split('          EOF\n', 1)[0]).encode()
        require(sha256(body).hexdigest() == expected, 'incorrect C input ' + name)
        (folder/name).write_bytes(body)


def ir_body(ir, name):
    hits = re.findall(r'^define[^\n]*@' + re.escape(name) + r'\([^\n]*\).*?^}', ir, re.M | re.S)
    require(len(hits) == 1, 'IR function ' + name)
    return hits[0]


def semantics(ir, assembly):
    """Supplement the historical B34 assertions with key, discriminator and ABI checks."""
    require('target triple = "arm64e-apple-ios27.0.0"' in ir and
            '"ptrauth.abi-version"' in ir and '"probe-stack"="__chkstk_darwin"' in ir and
            '"ptrauth-auth-traps"' in ir, 'Apple IR attributes')
    require(re.search(r'^\s*\.ptrauth_kernel_abi_version 0$', assembly, re.M), 'kernel ABI directive')
    for fn, op, value in [('set_null_auth', 'sign', '0'), ('set_dynamic_auth', 'sign', r'%\d+'),
                          ('get_auth', 'auth', r'%\d+')]:
        body = ir_body(ir, fn)
        blend = re.findall(r'(%\d+) = (?:tail )?call i64 @llvm\.ptrauth\.blend\(i64 %\d+, i64 1234\)', body)
        require(len(blend) == 1 and re.search(r'@llvm\.ptrauth\.' + op + r'\(i64 ' + value +
                r', i32 2, i64 ' + re.escape(blend[0]) + r'\)', body) and
                'br i1' not in body and 'store ptr null' not in body, 'unconditional operation: ' + fn)
    ordinary = ir_body(ir, 'set_null_plain')
    require('store ptr null' in ordinary and '@llvm.ptrauth.sign' not in ordinary, 'plain null control')
    copy = ir_body(ir, 'copy_auth')
    helper = '__copy_assignment_8_8_pa2_1234_anv_0'
    outlined = ('@' + helper + '(') in copy
    if outlined:
        copy = ir_body(ir, helper)
    blends = re.findall(r'(%\d+) = (?:tail )?call i64 @llvm\.ptrauth\.blend\(i64 %\d+, i64 1234\)', copy)
    resign = re.search(r'@llvm\.ptrauth\.resign\(i64 %\d+, i32 2, i64 (%\d+), i32 2, i64 (%\d+)\)', copy)
    require(len(blends) == len(set(blends)) == 2 and resign and list(resign.groups()) == blends and
            'br i1' not in copy, 'address-discriminated copy')
    def asm(name):
        matches = re.findall(r'^_' + re.escape(name) + r':[^\n]*\n.*?;\s*-- End function',
                             assembly, re.M | re.S)
        require(len(matches) == 1, 'assembly function: ' + name)
        return matches[0]

    for fn in ('set_null_auth', 'set_dynamic_auth'):
        require(re.search(r'\bpacda\b.*\bstr\b', asm(fn), re.S), 'missing signed store: ' + fn)
    require(re.search(r'\bautda\b.*\bbrk\b', asm('get_auth'), re.S), 'authenticated load')
    concrete = asm('copy_auth')
    if outlined:
        require(re.search(r'\bbl\s+_' + helper + r'\b', concrete), 'missing copy helper call')
        concrete = asm(helper)
    require(re.search(r'\bautda\b.*\bbrk\b.*\bpacda\b', concrete, re.S), 'copy authentication')
    plain = asm('set_null_plain')
    require(re.search(r'\bstr\s+xzr,', plain) and 'pacda' not in plain, 'ordinary null assembly')
    return 'outlined' if outlined else 'inline'


def history(folder, scratch):
    for name, expected in EVIDENCE.items():
        require(digest(folder/name) == expected, 'changed historical stdout: ' + name)
    verified = {}
    for opt in ('O0', 'O2'):
        src, bc = folder/f'pac-{opt}.ll', scratch/f'pac-{opt}.bc'
        mode = semantics(src.read_text(), (folder/f'pac-{opt}.s').read_text())
        subprocess.run(['llvm-as-22', src, '-o', bc], check=True)
        subprocess.run(['opt-22', '-passes=verify', '-disable-output', bc], check=True)
        verified[opt] = dict(copy=mode, ir_verified=True, bitcode_sha256=digest(bc))
    return verified


def code_receipt(disassembly):
    names = {}
    symbols = re.findall(r'(?m)^[\da-f]+ <(\w+)>:\n((?:[\da-f]+:.*\n)+)', disassembly)
    for symbol, body in symbols:
        require(symbol in FUNCTIONS and symbol not in names, 'wrong ABI symbol')
        rows = re.findall(r'(?m)^[\da-f]+: ([\da-f]{8})\s+([.\w]+)[^\n]*', body)
        instructions = b''.join(bytes.fromhex(word)[::-1] for word, _ in rows)
        require(sha256(instructions).hexdigest() == FUNCTIONS[symbol], 'linked instruction drift: ' + symbol)
        ops = [op for _, op in rows]
        if symbol != '_mac_cred_label':
            require(ops.index('pacda') < ops.index('str'), 'sign before store')
        if symbol != '_mac_cred_label_init':
            require(ops.index('autda') < ops.index('cmp') < ops.index('b.eq') < ops.index('brk'),
                    'authenticated load and trap')
        if symbol == '_mac_cred_label_destroy':
            require(ops.index('brk') < ops.index('pacda') and re.search(
                    r'\bmov\s+x17, #0x0\b[^\n]*\n[^\n]*\n[^\n]*\bpacda\s+x17, x16\b', body),
                    'missing signed literal null')
        names[symbol] = len(rows)
    require(names.keys() == FUNCTIONS.keys(), 'missing linked function')
    return names


def kernel_evidence(work):
    for name, expected in SOURCES.items():
        require(digest(work/'check-devices/xnu'/name) == expected, 'changed XNU input: ' + name)
    results = {}
    for kind, (job, expected) in APPLES.items():
        path = work/'kernel'/job/('mach.opd2511.' + kind)
        require(digest(path) == expected, 'changed frozen kernel')
        with regular(path).open('rb') as stream:
            fields = struct.unpack('<4I', stream.read(16))
        require(fields == (0xfeedfacf, 0x100000c, 0xc0000002, 2), 'unexpected Apple ABI')
        text = subprocess.check_output(['llvm-objdump-22', '-d', '--disassemble-symbols=' +
                                        ','.join(FUNCTIONS), path], text=True)
        results[kind] = dict(cpu_subtype=hex(fields[2]), instruction_counts=code_receipt(text))
    return results


def run(cc, cwd, *args):
    # No linker, device or remote process. Keep all temporary compiler files local.
    env = {k: os.environ[k] for k in ('PATH', 'DEVELOPER_DIR', 'SDKROOT') if k in os.environ}
    env.update(LC_ALL='C', HOME=str(cwd), TMPDIR=str(cwd))
    return subprocess.run([cc, *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=40)


def object_report(path):
    raw = regular(path).read_bytes()
    result = validate_pac_object(raw)
    return dict(object_sha256=result, cpu_subtype=hex(struct.unpack_from('<I', raw, 8)[0]),
                matches_b34_digest=result == APPLE_OBJECTS[path.name] if path.name in APPLE_OBJECTS else None)


def result_for_object(cc, root, source, name, flags):
    result = run(cc, root, *flags, '-c', source, '-o', name)
    if result.returncode == 0:
        return dict(state='COMPILED', **object_report(root/name))
    if name == 'types.o' and 'error: Missing XNU builtins' in result.stderr:
        return dict(state='MISSING_XNU_BUILTINS')
    if ARITY in result.stderr and all(ARITY in line for line in result.stderr.splitlines() if 'error:' in line):
        return dict(state='FOUR_ARGUMENT_QUALIFIER_UNSUPPORTED')
    raise ValueError('unclassified probe failure: ' + result.stderr[:500])


def negative_control(diagnostics, rc):
    require(rc != 0, 'invalid option was accepted')
    errors = [l for l in diagnostics.splitlines() if 'error:' in l]
    require(len(errors) == 1, 'ambiguous negative control')
    if INVALID in errors[0]:
        return 'INVALID_OPTION_REJECTED'
    require(ARITY in errors[0], 'unclassified negative control')
    return 'OPTION_NOT_REACHED'


def compare_compatibility(result):
    return (result['invalid_option'] == 'INVALID_OPTION_REJECTED' and
            result['b34_ir_verified'] == ['O0', 'O2'] and
            set(result['objects']) == {'pac-O0.o', 'pac-O2.o', 'types.o', 'b40.o'} and
            all(obj['state'] == 'COMPILED' and obj['cpu_subtype'] == '0xc0000002'
                for obj in result['objects'].values()))


def compile_probes(cc, scratch):
    scratch.mkdir()
    examples(scratch)
    info = run(cc, scratch, '--version')
    info.check_returncode()
    result = dict(path=str(cc), compiler_sha256=digest(cc.resolve()), version=info.stdout.splitlines()[0],
                  objects={}, b34_ir_verified=[])
    for preferred in ('O0', 'O2'):
        flags = [*B34_FLAGS, '-' + preferred]
        name = f'pac-{preferred}.o'
        current = result_for_object(cc, scratch, 'pac.c', name, flags)
        result['objects'][name] = current
        if current['state'] == 'COMPILED':
            ir, asm = f'pac-{preferred}.ll', f'pac-{preferred}.s'
            run(cc, scratch, *flags, '-S', '-emit-llvm', 'pac.c', '-o', ir).check_returncode()
            run(cc, scratch, *flags, '-S', 'pac.c', '-o', asm).check_returncode()
            semantics((scratch/ir).read_text(), (scratch/asm).read_text())
            result['b34_ir_verified'].append(preferred)
    result['objects']['b40.o'] = result_for_object(cc, scratch, PROBE, 'b40.o',
                                                    [*TARGET_FLAGS, '-O0', '-Werror'])
    result['objects']['types.o'] = result_for_object(cc, scratch, 'types.c', 'types.o',
                                                      [*B34_FLAGS, '-Werror'])
    failed = run(cc, scratch, *B34_FLAGS, '-Werror', '-fsyntax-only', 'negative.c')
    result['invalid_option'] = negative_control(failed.stderr, failed.returncode)
    result['meets_probe_contract'] = compare_compatibility(result)
    return result


def replay_codegen(cc, folder, scratch):
    """Explicit diagnostic only. Some upstream builds reject the Apple stack probe."""
    reports = {}
    for name, expected in EVIDENCE.items():
        src = folder/name
        require(digest(src) == expected, 'wrong codegen fixture')
        obj = name + '.o'
        result = run(cc, scratch, *B34_FLAGS, '-' + name[4:6], '-c', src.resolve(), '-o', obj)
        if result.returncode == 0:
            item = object_report(scratch/obj)
            item['matches_b34_digest'] = item['object_sha256'] == APPLE_OBJECTS[name.rsplit('.', 1)[0]+'.o']
            reports[name] = dict(state='COMPILED', **item)
        elif name.endswith('.ll') and 'Unsupported stack probing method' in result.stderr:
            reports[name] = dict(state='UNSUPPORTED_STACK_PROBE')
        elif (name.endswith('.s') and 'error: unknown directive' in result.stderr and
              '.ptrauth_kernel_abi_version 0' in result.stderr):
            reports[name] = dict(state='UNSUPPORTED_KERNEL_ABI_DIRECTIVE')
        else:
            raise ValueError('unexpected backend error: ' + result.stderr[:350])
    return reports


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive', type=Path, default=ARCHIVE)
    p.add_argument('--work', type=Path, default=WORK)
    p.add_argument('--compiler', type=Path, help='one trusted Clang executable instead of B31 and Ubuntu 22')
    p.add_argument('--probes-only', action='store_true', help='run C probes without Apple evidence or WSL-only tools')
    p.add_argument('--require-compatible', action='store_true', help='exit 2 unless at least one compiler meets all probe checks')
    p.add_argument('--retry-codegen', action='store_true', help='also retry the unmodified Apple IR and assembly inputs')
    args = p.parse_args()
    if args.probes_only and args.retry_codegen:
        p.error('--retry-codegen needs the historical inputs')
    if args.compiler:
        compilers = [args.compiler.absolute()]
    else:
        cc = shutil.which('clang-22')
        require(cc and digest(B31.resolve()) == B31_SHA, 'missing Clang 22 or unverified B31 compiler')
        compilers = [B31, Path(cc)]
    report = dict(compilers=[], physical_handoff='HOLD', apple_job=None,
                  kernel_abi=None, runtime_tested=False, xnu_rebuild_qualified=False)
    with TemporaryDirectory() as work:
        scratch = Path(work)
        if not args.probes_only:
            report['apple_job'] = dict(id=160809559442, evidence=history(args.archive, scratch),
                                       reported_object_sha256=APPLE_OBJECTS)
            report['kernel_abi'] = kernel_evidence(args.work)
        for i, compiler in enumerate(compilers):
            output = scratch/str(i)
            entry = compile_probes(compiler, output)
            if args.retry_codegen:
                entry['apple_input_codegen'] = replay_codegen(compiler, args.archive, output)
            report['compilers'].append(entry)
    report['candidate_found'] = any(row['meets_probe_contract'] for row in report['compilers'])
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.require_compatible and not report['candidate_found']:
        raise SystemExit(2)


if __name__ == '__main__':
    main()
