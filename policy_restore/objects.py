"""Measure actual preprocessor output and compile unmodified policy excerpts."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import file_digest
from pathlib import Path
import re
import struct
import subprocess

from .configure import environment, flags
from .derive import RETIRED, ROOT, UPSTREAM, checked, digest, need

B31 = ROOT.parent / 'b31-llvm-work/install/bin'
B32 = ROOT.parent / 'b32-tools-work/b32-iqsjf6mo/install/CommandLineTools/usr'
TOOLS = {
    B31 / 'clang': 'e01d984c6a5dc0e76c210802434a4665ca1b0183035e9b8424ae7d17e3577c00',
    B32 / 'bin/mig': '72210518ef314ef0517869283f6fe1cf990844eefaa15e76c007f9b97d4abcdd',
    B32 / 'libexec/migcom': 'ad08c33e340a5a4f22d1273fe137af92853667e6118ac59b220acfab3029436f',
    Path('/usr/bin/llvm-objdump-22'): '9f12aa8cefc7e8df053b8862b181f7d51926d2f6c1f1a9cc75d5cf54b6592b8a',
    Path('/usr/bin/llvm-nm-22'): '2a2ac8b5ef0a8377b696ac133bfbdec82fe0c32942161006af5121b7248d082f',
}
MIG = {
    'resource_notify.h': '1b45d732724dbb321139850c5a7aee6824e214a2939c3f4c7ac2ba7a56467fbe',
    'resource_notify_user.c': '20591845c7a91adbb306fb0a687b9074ff7f795ab079ef0b5c40a892b5be83e3',
}
TARGET = 'arm64e-apple-ios27.0'
ARCH = ['-target', TARGET, '-mcpu=apple-a14', '-ffreestanding', '-mkernel',
        '-mgeneral-regs-only', '-Oz', '-fblocks']
CXX = ['-std=gnu++20', '-fno-exceptions', '-fno-rtti', '-fc++-static-destructors=none',
       '-fptrauth-function-pointer-type-discrimination', '-Wno-c99-designator', '-Wno-reorder-init-list',
       '-Wno-missing-designated-field-initializers']
MACROS = '''__ARM_ARCH_8_2__=1 __ARM_ARCH_8_3__=1 __ARM_ARCH_8_4__=1 __ARM_ARCH_8_5__=1
KERNEL KERNEL_PRIVATE DRIVER_PRIVATE APPLE DEVELOPMENT=1 PRIVATE XNU_KERNEL_PRIVATE ARM64
__APPLE_API_PRIVATE ARM64_BOARD_CONFIG_BCM2837=1 XNU_KERN_EVENT_DATA_IS_VLA=1
CURRENT_MACHINE_CONFIG_LC=arm64 __MACHO__=1'''.split()
PAC = "'__ptrauth' qualifier must take between 1 and 3 arguments"
U = ['bsd/sys/ucred.h:173:20']
M = ['osfmk/ipc/ipc_port.h:160:27', 'osfmk/ipc/ipc_port.h:184:31',
     'osfmk/ipc/ipc_port.h:185:20', 'osfmk/kern/task.h:752:13']
GLOBALS = ('cs_system_enforcement_enable', 'cs_process_enforcement_enable', 'cs_library_val_enable')


def prepare(work):
    for tool, expected in TOOLS.items():
        with tool.open('rb') as handle:
            need(file_digest(handle, 'sha256').hexdigest() == expected, 'tool drift ' + tool.name)
    need((B31 / 'clang').samefile(B31 / 'clang++'), 'C++ driver drift')
    xnu = work / 'xnu'
    folder = work / 'verified_headers/mach'
    folder.mkdir()
    args = ['/bin/bash', '-o', 'pipefail', B32 / 'bin/mig', '-arch', 'arm64e', '-target', TARGET,
            '-I' + str(xnu / 'osfmk'), '-I' + str(xnu), '-DKERNEL', '-D__APPLE_API_PRIVATE', '-novouchers',
            '-DMACH_KERNEL_PRIVATE', '-DKERNEL_USER=1', '-DEXC_SERVER_AUDITTOKEN=1',
            '-DMACH_EXC_SERVER_AUDITTOKEN=1', '-maxonstack', '1024', '-user', 'resource_notify_user.c',
            '-header', 'resource_notify.h', '-server', '/dev/null', '-sheader', '/dev/null',
            xnu / 'osfmk/mach/resource_notify.defs']
    env = dict(environment(work), MIGCC=str(B31 / 'clang'), MIGCOM=str(B32 / 'libexec/migcom'))
    subprocess.run(args, cwd=folder, env=env, check=True, capture_output=True, timeout=30)
    for name, pin in MIG.items():
        checked(folder / name, pin)


def includes(work, group):
    src = work / 'xnu'
    root = UPSTREAM / '.cache/fakeroot'
    kit = root / 'System/Library/Frameworks/Kernel.framework/Versions/A'
    dirs = [work / 'obj' / group / 'DEVELOPMENT', src, work / 'verified_headers',
            UPSTREAM / 'build/availability']
    dirs += [src / d for d in 'osfmk libkern bsd iokit iokit/Kernel pexpert security EXTERNAL_HEADERS libsa'.split()]
    dirs += [UPSTREAM / 'build/xnu/obj/EXPORT_HDRS' / d
             for d in 'iokit osfmk bsd libkern pexpert libsa security san'.split()]
    dirs += [kit / 'PrivateHeaders', kit / 'Headers', root / 'usr/include', root / 'usr/local/include']
    if group == 'osfmk':
        dirs.append(src / 'osfmk/libsa')
    need(all(d.is_dir() for d in dirs), 'missing exported header cache')
    return ['-I' + str(p) for p in dirs]


def check_errors(path, stderr):
    failures = [line.split('/xnu/')[-1] for line in stderr.splitlines() if 'error:' in line]
    expected = M if path.startswith('osfmk/') else U
    need(failures == [where + ': error: ' + PAC for where in expected] and
         'authenticates-null-values' in stderr, 'unexpected compiler diagnostics ' + path)
    return expected


def unit(work, path, settings):
    group = path.split('/')[0]
    dst = work / 'obj' / group / 'DEVELOPMENT'
    cpp = path.endswith('.cpp')
    macros = [*MACROS, settings['target']]
    if path in settings:
        macros.append(settings[path])
    if cpp:
        macros.append('IOASSERT=1')
    args = [B31 / ('clang++' if cpp else 'clang'), *ARCH, *(CXX if cpp else ['-std=gnu11']),
            *['-D' + s for s in macros], *flags(dst), *includes(work, group)]
    source = work / 'xnu' / path

    def invoke(*extra):
        return subprocess.run([*args, *extra, source], cwd=dst, env=environment(work),
                              timeout=45, text=True, capture_output=True)

    pp = invoke('-E', '-P')
    need(pp.returncode == 0 and pp.stdout, 'preprocessing failed ' + path)
    need(not any(word.decode() in pp.stdout for word in RETIRED), 'reviewed exception still present ' + path)
    # Preserve the entire failure report, including every warning. A new diagnostic
    # invalidates the experiment, even if it accompanies an expected PAC error.
    syntax = invoke('-fsyntax-only')
    (work / (Path(path).name + '.log')).write_text(syntax.stderr)
    need(syntax.returncode == 1, 're-evaluate compiler capability ' + path)
    errors = check_errors(path, syntax.stderr)
    normalized = pp.stdout.replace(str(work), '<stage>').replace(str(UPSTREAM), '<exports>')
    return pp.stdout, dict(preprocessed=digest(normalized.encode()), syntax='HOLD', pac_errors=errors,
                           warnings=sum('warning:' in s for s in syntax.stderr.splitlines()))


def one(text, pattern):
    rows = re.findall(pattern, text, re.M)
    need(len(rows) == 1, 'absent or ambiguous preprocessed declaration')
    return rows[0]


def policy(pp):
    privilege = pp['bsd/kern/kern_priv.c'].split('\npriv_check_cred(')[1].split('\n}')[0]
    need('error = mac_priv_check(cred, priv);\n if (error) {\n  goto out;' in privilege and
         privilege.endswith('error = 1;\nout:\n return error;'), 'MACF denial or default EPERM')
    launch = pp['security/mac_process.c'].split('\nmac_proc_check_launch_constraints(')[1].split('\n}')[0]
    need('mpo_proc_check_launch_constraints' in launch and 'mac_error_select(' in launch and
         'return 0;' not in launch and 'return error;' in launch, 'launch hook or error propagation')
    io = pp['iokit/Kernel/IOUserClient.cpp']
    for hook, decision in [('open_service', 'return'), ('open', 'res =')]:
        mark = 'mac_iokit_check_' + hook + '(kauth_cred_get(),'
        need(io.count(mark) == 1, 'IOKit MAC dispatch')
        denial = io.split(mark, 1)[1].split('\n }', 1)[0][:320]
        need(decision in denial and '0x2e2' in denial, 'IOKit rejection')
    need('if (native_exec_denied(vp)) {\n  return 1;\n }' in pp['bsd/kern/kern_exec.c'],
         'existing extra EPERM path lost')
    ubc = pp['bsd/kern/ubc_subr.c']
    start = ubc.index('error = mac_vnode_check_signature(\n')
    end = ubc.index('error = cs_native4k_prepare_measured(vp,')
    need(start < end and 'if (error != 0)' in ubc[start:end][:220] and
         'goto out;' in ubc[start:end][:260] and 'goto out;' in ubc[end:end + 140], 'signature denial')
    checks = ('md->cs_update(&ctx, data, length);', 'if (bcmp(expected, digest, md->cs_size))',
              'md->cs_update(&ctx, data + sub, bytes);', 'md->cs_update(&ctx, buffer, length);',
              'matches = bcmp(expected, digest, md->cs_size) == 0;', 'if (matches) {',
              'md->cs_update(&ctx, buffer + sub,', 'if (bcmp(expected_hash, actual_hash, hashtype->cs_size)')
    cursor = end
    for term in checks:
        cursor = ubc.index(term, cursor) + len(term)
    need('cs_validate_page(vnode,' in pp['osfmk/vm/vm_fault.c'], 'page authentication edge')
    need('STARTUP_SUB_CODESIGNING' in pp['bsd/kern/kern_cs.c'] and
         '__startup_CODESIGNING_entry_cs_init_' in pp['bsd/kern/kern_cs.c'], 'startup registration')


def excerpts(pp):
    # Select complete native definitions and declarations, including the actual
    # compiler attributes. No substitute MACF, PE, panic or credential body.
    priv = [r'^typedef .* __uint32_t;', r'^typedef __uint32_t __darwin_uid_t;',
            r'^typedef __darwin_uid_t uid_t;', r'^typedef struct ucred \*kauth_cred_t;',
            r'^extern uid_t kauth_cred_getuid\(.*;', r'^int mac_priv_check\(.*;', r'^int mac_priv_grant\(.*;',
            r'^int\npriv_check_cred\([^\n]*\n\{\n(?: .*\n|out:\n)*\}']
    cs = [r'^typedef int boolean_t;', r'^__attribute__\(\(__noreturn__.*\nextern void panic\(.*;',
          r'^extern boolean_t PE_parse_boot_argn\(\n(?: .*\n){2} .*;', r'^int cs_debug = .*;',
          r'^int cs_enforcement_panic = .*;', *[r'^int __attribute__.* ' + g + ' = 1;' for g in GLOBALS],
          r'^__attribute__.*\nstatic void\ncs_init\(void\)\n\{\n(?: .*\n)*\}']
    return {label: '\n'.join(one(pp['bsd/kern/kern_' + label + '.c'], pattern)
                             for pattern in patterns) + '\n' for label, patterns in [('priv', priv), ('cs', cs)]}


def inspect(work, name, source):
    target = work / (name + '.o')
    args = [B31 / 'clang', *ARCH, '-std=gnu11', '-Wall', '-Werror', '-c', source, '-o', target]

    if name == 'ioconf':
        args.extend(['-DDRIVER_PRIVATE', '-I' + str(work / 'xnu/bsd')])

    def run(*command):
        return subprocess.check_output(command, cwd=work, env=environment(work), timeout=30, text=True)

    run(*args)
    data = checked(target)
    need(struct.unpack_from('<4I', data) == (0xfeedfacf, 0x100000c, 0x80000002, 1), 'arm64e object header')
    names = run('llvm-nm-22', '-u', '-j', target).splitlines()
    reloc = run('llvm-objdump-22', '-r', target)
    calls = sorted(re.findall(r'^([0-9a-f]+)\s+ARM64_RELOC_BRANCH26\s+(\S+)', reloc, re.M))
    targets = [symbol for _, symbol in calls]
    report = dict(sha256=digest(data), source=digest(checked(source)), imports=sorted(names), calls=targets)
    if name == 'priv':
        need(targets == ['_mac_priv_check', '_kauth_cred_getuid', '_mac_priv_grant'] and
             sorted(names) == sorted(targets), 'privilege dispatch order')
    if name == 'cs':
        need(set(names) == set(targets) == {'_panic', '_PE_parse_boot_argn'}, 'unexpected startup import')
        symbols = run('llvm-nm-22', target)
        offsets = [int(one(symbols, r'^([a-f0-9]+) S _' + g + '$'), 16) for g in GLOBALS]
        raw = run('llvm-objdump-22', '-s', '-j', '__const', target)
        address, values = one(raw, r'^\s*([a-f0-9]+) ((?:[0-9a-f]{8} ){3})')
        need('__DATA,__const' in raw and offsets == [int(address, 16) + i for i in (0, 4, 8)] and
             struct.unpack('<3I', bytes.fromhex(values)) == (1, 1, 1), 'mandatory startup defaults')
        report['initial_values'] = dict.fromkeys(GLOBALS, 1)
    if name == 'ioconf':
        need(len(names) == 11, 'BSD device table references')
    return report


def measure(work, pins, settings):
    prepare(work)
    paths = sorted(path for path in pins['files'] if path.endswith(('.cpp', '.c')))
    need(len(paths) == 11, 'translation unit inventory')
    with ThreadPoolExecutor(max_workers=2) as pool:
        pairs = list(pool.map(lambda name: unit(work, name, settings), paths))
    pp = dict(zip(paths, (pair[0] for pair in pairs), strict=True))
    policy(pp)
    objects = {}
    for label, text in excerpts(pp).items():
        path = work / (label + '.c')
        path.write_text(text)
        objects[label] = inspect(work, label, path)
    objects['ioconf'] = inspect(work, 'ioconf', work / 'obj/bsd/DEVELOPMENT/ioconf.c')
    units = dict(zip(paths, (pair[1] for pair in pairs), strict=True))
    return dict(units=units, source_objects=objects, mig=MIG,
                compiler_errors=sum(len(row['pac_errors']) for row in units.values()),
                compiler_diagnostic=PAC)
