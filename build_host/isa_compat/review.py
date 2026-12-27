"""Read-only comparison of archived Android disclosures and two recovery arm64e images."""
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import unpack_from
import subprocess

from . import aarch64 as isa
from .aarch64 import need

CPUINFO = 'a01442cb5e0c7d7f572e2dd342474545287e77f57d22d0c7bd0ae407638d2edd'
OPPO = 'f2684f691d2d585064cdb3aa5c1087b53943b946'
COMM = 'a45cefa97bbd12e2c73df3fef70e92c567c09b8cd58f7f0124bd1665bd3010e9'
REGS = '6034310e47ffc5a127fde6ba4fc61c0669b2fffec146cfcb36beb920b2ff3525'
OBJDUMP = '9f12aa8cefc7e8df053b8862b181f7d51926d2f6c1f1a9cc75d5cf54b6592b8a'
CONFIG = ('LSE_ATOMICS', 'PTR_AUTH', 'PTR_AUTH_KERNEL', 'BTI', 'BTI_KERNEL',
          'MTE', 'POE', 'SVE', 'SME')


def checked(path, pin):
    need(path.resolve() == path and path.is_file(), 'nonregular or redirected input')
    data = path.read_bytes()
    need(sha256(data).hexdigest() == pin, 'source drift: ' + path.name)
    return data.decode()


def advertised(cpuinfo, android):
    names = re.findall(r'\[KERNEL_HWCAP_(\w+)\]\s*=\s*"(\w+)",', cpuinfo)
    fields = {label for _, label in names}
    need(len(fields) == len(names) == 96 and len(dict(names)) == 96 and
         'if (cpu_have_feature(j))' in cpuinfo and 'ARRAY_SIZE(hwcap_str)' in cpuinfo,
         'unexpected vendor HWCAP table')
    rows = [line.split() for line in re.findall(r'^Features[ \t]*:[ \t]*(.*)$', android, re.M)]
    need(len(rows) == 8 and all(row == rows[0] for row in rows), 'inconsistent feature disclosure')
    common = set(rows[0])
    need(len(common) == len(rows[0]) == 55 and common <= fields, 'feature count or vocabulary')
    return dict(common=sorted(common), vendor_names_not_advertised=sorted(fields-common),
                processor_rows=len(rows), vendor_source=OPPO, vendor_cpuinfo_sha256=CPUINFO,
                per_core_capabilities_known=False, auxv_observed=False)


def config(image):
    size, = unpack_from('<I', image, 8)
    raw = image[4096:4096+size]
    need(raw.count(b'IKCFG_ST') == raw.count(b'IKCFG_ED') == 1, 'config bounds')
    lines = gzip.decompress(raw.split(b'IKCFG_ST', 1)[1].split(b'IKCFG_ED', 1)[0]).decode().splitlines()
    settings = {}
    for suffix in CONFIG:
        key = 'CONFIG_ARM64_' + suffix
        on, off = key+'=y', '# '+key+' is not set'
        need(lines.count(on) + lines.count(off) == 1, 'unknown kernel setting')
        settings[key] = on in lines
    return settings


def xnu(work, registers):
    arm = work/'check-devices/xnu/osfmk'
    comm = checked(arm/'arm/commpage/commpage.c', COMM)
    regs = checked(arm/'arm64/proc_reg.h', REGS)
    measured = {}
    for feature, key, field in (('ECV', 'MMFR0', 'ECV'), ('LSE2', 'MMFR2', 'AT'),
                                ('DIT', 'PFR0', 'DIT'), ('AdvSIMD', 'PFR0', 'AdvSIMD')):
        name = 'ID_AA64' + key + '_EL1'
        prefix = name + '_' + field
        shift, = re.findall(r'^#define\s+'+prefix+r'_OFFSET\s+(\d+)$', regs, re.M)
        need(prefix+'_MASK' in comm, 'commpage condition changed')
        measured[feature] = (int(registers[name], 0) >> int(shift)) & 15
    absent = ['ID_AA64'+key+'_EL1' for key in ('ISAR0', 'ISAR1', 'ISAR2', 'PFR1')]
    need(not set(absent).intersection(registers), 'review new B8 CPU fields')
    checks = {'LSE':'ISAR0_EL1_ATOMIC', 'SHA512':'ISAR0_EL1_SHA2',
              'LRCPC':'ISAR1_EL1_LRCPC', 'PAuth':'ISAR1_EL1_API',
              'SB':'ISAR1_EL1_SB', 'BTI':'PFR1_EL1_BT'}
    for feature, key in checks.items():
        pattern = 'ID_AA64'+key+r'_MASK\)\s*>=\s*ID_AA64\w+\)\s*\{\s*gARM_FEAT_'+feature+r'\s*=\s*1;'
        need(re.search(pattern, comm), 'XNU feature declaration ' + feature)
    return dict(commpage_source_sha256=COMM, register_source_sha256=REGS,
                b8_field_values=measured, b8_absent=absent, xnu_source_conditions=checks,
                xnu_runtime_capabilities_observed=False)


def inputs():
    from board_timing import android_power as ap
    from entry_cpu import profile
    from physical import check as archive
    work = ap.mem.WORK
    phase = ap.archive(ap.PHASE, ap.PHASE_SHA, 'files')
    cpu = phase('cpuinfo.txt')
    need(sha256(cpu).hexdigest() == profile.PHASE0, 'CPU archive drift')
    text = checked(work.parent/'round4/a09/oppo/2/arch/arm64/kernel/cpuinfo.c', CPUINFO)
    report = advertised(text, cpu.decode('ascii'))
    env = archive.read(archive.B28/'evidence/reservation-adjudication.json', archive.RANGES)
    digest = env['source_hashes']['upload/bootenv.json']
    registers = archive.read(archive.B8/'bootenv.json', digest)['cpu']['registers']
    report.update(profile.android(cpu, int(registers['MIDR_EL1'], 0)))
    boot = ap.archive(ap.STOCK, ap.STOCK_SHA, 'images')('boot')
    k = ap.kernel(boot, phase('HARDWARE_SUMMARY.txt').decode())
    report.update(stock_uname=k['uname'], stock_boot_sha256=sha256(boot).hexdigest(),
                  compiled_options=config(boot))
    return report, xnu(work, registers) | {'b8_sha256': digest}


def compare(classes, common):
    names = set(classes)
    known = {isa.HWCAP[k] for k in names if k in isa.HWCAP}
    return dict(android_disclosed=sorted(known & common), android_not_disclosed=sorted(known-common),
                no_mapping=sorted(names - isa.HWCAP.keys() -
                                  {'other', 'A64_base', 'software_trap', 'undefined_encoding', 'decode_unknown'}))


def review():
    from pid1_trace.entry_profile import identify
    from root_path.volume import open_tree
    android, source = inputs()
    need(sha256(Path(isa.LLVM).read_bytes()).hexdigest() == OBJDUMP, 'unreviewed disassembler')
    version = subprocess.check_output([isa.LLVM, '--version'], text=True, timeout=10).splitlines()[0]
    need(version == 'Ubuntu LLVM version 22.1.8', 'disassembly version')
    common, images = set(android['common']), {}
    with open_tree() as (tree, meta):
        for path in (isa.DYLD, isa.INIT):
            blob = tree.read(path, tree.find(path), binary=True)
            profile = identify(blob, path)
            result = isa.image(blob, path, profile)
            for key in ('prefix', 'from_entry', 'from_all_starts', 'all_words'):
                scope = result[key]
                scope['comparison'] = compare(scope['classes'], common)
            images[path] = result
    return dict(status='STATIC_ISA_INVENTORY_ONLY', release='26C5035r', first_image=isa.DYLD,
                decoder=version, decoder_sha256=OBJDUMP, volume_sha256=meta['sha256'],
                android=android, xnu=source, images=images, compatibility_proven=False,
                guest_executed=False, pid1='HOLD', physical_handoff='HOLD')


if __name__ == '__main__':
    print(json.dumps(review(), sort_keys=True, indent=2))
