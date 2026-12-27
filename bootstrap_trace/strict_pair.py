"""Relate four completed, separately pinned ArmVirt observations without booting."""
import argparse
import json
from pathlib import Path
import struct

from . import early, linked_stacks, transition as t
from .transition import digest, mem, need, prelog
from chain import stack_switch

ORIGINAL = t.KERNELS['strict']
DELAYED = (mem.WORK/'enforced/52161155235/mach.opd2511.standalone',
           '25823ff329c2b112811f044e6c437ed876562373fc3d4cfaeb82449391726c78')
CASES = {
    'original': (('test-6bpxziwq', 'f7c134ec2c4246aef5860a72a14129a7e616827d8d0c4146ae6487b9ff5e5c6f'),
                 ('test-5rt9skmo', '117c970624429a86649412d15c6f16c834d36a770a8c400ba88f0e4f94b92dde')),
    'delayed': (('test-zhmhm76u', '3005e9a12dc22f11fd14fff9c4deec2346c33eb10679c160a507f55e91a5f16b'),
                ('test-bc40wfjq', 'ca663ffb55c6a3258d381d0ec1b52405634f21d941fc12674230c4b6e72fc14e'))}
HOLD = 'image4 interface not available @kern_trustcache.c:592'
AFTER = ('vm_return', '_kernel_bootstrap', '_vm_mem_bootstrap', '_atm_init', '_machine_init',
         '_clock_init', '_load_context', '_kernel_bootstrap_thread', '_sched_startup', '_PE_init_iokit',
         '_InitIOKit', '_ConfigureIOKit', '_trust_cache_runtime_init', '_panic')


def shape(tree):
    tag = b'random-seed'.ljust(32,b'\0')+struct.pack('<I', 256)
    need(len(tree) == 1744 and tree.count(tag) == 1 and tree[220:256] == tag and
         any(tree[256:512]), 'unexpected ArmVirt device tree')
    return digest(tree[:256]+tree[512:])


def observation(folder, sha, plan, *, delayed, late):
    report = json.loads(mem.sealed(folder/'result.json', sha))
    paths = report['files']
    need(set(paths) == {p.name for p in folder.iterdir()}-{'result.json'} and
         all(p.is_file() and not p.is_symlink() and digest(p.read_bytes()) == paths[p.name]
             for p in folder.iterdir() if p.name != 'result.json'), 'capture contents')
    need(report['kernel_sha256'] == plan['kernel_sha256'] and report['physical_handoff'] == 'HOLD'
         and report['boot_demonstrated'] is False and report['fileset'] is False and
         report['synthetic_fixture'] is False and report['uefi_used'] is report['adt_supplied'] is True
         and tuple(report['c_stages']) == early.CALLS and ('advance' in report) == late and
         ('early_enforcement' in report) != late and ('cold_switch' in report) == (delayed and not late),
         'capture profile')
    tree = (folder/'qemu.adt').read_bytes()
    boot = (folder/'boot_args.bin').read_bytes()
    va, pa, size, top = struct.unpack_from('<4Q', boot, 8)
    args = int(report['args_pa'], 16)
    need(va == mem.LINK and size == mem.WINDOW and len(boot) == mem.ARGS_BYTES and
         struct.unpack_from('<QI', boot, 0x60) == (va+args-pa+mem.PAGE, len(tree)) and
         args+mem.PAGE+len(tree) <= top <= pa+size-mem.PREFIX-8192 and
         digest(tree) == report['adt_va_sha256'], 'boot input')
    root = pa+plan['offsets']['_bootstrap_pagetables']
    mapping, _ = prelog.expected(pa-mem.PREFIX, root)
    buf = bytearray(mem.BOOT_TABLES)
    for address, value in mapping.items():
        struct.pack_into('<Q', buf, address-root, value)
    need(digest(buf) == paths['bootstrap.bin'], 'bootstrap translation bytes')
    keys = ('first_cpu', 'before_tcr', 'after_tcr', 'arm_init_target', *early.CALLS)
    regs = {key:early.registers(folder, key.lstrip('_')) for key in keys}
    row = dict(capture=folder.name, receipt_sha256=sha, boot_sha256=digest(boot),
               adt_without_seed_sha256=shape(tree), tables_sha256=digest(buf),
               initial_sp=hex(regs['before_tcr']['sp']), c_sp=hex(regs['arm_init_target']['sp']),
               arm_init=hex(regs['arm_init_target']['pc']), tcr_write_pc=hex(regs['before_tcr']['pc']))
    if late:
        detail = report['advance']
        need(report['status'] == detail['status'] == 'HOLD' and detail['vm_return_verified'] is True
             and tuple(detail['stages']) == AFTER and detail['stop'] == '_panic'
             and detail['reason'] == detail['panic']['text'] == HOLD and
             detail['panic']['direct_bl'] is True, 'late outcome')
        regs['vm_return'] = early.registers(folder, 'vm_return')
        row['transition'] = early.transitions(plan, regs, pa, args, top, len(tree), delayed=delayed)
        row['panic_caller'] = detail['panic']['caller']
        row['post_vm_stops'] = len(AFTER)
    else:
        enforcement = report['early_enforcement']
        need(enforcement['reads'] == 12 and [w['value'] for w in enforcement['words']] == [1, 1, 1]
             and enforcement['effective_policy_observed'] is False, 'initializer observation')
        row['initializer_reads'] = enforcement['reads']
        if delayed:
            shared = {name:regs[key] for name,key in stack_switch.SHARED.items()}
            state = stack_switch.inputs(mem.sealed(DELAYED[0], DELAYED[1]), json.loads(
                (folder/'audit.json').read_bytes()), pa, args)
            sw = stack_switch.review(state, json.loads((folder/stack_switch.FILE).read_bytes()), shared)
            need(report['cold_switch'] == sw, 'cold switch summary')
            row['banked_sp_stops'] = sw['stops']
    return row, regs


def pair(root, key, selection):
    delayed = key == 'delayed'
    file, sha = selection
    p = early.plan(file, sha)
    need(p['startup_writes_oslar'] is (not delayed), 'wrong entry variant')
    if delayed:
        linked_stacks.audit(mem.sealed(file, sha))
    records = [observation(root/name, pin, p, delayed=delayed, late=bool(i))
               for i, (name, pin) in enumerate(CASES[key])]
    (a, ra), (b, rb) = records
    fields = ('pc', 'sp', 'VBAR', 'SCTLR', 'ESR_EL1', 'TCR_EL1', 'TTBR0_EL1', 'TTBR1_EL1')
    for stage in ('before_tcr', 'after_tcr', 'arm_init_target', *early.CALLS):
        need(all(ra[stage][k] == rb[stage][k] for k in fields), 'early register disagreement '+stage)
    need(a['boot_sha256'] != b['boot_sha256'], 'distinct early and continuation args required')
    return dict(kernel_sha256=sha, writes_oslar=p['startup_writes_oslar'], early=a, continuation=b)


def review(root):
    old = pair(root, 'original', ORIGINAL)
    new = pair(root, 'delayed', DELAYED)
    rows = [r[s] for r in (old,new) for s in ('early','continuation')]
    for field in ('tables_sha256','adt_without_seed_sha256','c_sp'):
        need(len({r[field] for r in rows}) == 1, 'cross-build mismatch '+field)
    for phase in ('early','continuation'):
        need(old[phase]['boot_sha256'] == new[phase]['boot_sha256'], 'boot argument mismatch')
    left, right = old['continuation'], new['continuation']
    for field in ('post_vm_tcr','vm_roots','bootstrap_roots','stack_samples_below_top'):
        need(left['transition'][field] == right['transition'][field], 'VM transition mismatch')
    need(left['initial_sp'] == left['c_sp'] and right['initial_sp'] != right['c_sp'], 'switch position')
    return dict(scope='four standalone ArmVirt observations', original=old, delayed=new,
                terminal=HOLD, physical_handoff='HOLD', pid1='HOLD', kernel_boot_complete=False,
                message='no fileset or user processes in these guests')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--chain', type=Path, default=mem.ROOT/'chain')
    print(json.dumps(review(cli.parse_args().chain), sort_keys=True, indent=2))
