"""Observe the first screen mapping by unmodified delayed-stack XNU on a diskless virtual machine."""
import argparse
import json
import re
from pathlib import Path
import struct
import tempfile

from bootstrap_trace import cold_guest, transition as t
from . import panel_console as text, panel_guest as pg, ramfb as fb, ramfb_guest as vm
from .panel_guest import (ARGS, BASE, ENTRY, HEIGHT, KERNEL, LINK, PA, PAGES, PIXEL,
                          SIZE, STRIDE, TILE, TOP, WIDTH, digest, need)
from .ramfb import BOOT, LATE, ROOT, PAGE
from .compare import EXEC, find_call

LOAD_SHA = 'cf823c2cc6cb9727c94b6b9705dbf262c65fc5974d8d2f849c26700d8952ab8b'
FRAME_SHA = 'e2872660d71c37131c396fca583d11622583e097d77c984cb3530a488ce7199d'


def display(trace):
    raw = trace.blob(BASE, SIZE)
    pg.raster(raw, trace.blob(None, len(pg.PPM)+WIDTH*HEIGHT*3))
    return raw


def delta(before, after):
    need(len(before) == len(after) == SIZE and before[TILE:TILE+32] == PIXEL*8 and
         after[TILE:TILE+32] == bytes(32) and before[:TILE] == after[:TILE] and
         before[TILE+32:] == after[TILE+32:], 'unexpected pixel delta')


def observe(trace, setup, *, console=False):
    receipt, link, plan, region, pcs = setup
    syms = link.symbols
    need(receipt['payload_sha256'] == LOAD_SHA and receipt['frame_sha256'] == FRAME_SHA, 'fixture drift')
    points, states = {}, {}
    screen = syms['_initialize_screen']
    pmap = syms['_pmap_map_bd_with_options']
    mapping = find_call(link, '_initialize_screen', '_ml_io_map_unmappable', 0x400)
    vm_return = find_call(link, '_arm_init', '_arm_vm_init', 0x1000)+4

    def reg(name):
        return int(trace.row[name], 16) if name in trace.row else trace.reg(name)

    def stop(name, pc, *, early=False, step=False, watch=None, op=None, roots=None):
        trace.stop(name, pc, step=step, watch=watch)
        va = pc-PA+LINK if PA <= pc < TOP else pc
        insn = link.read(EXEC, va, 4)
        need(trace.memory(pc,4) == insn and (op is None or insn == struct.pack('<I', op)),
             'wrong instruction at '+name)
        roots_here = tuple(reg(k) for k in ('TTBR0_EL1','TTBR1_EL1','TCR_EL1'))
        if roots is not None:
            need(roots_here == roots and reg('VBAR') == syms['_ExceptionVectorsBase'],
                 'wrong translation regime at '+name)
        need(reg('SCTLR') & 0x1005 == (0 if early else 0x1005), 'unexpected translation at '+name)
        need(trace.memory(BASE+TILE,32) == (PIXEL*8 if early else None), 'raw VA at '+name)
        points[name] = dict(pc=hex(pc), translation=not early)

    def scan(va=0, count=0):
        cache = {}
        def read(pa):
            if pa not in cache:
                cache[pa] = trace.blob(pa, PAGE)
            return cache[pa]
        item = fb.scan_tables(read, reg('TTBR0_EL1'), reg('TTBR1_EL1'), va, count, panel=True)
        points[trace.name].update(item)

    def retained():
        need(digest(display(trace)) == FRAME_SHA, 'frame retention at '+trace.name)
        points[trace.name]['raster'] = 'unchanged'

    stop('entry', ENTRY, early=True)
    need(reg('x0') == ARGS, 'direct XNU argument')
    retained()
    order = list(pcs)
    for i, (name, pc) in enumerate(pcs.items()):
        step = name in cold_guest.STEP
        need(not step or order[i-1] == cold_guest.STEP[name], 'cold branch source')
        stop(name, pc, early=i < order.index('mmu_synced'), step=step)
        row = {k:reg(k) for k in t.REGS}
        bank = 'SP_EL0' if row['cpsr'] & 1 else 'SP_EL1'
        row[bank] = reg(bank)
        if i >= order.index('select_map'):
            row['x21'] = reg('x21')
        if name in ('install_high', 'ret', 'arm_init'):
            row['x0'] = reg('x0')
        if name in ('ret', 'arm_init'):
            row['x30'] = reg('x30')
        states[name] = row
        if name == 'kept_low':
            need(digest(trace.blob(ROOT, 34*PAGE)) ==
                 '0a419a229ad0fa0216ccf1590afcc3387f5dd77d865c73d4e65e9fe8590e35b8',
                 'unexpected bootstrap pool')
        if name in ('before_mmu', 'mmu_synced', 'high_synced', 'arm_init'):
            scan()
        if name == 'arm_init':
            need(trace.u64(LINK+ARGS-PA+0x28) == BASE, 'boot video field')
            retained()
    cold_guest.validate(plan, region, pcs, states)
    stop('arm_vm_init', syms['_arm_vm_init'], roots=(ROOT,ROOT+PAGE,BOOT))
    scan()
    late = TOP, TOP+PAGE, LATE
    for name, pc in (('vm_return', vm_return), ('create_console', syms['_PE_create_console']),
                     ('initialize_screen', screen), ('call_map', mapping)):
        stop(name, pc, roots=late)
        need(trace.u64(syms['_vinfo']+16) == 0 and trace.u64(syms['_kernel_map']) == 0,
             'premature console or kernel mapping')
        scan()
    need((reg('x0'),reg('x1'),reg('x2')) == (BASE,SIZE,7), 'screen mapping arguments')
    va = trace.u64(syms['_virtual_space_start'])
    need(va >= 0xffffff8000000000 and va % PAGE == 0 and va+SIZE < 1 << 64 and
         trace.memory(va,4) is None, 'unreviewed or existing video range')
    stop('map_bd',pmap,roots=late)
    need(tuple(reg('x'+str(i)) for i in range(5)) == (va,BASE,BASE+SIZE,3,0) and
         trace.u64(syms['_virtual_space_start']) == va+SIZE, 'map reservation or attributes')
    stop('first_store', pmap+0x1bc, roots=late, op=0xf9000019)
    slot = reg('x0')
    need(reg('x25') == BASE | fb.FB_BITS and trace.u64(slot) == 0, 'first video PTE operand')
    scan()
    stop('one_page', pmap+0x1c0, roots=late, step=True, op=0xd5033a9f)
    need(trace.u64(slot) == BASE | fb.FB_BITS, 'first video PTE store')
    scan(va, 1)
    stop('before_tlbi', pmap+0x32c, roots=late, op=0xd508831f)
    scan(va, PAGES)
    stop('after_tlbi', pmap+0x330, roots=late, step=True, op=0x14000008)
    stop('before_sync', pmap+0x350, roots=late, op=0xd5033b9f)
    stop('sync_isb', pmap+0x354, roots=late, step=True, op=0xd5033fdf)
    stop('after_sync', pmap+0x358, roots=late, step=True, op=0xaa1603e0)
    scan(va,PAGES)
    stop('map_return', mapping+4, roots=late, op=0xaa0003f4)
    need(reg('x0') == va and trace.u64(syms['_vinfo']+16) == 0, 'mapping return')
    scan(va,PAGES)
    require_samples(trace, va)
    stop('publish',screen+0x270,roots=late,op=0xf9000b3c)
    need(reg('x28') == va and reg('x25') == syms['_vinfo'] and trace.u64(syms['_vinfo']+16) == 0,
         'pending vinfo publication')
    stop('published',screen+0x274,roots=late,step=True)
    need(trace.u64(syms['_vinfo']+16) == va, 'published console address')
    stop('gc_enable',syms['_gc_enable'],roots=late)
    need(trace.u64(syms['_vinfo']+16) == va and trace.u64(syms['_vinfo']+64) == BASE and
         trace.memory(syms['_vinfo'],16) == struct.pack('<4I',HEIGHT,WIDTH,32,STRIDE),
         'unmatched console geometry')
    scan(va,PAGES)
    retained()
    store = syms['_gc_enable']+0x3a4
    stop('pixel_watch',store,roots=late,watch=va+TILE,op=0xad3f8220)
    need(reg('x17')-16 == va+TILE and trace.memory(va+TILE,32) == PIXEL*8, 'console store destination')
    before = display(trace)
    stop('pixel_after',store+4,roots=late,step=True)
    after = display(trace)
    delta(before,after)
    need(trace.memory(va+TILE,32) == bytes(32), 'store readback')
    hashes = digest(before), digest(after)
    extra = {}
    if console:
        del before, after
        stop('paint',syms['_vc_paint_char'],roots=late)
        stop('standalone_hold',syms['_panic'],roots=late)
        scan(va,PAGES)
        extra['console'] = text.verify(trace,link,va,display(trace))
    return dict(scope='DIRECT_TCG_HISTORICAL_GEOMETRY_ONLY', inputs=receipt, mapped_va=hex(va),
                mapped_pages=PAGES, mapped_bytes=SIZE, stage_count=len(points), stages=points,
                cold_stops=len(states), single_store=dict(offset=TILE, bytes=32, pixels=8,
                before_sha256=hashes[0], after_sha256=hashes[1]), full_frame_comparisons=5+int(console), **extra,
                uefi=False, board_access=False, physical_handoff='HOLD', boot_demonstrated=False)


def require_samples(trace, va):
    expected = pg.marker()
    for i in (0, TILE, TILE+95*STRIDE+352, SIZE-32):
        need(trace.memory(va+i, 32) == expected[i:i+32], 'mapped sample at '+hex(i))


def capture(folder, kernel, *, console=False):
    vm.budget(panel=True)
    need(digest(t.QEMU.read_bytes()) == t.QEMU_SHA, 'TCG identity')
    folder.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix='panel-vm-') as d:
        work = Path(d)
        setup = pg.prepare(kernel, work)
        with vm.guest(work,folder,panel=True) as (q,g):
            need(not q.call('query-kvm')['enabled'] and
                 q.call('query-memory-size-summary') == {'base-memory':34 << 30, 'plugged-memory':0},
                 'virtual bank or acceleration')
            trace = fb.Trace(folder, live=(work,q,g), panel=True)
            try:
                report = observe(trace,setup,console=console)
            except Exception:
                fb.write(folder/'incomplete.json',trace.rows)
                print('last observer',trace.name,flush=True)
                raise
    fb.write(folder/'trace.json',trace.rows)
    report.update(command=vm.panel_command(), qemu_sha256=t.QEMU_SHA, budget=vm.budget(panel=True),
                  trace_sha256=digest((folder/'trace.json').read_bytes()))
    fb.write(folder/'result.json',report)
    return digest((folder/'result.json').read_bytes())


def inventory(folder, saved):
    names = {'result.json', 'trace.json', 'qemu.log'}
    for row in saved.values():
        for name, value in row.items():
            if name == 'display' or name.startswith('ram.'):
                need(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value), 'bad observation digest')
                names.add(value+'.z')
    need(set(p.name for p in folder.iterdir()) == names, 'incomplete or extra observation files')
    for name in names:
        path = folder/name
        limit = 34 << 20 if name.endswith('.z') else 1 << 20
        need(not path.is_symlink() and path.is_file() and path.stat().st_size <= limit,
             'unbounded or redirected observation')


def replay(folder, kernel, expected, *, console=False):
    from policy_restore.prelink import _json
    need(folder.is_dir() and not folder.is_symlink(), 'bad observation directory')
    result = _json(folder/'result.json', expected)
    saved = _json(folder/'trace.json',result['trace_sha256'])
    inventory(folder, saved)
    need(('console' in result) == console, 'wrong observation profile')
    trace = fb.Trace(folder, saved, panel=True)
    summary = observe(trace, pg.prepare(kernel), console=console)
    limits = result['budget']
    need(0 < limits['peak'] <= limits['limit'] == vm.PANEL_LIMIT and limits['swap'] == 0 and
         not any(limits['events'][k] for k in ('max','oom','oom_kill')), 'TCG host budget')
    summary.update(command=vm.panel_command(), qemu_sha256=t.QEMU_SHA, budget=limits,
                   trace_sha256=result['trace_sha256'])
    need(trace.rows == saved and json.dumps(summary,sort_keys=True) == json.dumps(result,sort_keys=True),
         'trace or published summary drift')
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('folder',type=Path)
    cli.add_argument('--kernel',type=Path,required=True)
    cli.add_argument('--console',action='store_true',help='continue to the standalone Image4 hold')
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--capture',action='store_true')
    mode.add_argument('--replay',metavar='RESULT_SHA256')
    args = cli.parse_args()
    expected = capture(args.folder, args.kernel, console=args.console) if args.capture else args.replay
    report = replay(args.folder,args.kernel,expected,console=args.console)
    print(report['scope'],report['stage_count'],report['mapped_va'],report['mapped_pages'],expected)


if __name__ == '__main__':
    main()
