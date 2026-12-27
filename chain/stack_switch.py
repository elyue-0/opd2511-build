"""Observe only the reviewed strict cold switch in the diskless ArmVirt chain."""
import json
from pathlib import Path

from bootstrap_trace import cold_guest as c, linked_stacks as linked
from bootstrap_trace.transition import REGS, VECTOR_BYTES, aliases, digest, mem, need
from build_replay.intake.files import document, ordinary

FILE = 'cold-switch.json'
FIRMWARE_SCTLR = 0x30d00988
SHARED = {'first': 'first_cpu', 'tcr': 'before_tcr', 'arm_init': 'arm_init_target'}
ALIASES = ('mmu_synced', 'high_synced', 'arm_init')


def inputs(raw, meta, pa, args):
    need(digest(raw) == meta['sha256'] and int(meta['image_base'], 16) == mem.LINK and
         meta['undefined'] == 0 and meta['tg0_bytes'] == meta['tg1_bytes'] == mem.PAGE,
         'wrong cold image')
    audit = linked.audit(raw)
    syms = linked.Image(raw, linked.SYMBOLS | {'_intstack', '_excepstack'}).symbols
    off = {name: va-mem.LINK for name, va in syms.items()}
    p = dict(symbols=syms, offsets=off, boot_tcr=int(meta['boot_tcr'], 16))
    r = dict(pa=pa, args=args, root=pa+off['_bootstrap_pagetables'])
    origin = pa + off[linked.FIRST]-4
    pcs = {name: origin+delta for name, delta in c.POINTS.items()}
    pcs['arm_init'] = syms['_arm_init']
    need(pcs['tcr'] == int(meta['tcr_write_va'], 16)-mem.LINK+pa and
         pcs['arm_init'] == int(meta['arm_init_va'], 16), 'cold switch stops')
    areas = dict(low=(off['_LowExceptionVectorBase'], VECTOR_BYTES),
                 high=(off['_ExceptionVectorsBase'], VECTOR_BYTES),
                 cold=(off[linked.FIRST], audit['bytes']-4), args=(args-pa, mem.ARGS_BYTES))
    for name in ('_intstack', '_excepstack'):
        start = off[name]
        need(start % mem.PAGE == 0 and off[name+'_top']-start == 16384, 'cold stack size')
        areas[name] = start, 16384
    return p, r, pcs, areas, audit


def sample(g, q, rows, pcs, name):
    need(q.call('query-status')['running'] is False and name == list(pcs)[len(rows)], 'cold sample order')
    fields = (*REGS, 'x0', 'x21', 'x30')
    row = {key: g.read(key) for key in fields}
    bank = 'SP_EL0' if row['cpsr'] & 1 else 'SP_EL1'
    row[bank] = g.read(bank)
    need(row['pc'] == pcs[name], 'wrong cold stop ' + name)
    rows[name] = row


def advance(g, q, rows, state, until, payload):
    _, r, pcs, areas, _ = state
    while len(rows) < list(pcs).index(until):
        name = list(pcs)[len(rows)]
        if name in c.STEP:
            need(next(reversed(rows)) == c.STEP[name], 'cold branch source')
            g.step()
        else:
            g.until(pcs[name])
        sample(g, q, rows, pcs, name)
        if name in ALIASES:
            aliases(g, r, payload, areas)
    g.until(pcs[until])


def review(state, rows, shared):
    p, r, pcs, _, audit = state
    for name, row in rows.items():
        bank = 'SP_EL0' if row['cpsr'] & 1 else 'SP_EL1'
        need(set(row) == {*REGS, bank, 'x0', 'x21', 'x30'} and
             all(type(v) is int and 0 <= v < 1 << 64 for v in row.values()), 'cold register schema')
    for name in SHARED:
        for key in (*REGS, 'x0', 'x21', 'x30'):
            need(rows[name][key] == shared[name][key], 'cold chain snapshot ' + name)
    c.validate(p, r, pcs, rows, initial_sctlr=FIRMWARE_SCTLR)
    need(rows['first']['x0'] == r['args'] and rows['tcr']['x30'] == pcs['arm_init'] and
         rows['tcr']['x21'] == 0, 'cold argument drift')
    return dict(linked_instructions=audit, stops=len(pcs), single_steps=len(c.STEP),
                sctlr_before=hex(rows['first']['SCTLR']), sctlr_after=hex(rows['mmu_synced']['SCTLR']),
                interrupt_pa=hex(rows['mmu_synced']['sp']), interrupt_va=hex(rows['stacks_kva']['sp']),
                exception_pa=hex(rows['mmu_synced']['SP_EL1']), exception_va=hex(rows['exception_kva']['sp']),
                vector_pa=hex(rows['mmu_synced']['VBAR']), vector_va=hex(rows['high_synced']['VBAR']),
                exception_delivery_checked=False, physical_handoff='HOLD')


def finish(g, q, rows, state, payload, folder, shared):
    _, r, pcs, areas, _ = state
    sample(g, q, rows, pcs, 'arm_init')
    aliases(g, r, payload, areas)
    result = review(state, rows, shared)
    with (folder/FILE).open('xb') as f:
        f.write((json.dumps(rows, sort_keys=True, indent=2)+'\n').encode())
    return result


def verify(folder, report, kernel, meta, pa, args, shared):
    state = inputs(Path(kernel).read_bytes(), meta, pa, args)
    with ordinary(folder/FILE, 65536) as f:
        rows = document(f.read())
    expected = review(state, rows, shared)
    need(json.dumps(expected, sort_keys=True) == json.dumps(report['cold_switch'], sort_keys=True),
         'cold switch evidence drift')
