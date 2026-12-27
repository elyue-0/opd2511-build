"""Observe strict XNU reading the virtual ADT on an unmodified diskless cold path."""
import argparse
import json
from pathlib import Path
from struct import pack, pack_into, unpack, unpack_from
from tempfile import TemporaryDirectory

from board_entry_memory.check import need, sealed, PAGE, LINK
from bootstrap_trace import full_stacks, transition as t
from build_replay.enforced import platform_inputs as board
from build_replay.intake import checks, files, strict_equal
from policy_restore import final_image
from source_checks import ramfb as fb, ramfb_guest as vm
from source_checks.compare import EXEC, Image, branch, digest
from .check import audit, host, CPU

FREQ = 19_200_000
POSITIVE = ('control', 'optional')
REJECT = ('counter-mismatch', 'dram-base-short', 'dram-size-short')
SCENARIOS = POSITIVE + REJECT
MORE = {'_gPEClockFrequencyInfo', '_gDramBase', '_gDramSize', '_pmap_first_pnum',
        '_ml_timebase_scale_num', '_ml_timebase_scale_den', '_panic', '_pe_identify_machine'}
BASE, DRAM = 0x40000000, 34 << 30


def adt(case):
    need(case in SCENARIOS, 'unknown clock case')
    archive = t.early.HISTORY
    doc = files.document(sealed(archive/'result.json', vm.RECEIPT))
    raw, original = (sealed(archive/name, doc['files'][name]) for name in ('boot_args.bin', 'qemu.adt'))
    tree = audit.parse_adt(original)
    dt, _, _ = audit.sources(audit.WORKSPACE, host.DERIVED)
    need(audit.pack_adt(dt, tree) == original and len(raw) == 1152 and len(original) == 1744
         and unpack_from('<QQQ', raw, 8) == (LINK, vm.PA, 256 << 20)
         and unpack_from('<QI', raw, 96) == (LINK+vm.ARGS-vm.PA+PAGE, len(original))
         and raw[108:].split(b'\0', 1)[0] == b'-noprogress vc-text=1 -v', 'archived virtual arguments')
    cpu = tree[CPU]
    need([cpu[key] for key in ('timebase-frequency', 'bus-frequency', 'clock-frequency')] ==
         [pack('<I', hz) for hz in (FREQ, 24_000_000, 1_000_000_000)], 'control rates')
    if case != 'control':
        del cpu['bus-frequency'], cpu['clock-frequency']
    short = case.removesuffix('-short') if case.endswith('-short') else None
    if case == 'counter-mismatch':
        cpu['timebase-frequency'] = pack('<I', 24_000_000)
    if short:
        tree['/chosen'][short] = tree['/chosen'][short][:4]
    blob = audit.pack_adt(dt, tree)
    length = (1744 if case == 'control' else 1664) - (4 if short else 0)
    need(audit.parse_adt(blob) == tree and len(blob) == length, 'unexpected ADT change')
    for key, offset, value in (('dram-base', 548, BASE), ('dram-size', 592, DRAM)):
        width = 4 if key == short else 8
        if key == 'dram-size' and short == 'dram-base':
            offset -= 4
        field = pack('<Q', value)[:width]
        token = pack('<32sI', key.encode(), width)+field
        need(blob.count(token) == 1 and blob.index(token)+36 == offset and
             tree['/chosen'][key] == field, 'unexpected DRAM property')
    return bytearray(raw), blob


def prepare(kernel, sha256, report, report_sha256, revision, case, platform_inputs):
    need(case in POSITIVE or platform_inputs, 'negative cases require checked platform readers')
    row = files.document(sealed(report, report_sha256))
    checks(row, revision, cold_stacks=True, platform_inputs=platform_inputs)
    declared, product = final_image._product(row, 'standalone')
    need(product['sha256'] == sha256, 'unmatched kernel')
    raw = sealed(kernel, sha256)
    binary = final_image.audit(kernel, expected_sha256=sha256, mode='standalone')
    need(binary['static_match'] and binary['initial_values'] == [1, 1, 1]
         and full_stacks.linked.audit(raw) == declared['cold_start'], 'strict link required')
    link = Image(raw, MORE)
    counter = None
    if platform_inputs:
        counter = link.symbols['_pe_identify_machine'] + board.linked(raw)['cntfrq_offset']
    plan, r, image, areas, _ = full_stacks.inputs(kernel, sha256, 'high')
    off = r['args']-r['pa']
    top = r['pa']+len(image)
    boot, tree = adt(case)
    need(r['pa'] == vm.PA and areas['args'] == (off, len(boot)) and len(image)-off >= 2*PAGE
         and not any(image[off+len(boot):]) and not any(pack('<Q', v) in tree for v in
         (vm.ARGS, vm.ARGS+PAGE, fb.TOP)), 'unexpected loaded layout')
    pack_into('<Q', boot, 32, top)
    pack_into('<QI', boot, 96, LINK+off+PAGE, len(tree))
    image[off:off+len(boot)] = boot
    image[off+PAGE:off+PAGE+len(tree)] = tree
    meta = dict(case=case, platform_inputs=platform_inputs, revision=revision, kernel_sha256=sha256,
                report_sha256=report_sha256, boot_sha256=digest(boot), adt_sha256=digest(tree),
                payload_sha256=digest(image), cntfrq_pc=None if counter is None else hex(counter))
    return meta, plan, r, image, link, boot, tree


def command(region):
    cmd = t.command(region)
    cmd[cmd.index('-machine')+1] += ',gic-version=3'
    cmd[cmd.index('-cpu')+1] += ',cntfrq=19200000'
    return cmd


def clock(trace, s):
    fields = unpack('<25Q', trace.memory(s['_gPEClockFrequencyInfo'], 200))
    ratio = tuple(unpack('<I', trace.memory(s['_ml_timebase_scale_'+name], 4))[0] for name in ('num', 'den'))
    return fields + ratio


def expected(case, platform_inputs):
    need(case in POSITIVE, 'not a successful clock case')
    if case == 'control':
        bus, cpu = 24_000_000, 1_000_000_000
        ratios = (83, 2, 1, 1)
    else:
        bus = cpu = 0
        ratios = (0, 1, 0, 1) if platform_inputs else (0, 2, 1, 0)
    return ((bus, cpu, FREQ, bus, 1, *ratios, FREQ, 0, 0) + (bus,)*3 + (cpu,)*3 + (0,)*7 + (1, 1))


class Trace(fb.Trace):
    def get(self, key, capture):
        if not self.live:
            need(isinstance(self.saved, dict) and isinstance(self.saved.get(self.name), dict)
                 and key in self.saved[self.name], 'missing recorded observation')
        return super().get(key, capture)


def observe(trace, setup):
    meta, plan, r, image, link, boot, tree = setup
    pa, args, top = r['pa'], r['args'], r['pa']+len(image)
    syms, calls = plan['symbols'], plan['call_pc']
    extra = link.symbols
    regs, clocks, memory = {}, {}, {}

    def reg(name):
        return int(trace.row[name], 16) if name in trace.row else trace.reg(name)

    def stop(name, pc, *, step=False, physical=False):
        trace.stop(name, pc, step=step)
        insn = link.read(EXEC, LINK+pc-pa if physical else pc, 4)
        need(trace.memory(pc, 4) == insn, 'instruction drift at '+name)
        need(reg('CNTFRQ_EL0') == FREQ, 'virtual counter rate')
        regs[name] = {key: reg(key) for key in (*t.REGS, 'x0', 'x1', 'x20', 'x23', 'x25', 'x30')}
        if not physical and name != 'vm_return':
            need(reg('TTBR0_EL1') == r['root'] and reg('TTBR1_EL1') == r['root']+PAGE and
                 reg('VBAR') == syms['_ExceptionVectorsBase'] and reg('SCTLR') & 0x1005 == 0x1005
                 and reg('TCR_EL1') == plan['boot_tcr'] and reg('cpsr') & 0x3cf == 0x3c4
                 and LINK+plan['offsets']['_intstack'] <= reg('sp') <= LINK+plan['offsets']['_intstack_top']
                 and reg('sp') % 16 == 0, 'early EL1 context at '+name)
        return unpack('<I', insn)[0]

    def inputs_match(va, data):
        for i in range(0, len(data), 512):
            block = data[i:i+512]
            need(trace.memory(va+i, len(block)) == block, 'loaded input mismatch')

    def sample_dram(name):
        base = trace.u64(extra['_gDramBase'])
        size = trace.u64(extra['_gDramSize'])
        first = unpack('<I', trace.memory(extra['_pmap_first_pnum'], 4))[0]
        memory[name] = [base, size, first]
        need((base, size, first) == (BASE, DRAM, BASE >> 12), 'DRAM values at '+name)

    def rejection():
        case = meta['case']
        stop('input_rejected', extra['_panic'])
        caller = reg('x30')-4
        sp = reg('sp')
        need(trace.memory(caller, 4) == link.read(EXEC, caller, 4) ==
             pack('<I', branch(caller, extra['_panic'])), 'wrong early rejection caller')

        def check_text(va, text):
            expected = text.encode('ascii') + bytes(1)
            need(LINK <= va <= LINK+len(image)-len(expected) and
                 image[va-LINK:va-LINK+len(expected)] == expected and trace.memory(va, len(expected)) == expected,
                 'input diagnostic mismatch')

        if case == 'counter-mismatch':
            file, line = 'pe_identify_machine.c', 137
            fmt = 'OPD2511 counter disagrees with CNTFRQ_EL0'
            address, actual = unpack('<QI4x', trace.memory(sp, 16))
        else:
            key = case.removesuffix('-short')
            file, line = 'arm_init.c', {'dram-base':574, 'dram-size':579}[key]
            fmt = f"%s: Missing or invalid '{key}' entry in the 'chosen' DT node"
            function, address, actual = unpack('<QQI4x', trace.memory(sp, 24))
            check_text(function, 'arm_init')
            need(clocks['pe_return'] == expected('optional', True) and
                 all(trace.u64(extra[name]) == 0 for name in ('_gDramBase', '_gDramSize')),
                 'DRAM published before validation')
        check_text(reg('x0'), fmt + ' @%s:%d')
        check_text(address, file)
        need(actual == line, 'unexpected source line')
        return dict(meta, entry=hex(r['entry']), load_pa=hex(pa), stops=len(trace.rows),
                    rejected_at=dict(file=file, line=line, caller=hex(caller), reason=fmt),
                    virtual_counter_hz=FREQ, physical_handoff='HOLD', pid1='HOLD')

    stop('entry', r['entry'], physical=True)
    need(reg('x0') == args and not reg('SCTLR') & 0x1005, 'physical entry arguments')
    inputs_match(args, boot)
    inputs_match(args+PAGE, tree)
    tcr = pa+plan['tcr_write_offset']
    stop('before_tcr', tcr, physical=True)
    stop('after_tcr', tcr+4, step=True, physical=True)
    need(regs['before_tcr']['x1'] == reg('TCR_EL1') == plan['boot_tcr'] and
         regs['before_tcr']['TCR_EL1'] != plan['boot_tcr'] and reg('x20') == args and
         reg('x23') == pa and reg('x25') == r['root'] and not reg('SCTLR') & 0x1005 and
         reg('VBAR') == pa+plan['offsets']['_LowExceptionVectorBase'] and
         reg('sp') == pa+plan['offsets']['_intstack_top'], 'physical TCR change')
    stop('arm_init_target', syms['_arm_init'])
    need(reg('x0') == LINK+args-pa and reg('x30') == syms['_arm_init'], 'arm_init argument')
    for name in t.early.CALLS:
        if name == '_arm_vm_init' and meta['case'].endswith('-short'):
            return rejection()
        stop(name, syms[name])
        need(reg('x30') == calls[name]+4, 'unexpected call site '+name)
        if name == '_SecureDTInit':
            need((reg('x0'), reg('x1')) == (LINK+args-pa+PAGE, len(tree)), 'SecureDT arguments')
            inputs_match(reg('x0'), tree)
        if name == '_pe_identify_machine':
            need(reg('x0') == syms['_const_boot_args'], 'PE argument')
            if meta['platform_inputs']:
                pc = int(meta['cntfrq_pc'], 16)
                op = stop('cntfrq', pc)
                need(op & ~31 == 0xd53be000 and op & 31 != 31, 'missing counter instruction')
                stop('counter_read', pc+4, step=True)
                need(reg('x'+str(op & 31)) == FREQ, 'CNTFRQ read result')
                if meta['case'] == 'counter-mismatch':
                    return rejection()
            stop('pe_return', calls[name]+4)
            clocks['pe_return'] = clock(trace, extra)
        if name == '_arm_vm_init':
            sample_dram('vm_entry')
            clocks['vm_entry'] = clock(trace, extra)
    stop('vm_return', calls['_arm_vm_init']+4)
    sample_dram('vm_return')
    clocks['vm_return'] = clock(trace, extra)
    transition = t.early.transitions(plan, regs, pa, args, top, len(tree), delayed=True)
    fields = expected(meta['case'], meta['platform_inputs'])
    need(all(row == fields for row in clocks.values()), 'clock comparison '+str(clocks))
    return dict(meta, entry=hex(r['entry']), load_pa=hex(pa), stops=len(trace.rows), transitions=transition, dram=memory,
                fields=list(fields), stable_samples=list(clocks), denominator_valid=fields[8] != 0,
                virtual_counter_hz=FREQ, physical_handoff='HOLD', pid1='HOLD')


def emit(path, data):
    with path.open('x') as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write('\n')


def run(folder, capture, expected_sha256=None, **args):
    if capture:
        t.sparse.budget()
        need(expected_sha256 is None and digest(t.QEMU.read_bytes()) == t.QEMU_SHA, 'TCG capture identity')
    setup = prepare(**args)
    meta, _, r, image, *_ = setup
    if capture:
        folder.mkdir()
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work/'payload.bin').write_bytes(image)
            with t.faults.guest(work, folder, command=command(r)) as (q, g):
                need(not q.call('query-kvm')['enabled'] and q.call('query-memory-size-summary') ==
                     {'base-memory': DRAM, 'plugged-memory': 0}, 'virtual machine')
                g.write64('x0', r['args'])
                g.write64('pc', r['entry'])
                trace = Trace(folder, live=(work, q, g))
                try:
                    result = observe(trace, setup)
                finally:
                    emit(folder/'samples.json', trace.rows)
        record = dict(result=result, samples_sha256=digest((folder/'samples.json').read_bytes()),
                      budget=t.sparse.budget(), qemu_sha256=t.QEMU_SHA)
        emit(folder/'record.json', record)
        expected_sha256 = digest((folder/'record.json').read_bytes())
    saved = files.document(sealed(folder/'record.json', expected_sha256))
    t.sparse.budget_check(saved['budget'])
    data = files.document(sealed(folder/'samples.json', saved['samples_sha256']))
    trace = Trace(folder, data)
    result = observe(trace, setup)
    need(saved['qemu_sha256'] == t.QEMU_SHA and strict_equal(data, trace.rows)
         and strict_equal(result, saved['result']), 'capture or replay drift')
    return dict(result, record_sha256=expected_sha256)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('folder', type=Path)
    p.add_argument('--case', required=True, choices=SCENARIOS)
    p.add_argument('--platform-inputs', action='store_true')
    choice = p.add_mutually_exclusive_group(required=True)
    choice.add_argument('--capture', action='store_true')
    choice.add_argument('--expected-sha256')
    for key in ('kernel', 'report'):
        p.add_argument('--'+key, type=Path, required=True)
    for key in ('sha256', 'report-sha256', 'revision'):
        p.add_argument('--'+key, required=True)
    print(json.dumps(run(**vars(p.parse_args())), sort_keys=True, indent=2))
