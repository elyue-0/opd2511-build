"""Passive RAM observations for the local QEMU TCG entry lab.

capture() runs only while stopped. early_panic() may resume a VM stopped at
_panic or _panic_trap_to_debugger. Clear other breakpoints first. No guest
memory or register writes. Inputs are symbol VAs from the exact loaded image.
"""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
from tempfile import TemporaryDirectory

TRACE_INFO_STRING = 0x07020010
RECORD = struct.Struct('<Q32sQIIQ')
CAPACITY = 16384 // RECORD.size
WINDOW = 256 << 20
SYMBOLS = ('_kd_early_buffer _kd_early_index _kd_early_overflow _kd_early_done '
           '_debug_buf_base _debug_buf_ptr _debug_buf_size _PE_kputc '
           '_panic_trap_to_debugger _panic _vsnprintf _paniclog_append_noflush '
           '_kernel_startup_bootstrap _kernel_debug_string_early _kprintf '
           '_msgbuf _smsg_bufc _arm_init _PE_init_platform _SecureDTInit '
           '_ml_parse_cpu_topology _arm_vm_init _kernel_debug_early '
           '_cpu_data_init _kernel_startup_initialize_upto _panic_spin_forever').split()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(raw):
    return sha256(raw).hexdigest()


def decode_kd(raw, n):
    check(0 <= n <= CAPACITY and len(raw) == RECORD.size*n, 'kd_buf bounds')
    events = []
    for i, (ticks, text, arg5, debugid, cpu, unused) in enumerate(RECORD.iter_unpack(raw)):
        item = dict(index=i, ticks=ticks, debugid=hex(debugid))
        if debugid == TRACE_INFO_STRING:
            check(not arg5, 'invalid early event arg5')
            item.update(text=text.partition(b'\0')[0].decode('utf-8', 'replace'),
                        possibly_truncated=b'\0' not in text)
        events.append(item)
    return events


class Memory:
    def __init__(self, g, q, out, stage, pa, base):
        check(q.call('query-status')['running'] is False, 'VM must be stopped')
        check(re.fullmatch('[a-zA-Z0-9_.-]{1,80}', stage), 'invalid stage')
        check((pa is None) == (base is None), 'supply both pa and base')
        if pa is not None:
            check((0x40000000 <= pa <= 0x80000000 - WINDOW or
                   0x108000000 <= pa < 0x108200000 or 0x886000000 <= pa < 0x886200000) and base >= 0xFFFFFFE000000000,
                  'unexpected QEMU RAM window')
        self.g, self.q, self.pa, self.base = g, q, pa, base
        self.out = Path(out).resolve()
        self.stage = stage
        self.report = dict(stage=stage, pc=hex(g.read('pc')), physical_handoff='HOLD',
                           boot_demonstrated=False, reads={},
                           source='QEMU_RSP_VA' if pa is None else 'QEMU_RSP_VA+QMP_PA')

    def inside(self, va, n):
        if self.base is None:
            return 0xFFFFFFE000000000 <= va and va+n <= 1 << 64
        return self.base <= va and va+n <= self.base + WINDOW

    def read(self, va, n, label):
        check(0 < n <= 16384 and self.inside(va, n), 'RAM bounds: ' + label)
        result = b''.join(self.g.memory(va+i, min(512, n-i)) for i in range(0,n,512))
        check(len(result) == n, 'incomplete VA read')
        info = dict(va=hex(va), size=n, sha256=sha(result))
        if self.pa is not None:
            pa = va - self.base + self.pa
            with TemporaryDirectory(dir=self.out) as d:
                p = Path(d)/'physical'
                self.q.call('pmemsave', val=pa, size=n, filename=str(p))
                check(p.read_bytes() == result, 'VA/PA mismatch: ' + label)
            info['pa'] = hex(pa)
        self.report['reads'][label] = info
        return result

    def value(self, va, n, label):
        value = self.read(va, n, label)
        self.report['reads'][label]['hex_bytes'] = value.hex()
        return int.from_bytes(value, 'little')

    def save(self, tag, data):
        name = self.stage + '-' + tag + '.bin'
        with (self.out / name).open('xb') as f:
            f.write(data)
        self.report.setdefault('files', {})[name] = sha(data)

    def commit(self, name):
        with (self.out / (self.stage + '-' + name + '.json')).open('x') as f:
            json.dump(self.report, f, indent=2, sort_keys=True)
            f.write('\n')
        return self.report


def capture(g, q, out, symbols, stage, *, pa=None, base=None):
    """Observe existing XNU RAM at a verified, stopped virtual PC. Missing data stays unknown."""
    ram = Memory(g, q, out, stage, pa, base)
    report = ram.report
    scalars = {'_kd_early_index':4, '_kd_early_overflow':1, '_kd_early_done':1,
               '_debug_buf_base':8, '_debug_buf_ptr':8, '_debug_buf_size':4, '_PE_kputc':8}
    state = {s:ram.value(symbols[s], n, s) for s,n in scalars.items() if symbols.get(s)}
    report.update(state=state, kdebug='SYMBOLS_MISSING', msgbuf='UNAVAILABLE')
    buf, count = symbols.get('_kd_early_buffer'), state.get('_kd_early_index')
    if buf and count is not None:
        check(0 <= count <= CAPACITY, 'early trace count')
        if state.get('_kd_early_done'):
            report.update(kdebug='CLOSED_BUFFER_MAY_BE_FREED')
        elif count:
            data = ram.read(buf, count * RECORD.size, 'kd_early_buffer')
            events = decode_kd(data, count)
            ram.save('kdebug', data)
            report.update(kdebug='EARLY_RECORDS', events=events)
        else:
            report.update(kdebug='EMPTY', events=[])
    if symbols.get('_msgbuf') and symbols.get('_smsg_bufc'):
        hdr = ram.read(symbols['_msgbuf'], 24, 'msgbuf')
        magic, size, writer, reader, pointer = struct.unpack('<iiiiQ', hdr)
        if magic == 0x063061 and pointer == symbols['_smsg_bufc'] and 0 <= writer < size <= (1<<20) and 0 <= reader < size:
            # Only read the valid ring interval. Never follow a dynamically allocated pointer.
            report.update(msgbuf='STATIC', msgbuf_size=size, read_cursor=reader, write_cursor=writer)
            n = min((writer-reader)%size, 16384)
            if n:
                off = (writer - n) % size
                first = min(n, size-off)
                raw = ram.read(pointer+off, first, 'ring1')
                if first < n:
                    raw += ram.read(pointer, n-first, 'ring2')
                ram.save('msgbuf', raw)
                report['msgbuf_tail'] = raw.decode('utf-8','replace')
    return ram.commit('ramlog')


def early_panic(g, q, out, symbols, stage, *, pa=None, base=None):
    """Read the stack-local early panic string at paniclog_append_noflush entry.

    Before advancing, verify the early pre-serial branch. Darwin ARM64 stores
    the first variable argument at [sp]. No assumption about frame pointer
    offsets or specific formatting code generated by the compiler.
    """
    ram = Memory(g, q, out, stage, pa, base)
    entry = g.read('pc')
    check(entry in {symbols.get('_panic'), symbols.get('_panic_trap_to_debugger')}, 'not panic')
    kputc, trap, append = (symbols[k] for k in ('_PE_kputc', '_panic_trap_to_debugger', '_paniclog_append_noflush'))
    check(pa is not None and not ram.value(kputc, 8, 'PE_kputc'), 'not early panic or unchecked RAM')
    if entry != trap:
        g.until(trap)
    check(g.read('pc') == trap and not q.call('query-status')['running'], 'panic trap not reached')
    fmt = g.read('x0')
    caller = g.read('x6')
    sp = g.read('sp')
    g.until(append)
    check(g.read('pc') == append and not q.call('query-status')['running'], 'unexpected panic stop')
    check(ram.read(g.read('x0'), 11, 'panic_prefix') == b'panic: %s\n\x00', 'unexpected log format')
    arg = ram.value(g.read('sp'), 8, 'stack_arg0')
    check(g.read('sp') <= arg and arg+256 <= sp and sp-g.read('sp') <= 16384, 'panic text not in callee stack')
    raw = ram.read(arg, 256, 'formatted_panic')
    data, terminator, _ = raw.partition(b'\x00')
    check(terminator and data, 'missing or empty panic text')
    # Do not persist unrelated bytes beyond the string terminator.
    ram.save('panic', data+terminator)
    ram.report.update(trap=hex(trap), log_call=hex(append), format_va=hex(fmt), caller=hex(caller),
                      text=data.decode('utf-8','replace'), possibly_truncated=len(data)==255,
                      status='EARLY_STACK_TEXT', panic_region_verified=False)
    return ram.commit('panic')
