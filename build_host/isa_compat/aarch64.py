"""Static ISA inventory for two hash-checked, first-slice arm64e executables.

No indirect target resolution, emulation, source modification, or binary export.
"""
from collections import Counter
import re
from struct import unpack_from
import subprocess

LLVM = '/usr/bin/llvm-objdump-22'
DYLD, INIT = '/usr/lib/dyld', '/sbin/launchd'
SECTIONS = {DYLD: {'__text': 170383}, INIT: {'__text': 94421, '__auth_stubs': 2288}}
OP = re.compile(r'\s*([0-9a-f]+):\s+(\S+)(.*)')
REG = re.compile(r'\bS\d+_\d+_C\d+_C\d+_\d+\b', re.I)
VEC = re.compile(r'\b[vq]\d+\b')
FP = re.compile(r'\b[sdh]\d+\b')
DIRECT = {'b', 'bl'}
TEST = {'cbz', 'cbnz', 'tbz', 'tbnz'}
CALL = {'blr', 'blraa', 'blraaz', 'blrab', 'blrabz'}
END = {'ret', 'retab', 'retaa', 'br', 'braa', 'braaz', 'brab', 'brabz',
       'udf', 'brk', 'hlt', '<unknown>', 'cbgt'}
PA_HINT = {'pacibsp', 'autibsp', 'pacia1716', 'pacib1716'}
PA_BRANCH = {'retab', 'blraa', 'blraaz', 'braa', 'braaz'}
TAGS = {
    'FEAT_MTE': {'irg', 'stg', 'ldg', 'subg'},
    'FEAT_SVE': {'ldff1b', 'ldff1h', 'stnt1h', 'cmpeq', 'cmphi'},
    'FEAT_LSE': {'cas', 'cash', 'casa', 'casl', 'casal', 'ldadd', 'ldaddal', 'ldumaxah', 'swpl'},
    'FEAT_LRCPC': {'ldapr', 'ldaprb'},
    'FEAT_S1POE2': {'tchangeb', 'tchangef'},
    'FEAT_LSUI': {'sttp'}, 'FEAT_CMPBR': {'cbgt'}, 'FEAT_SB': {'sb'}, 'FEAT_BTI': {'bti'},
    'PAuth_hint': PA_HINT, 'PAuth_transfer': PA_BRANCH,
    'PAuth_data_or_code': {'autda', 'autdb', 'autia', 'autib', 'pacda', 'pacdb',
                           'pacia', 'paciza', 'xpaci', 'xpacd'},
    'decode_unknown': {'<unknown>'}, 'undefined_encoding': {'udf'},
    'software_trap': {'brk', 'svc'}, 'cache_operation': {'dc'},
}
CATEGORY = {op: kind for kind, names in TAGS.items() for op in names}
HWCAP = {
    'FEAT_MTE': 'mte', 'FEAT_LSE': 'atomics', 'FEAT_LRCPC': 'lrcpc', 'FEAT_BTI': 'bti',
    'PAuth_hint': 'paca', 'PAuth_transfer': 'paca', 'PAuth_data_or_code': 'paca',
    'FEAT_SB': 'sb', 'FEAT_ECV': 'ecv', 'FEAT_DIT': 'dit', 'FEAT_SVE': 'sve',
    'SHA1': 'sha1', 'SHA256': 'sha2', 'SHA512': 'sha512', 'AdvSIMD': 'asimd', 'FP': 'fp',
}


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def classify(op, operands):
    if op in CATEGORY:
        return CATEGORY[op]
    if op in ('mrs', 'msr'):
        if REG.search(operands):
            return 'opaque_system_register'
        reg = operands.strip().split(', ')[-1 if op == 'mrs' else 0]
        return {'TINDEX_EL0': 'TINDEX', 'DIT': 'FEAT_DIT', 'TCO': 'FEAT_MTE',
                'CNTVCTSS_EL0': 'FEAT_ECV', 'CNTVCT_EL0': 'counter',
                'TPIDRRO_EL0': 'thread_pointer'}.get(reg, 'other_system_register')
    for family in ('sha1', 'sha256', 'sha512'):
        if op.startswith(family):
            return family.upper()
    if VEC.search(operands) or ('.' in op and not op.startswith('b.')) or op == 'movi':
        return 'AdvSIMD'
    if FP.search(operands) or op.startswith('f'):
        return 'FP'
    return 'other'


def function_starts(blob, text):
    """LC_FUNCTION_STARTS is delta-coded from the __TEXT base, an offset here."""
    first, limit = text
    starts, cursor, value, shift = set(), 0, 0, 0
    for i, byte in enumerate(blob):
        need(shift < 35, 'overlong function start')
        value |= (byte & 127) << shift
        if byte & 128:
            shift += 7
            continue
        if value == 0:
            need(starts and shift == 0 and not any(blob[i:]), 'invalid function terminator')
            return starts
        cursor += value
        need(first <= cursor < limit and cursor % 4 == 0, 'function outside text')
        starts.add(cursor)
        value, shift = 0, 0
    raise ValueError('unterminated function starts')


def sections(data, path, vm):
    ncmd, size = unpack_from('<II', data, 16)
    pos, groups, starts, info, data_sizes = 32, {}, set(), [], []
    for _ in range(ncmd):
        cmd, n = unpack_from('<II', data, pos)
        need(n >= 8 and n % 8 == 0 and pos+n <= 32+size <= len(data), 'invalid command')
        if cmd == 0x19:
            name, base, _, off, length, _, prot, count = unpack_from('<16s4Q3I', data, pos+8)
            need(n == 72 + count*80, 'invalid section count')
            if prot & 4:
                need(name.rstrip(b'\0') == b'__TEXT' and base == vm and off == 0 and prot == 5,
                     'unexpected executable segment')
                for j in range(count):
                    sec = pos + 72 + j*80
                    tag, seg, addr, sz, at = unpack_from('<16s16sQQI', data, sec)
                    flags, _, stride = unpack_from('<III', data, sec+64)
                    if not flags & 0x80000400:
                        continue
                    key = tag.rstrip(b'\0').decode('ascii')
                    need(seg == name and key not in groups and at == addr-vm and at % 4 == sz % 4 == 0
                         and 32+size <= at < at+sz <= length <= len(data), 'invalid code section')
                    groups[key] = (at, at+sz)
                    if key == '__auth_stubs':
                        need(stride == 16 and sz % stride == 0, 'stub size')
                        starts.update(range(at, at+sz, stride))
        elif cmd in (0x26, 0x29):
            at, sz = unpack_from('<II', data, pos+8)
            need(n == 16 and at+sz <= len(data), 'bad linkedit command')
            if cmd == 0x26:
                info.append(data[at:at+sz])
            else:
                data_sizes.append(sz)
        pos += n
    counts = {name: (end-begin)//4 for name, (begin,end) in groups.items()}
    need(pos == 32+size and counts == SECTIONS[path] and data_sizes == [0] and len(info) == 1,
         'code or data-in-code drift')
    functions = function_starts(info[0], groups['__text'])
    return groups, functions, starts


def disassemble(data, groups, vm):
    p = subprocess.run([LLVM, '-d', '--disassemble-zeroes', '--no-show-raw-insn', '-'],
                       input=data, capture_output=True, check=True, timeout=45,
                       env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    need(not p.stderr, 'disassembler diagnostic')
    expected = (i for start, stop in sorted(groups.values()) for i in range(start, stop, 4))
    ops, tags = {}, {}
    for line in p.stdout.decode().splitlines():
        m = OP.fullmatch(line)
        if not m:
            continue
        at, op = int(m[1], 16)-vm, m[2]
        need(next(expected, None) == at, 'incomplete or extraneous disassembly')
        ops[at] = op
        tags[at] = classify(op, m[3])
    need(next(expected, None) is None, 'incomplete section coverage')
    return ops, tags


def target(data, at, op):
    word, = unpack_from('<I', data, at)
    width, shift = (26, 0) if op in DIRECT else ((14, 5) if op in ('tbz', 'tbnz') else (19, 5))
    value = (word >> shift) & ((1 << width)-1)
    return at + 4*(value-(1 << width) if value >> (width-1) else value)


def prefix(data, ops, entry):
    """Stop at the first choice, indirect transfer, exception or unknown word."""
    visited = set()
    at = entry
    for _ in range(256):
        need(at in ops and at not in visited, 'entry transfer outside code or cyclic')
        visited.add(at)
        op = ops[at]
        if op in TEST | END | CALL | {'svc'} or op.startswith('b.'):
            return visited, op
        need(op in {'mov', 'and', 'pacibsp', 'stp', 'add', 'sub', 'str', 'adrp', 'ldr', 'b', 'bl'},
             'unreviewed entry instruction')
        at = target(data, at, op) if op in DIRECT else at+4
    raise ValueError('unbounded prefix')


def walk(data, ops, seeds):
    """Count potential direct paths. Assume calls can return, never follow computed targets."""
    todo, seen = list(seeds), set()
    while todo:
        at = todo.pop()
        while at not in seen and at in ops:
            seen.add(at)
            op = ops[at]
            if op in END:
                break
            if op in DIRECT | TEST or op.startswith('b.'):
                todo.append(target(data, at, op))
                if op == 'b':
                    break
            at += 4
    return seen


def summary(points, tags):
    counts = Counter(tags[k] for k in points)
    return dict(words=len(points), classes=dict(sorted(counts.items())))


def image(binary, path, profile):
    vm = int(profile['text_vmaddr'], 16)
    entry = int(profile['unslid_pc'], 16)-vm
    start, length = unpack_from('>II', binary, 16)
    data = binary[start:start+length]
    groups, starts, stubs = sections(data, path, vm)
    ops, tags = disassemble(data, groups, vm)
    initial, stop = prefix(data, ops, entry)
    direct = walk(data, ops, [entry])
    functions = walk(data, ops, starts | stubs | {entry})
    need(initial <= direct <= functions, 'walk mismatch')
    required = summary(initial, tags)
    required['classes']['A64_base'] = required['classes'].pop('other')
    return dict(file_sha256=profile['file_sha256'], subtype=profile['cpu_subtype'],
                entry=profile['source'], section_words=SECTIONS[path], function_starts=len(starts),
                stubs=len(stubs), prefix=required | {'stop': stop},
                from_entry=summary(direct, tags), from_all_starts=summary(functions, tags),
                unclassified_reachability=summary(ops.keys()-functions, tags),
                all_words=summary(ops, tags))
