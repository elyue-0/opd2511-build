"""Mach-O object diagnostics. No relocation, binding, loading, or linking."""
from struct import unpack_from
from inputs import check


def examine(data, descriptors=None):
    magic, cpu, subtype, kind, count, size = unpack_from('<6I', data)
    check((magic, cpu, subtype & 255, kind) == (0xfeedfacf, 0x100000c, 2, 1), 'arm64e MH_OBJECT')
    offset, target, symtab = 32, None, None
    sections = []
    for _ in range(count):
        cmd, length = unpack_from('<II', data, offset)
        check(length >= 8 and offset + length <= 32 + size <= len(data), 'load commands')
        if cmd == 0x32:
            target = unpack_from('<II', data, offset + 8)
        if cmd == 0x2:
            symtab = unpack_from('<4I', data, offset + 8)
        if cmd == 0x19:
            n = unpack_from('<I', data, offset + 64)[0]
            check(length == 72 + n * 80, 'section list')
            for i in range(n):
                pos = offset + 72 + 80 * i
                sections.append(unpack_from('<16s16sQQI', data, pos))
        offset += length
    check(offset == 32 + size and target == (2, 27 << 16) and symtab, 'iOS 27.0 object')
    symoff, n, stroff, ssize = symtab
    check(stroff + ssize <= len(data) and symoff + 16 * n <= stroff, 'symbol table')
    result = {k: set() for k in ('defs', 'weak_defs', 'imports', 'weak_imports', 'local')}
    arrays = {}
    for i in range(n):
        idx, typ, sect, desc, value = unpack_from('<IBBHQ', data, symoff + 16 * i)
        if typ & 0xe0:
            continue
        check(idx < ssize, 'symbol index')
        name = data[stroff+idx:data.index(b'\0', stroff + idx, stroff + ssize)].decode()
        if descriptors is not None:
            descriptors[name] = symoff + 16 * i + 6
        if not typ & 1:
            result['local'].add(name)
            if name in ('__ZL6kIovas', '__ZL6kBytes'):
                check(0 < sect <= len(sections), 'A840 constants section index')
                section, segment, addr, length, start = sections[sect - 1]
                check(section.rstrip(b'\0') == b'__const' and segment.rstrip(b'\0') == b'__TEXT'
                      and addr <= value <= addr + length - 96 and start + length <= len(data),
                      'A840 constant table bounds')
                arrays[name] = unpack_from('<12Q', data, start + value - addr)
        elif typ & 0x0e == 0:
            check(value == 0, 'unexpected common symbol')
            result['imports'].add(name)
            if desc & 0x40:
                result['weak_imports'].add(name)
        else:
            check(typ & 0x0e in (2, 14), 'unexpected definition kind')
            result['defs'].add(name)
            if desc & 0x80:
                result['weak_defs'].add(name)
    return result, arrays


def check_tables(arrays, inputs):
    """Read the compiled provider's two local arrays rather than re-parsing C tokens."""
    bases, sizes = arrays['__ZL6kIovas'], arrays['__ZL6kBytes']
    check(len(bases) == len(sizes) == 12, 'slot count')
    ranges = sorted((a, a + n) for a, n in zip(bases, sizes))
    check(all(0 < a < end <= 1 << 32 and not (a | end) & 4095 for a, end in ranges),
          '4K GPU interval')
    check(all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])), 'overlapping GPU buffers')
    result = {}
    for name, i, base, size in [('sqe', 0, 0x100000, 0x20000), ('aqe', 11, 0x140000, 0x8000)]:
        check((bases[i], sizes[i]) == (base, size), name + ' slot')
        # IcelandGpuPower.cpp copies the payload after the four-byte file header.
        n = inputs['gen80200_' + name + '.fw']['bytes']
        check(4 < n <= size + 4, name + ' payload')
        record = inputs['gen80200_' + name + '.fw']
        check(record['copied_bytes'] == n - 4 and record['capacity'] == size, name + ' archive')
        result[name] = dict(slot=i, capacity=size, payload=n - 4, spare=size - n + 4)
    return dict(bases=bases, sizes=sizes, payloads=result)


def compare(unit, actual):
    for key, field in [('imports', 'imports'), ('exports', 'defs')]:
        values = set(unit[key])
        check(values == actual[field], 'Apple ' + key + ' difference: ' + str(sorted(values ^ actual[field])))


def dependencies(records, kernel, entry):
    """Local objects and M1 are symbol-name candidates only, not KEXT exports."""
    def aggregate(field):
        return set().union(*(r[field] for r in records.values()))

    defs = aggregate('defs')
    multi = {}
    for name in sorted(defs):
        providers = {s: ('weak' if name in r['weak_defs'] else 'strong')
                     for s, r in records.items() if name in r['defs']}
        if len(providers) > 1:
            check(list(providers.values()).count('strong') <= 1, 'duplicate strong definition: ' + name)
            multi[name] = providers
    check(not defs & kernel, 'M1 conflicting definitions: ' + str(sorted(defs & kernel)))

    def tally(group):
        imports = set().union(*(r['imports'] for r in group))
        strong = set().union(*(r['imports'] - r['weak_imports'] for r in group))
        missing = imports - defs - kernel
        return dict(total=len(imports), local_count=len(imports & defs),
                    m1_count=len((imports - defs) & kernel),
                    unmatched_strong=sorted(missing & strong), unmatched_weak_only=sorted(missing - strong),
                    same_spelling_local_only=sorted(missing & aggregate('local')),
                    providers={name: [k for k, r in records.items() if name in r['defs']]
                               for name in sorted(imports & defs)})
    return dict(units=len(records), entry=tally([records[entry]]), group=tally(records.values()),
                multiple_definitions=multi)
