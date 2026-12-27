"""Read-only bind target ranges for the required recovery dylibs. No pointer writes."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
from typing import NamedTuple

from root_path.volume import INIT, LOADER, check, open_tree
from . import dyld_binding as b, dyld_symbols as symbols, dyld_pages as pages

NAMES = '5ab9a8e13af1e8392b40c8b702a0ddad14bdb3fa0b00df8e0ca72a3acadb076b'
SLOTS = '4f1f43bafed9158454c606f42ac36ab449811ff5469ba4d074b3f00113a428fa'


class Section(NamedTuple):
    name: str
    start: int
    end: int
    zero: bool
    instructions: bool


def sections(data):
    check(len(data) >= 32, 'short provider header')
    count, total = struct.unpack_from('<II', data, 16)
    check(32+total <= len(data) and 0 < count <= total//8, 'load commands')
    pos, spans, parts = 32, [], []
    for _ in range(count):
        check(pos+8 <= 32+total, 'missing command header')
        op, size = struct.unpack_from('<II', data, pos)
        check(size >= 8 and size % 8 == 0 and pos+size <= 32+total, 'load command range')
        if op == 0x19:
            check(size >= 72, 'short provider segment')
            name, start, extent, off, length, maximum, prot, n, _ = struct.unpack_from('<16s4Q4I', data, pos+8)
            end = start+extent
            check(size == 72+n*80 and length <= extent and off+length <= len(data)
                  and start < end <= 1 << 64 and not prot & ~maximum, 'provider segment')
            spans.append((start, end, name.rstrip(b'\0'), off))
            for i in range(n):
                sec, seg, va, amount, source, _, _, _, flags = struct.unpack_from(
                    '<16s16sQQ5I', data, pos+72+i*80)
                check(seg == name and start <= va <= va+amount <= end, 'provider section range')
                label = (seg.rstrip(b'\0')+b','+sec.rstrip(b'\0')).decode('ascii')
                zero = flags & 255 in (1, 12, 18)
                code = bool(flags & 0x80000400)
                check(not code or (prot & 4 and not zero), 'provider section permissions')
                if amount:
                    check((zero and source == 0) or (not zero and source == off+va-start
                          and source+amount <= off+length), 'provider file bounds')
                    parts.append(Section(label, va, va+amount, zero, code))
        pos += size
    check(pos == 32+total and spans and spans[0][0] == spans[0][3] == 0
          and spans[0][2] == b'__TEXT', 'dylib base')
    ordered = sorted(parts, key=lambda s: s.start)
    check(all(x[1] <= y[0] for x, y in zip(spans, spans[1:])) and
          all(x.end <= y.start for x, y in zip(ordered, ordered[1:])), 'overlapping provider range')
    return ordered


def section(parts, value, *, code=False):
    hits = [s for s in parts if s.start <= value < s.end]
    check(len(hits) == 1, 'missing or ambiguous target section')
    item = hits[0]
    if code or item.instructions:
        check(item.instructions and value % 4 == 0 and value+4 <= item.end, 'instruction extent')
    return item


def endpoint(libs, route, name, flags):
    forwarded = renamed = 0
    for path, following in zip(route, route[1:]):
        lib = libs[path]
        item = lib.exports.get(name)
        if item is None:
            check(('reexport', following) in lib.paths, 'wrong implicit re-export')
        else:
            check(item.flags & symbols.REEXPORT and 1 <= item.ordinal <= len(lib.paths) and
                  lib.paths[item.ordinal-1][1] == following, 'wrong explicit re-export')
            forwarded += 1
            renamed += int(bool(item.alias) and item.alias != name)
            name = item.alias or name
    item = libs[route[-1]].exports[name]
    check(not item.ordinal and item.value is not None and item.flags == flags
          and flags in (0, symbols.WEAK_DEF, symbols.RESOLVER), 'unsupported terminal type')
    return name, item, forwarded, renamed


def target(parts, item, addend):
    resolver = bool(item.flags & symbols.RESOLVER)
    check(resolver == (item.auxiliary is not None) and (not resolver or not addend),
          'resolver terminal form')
    sec = section(parts, item.value, code=resolver)
    check(section(parts, item.value+addend) == sec, 'addend crosses section')
    if resolver:
        return sec, section(parts, item.auxiliary, code=True)
    return sec, None


def reference(tool, data, exports):
    proc = subprocess.run([tool, '--macho', '--exports-trie', '-'], input=data,
                          capture_output=True, check=True, timeout=20)
    check(not proc.stderr, 'LLVM export diagnostics')
    return compare(proc.stdout, exports)


def compare(output, exports):
    lines = output.splitlines()
    check(lines[:3] == [b'-:', b'', b'Exports trie:'] and
          len(lines) == 3+len(exports), 'LLVM export count')
    values = []
    for name, item in exports.items():
        if item.ordinal:
            continue
        if item.flags == symbols.RESOLVER:
            extra = b' [resolver=0x%08X]' % item.auxiliary
        else:
            extra = {0:b'', 2:b' [absolute]', symbols.WEAK_DEF:b' [weak_def]'}[item.flags]
        values.append(b'0x%08X  '%item.value + name + extra)
    check(sorted(values) == sorted(line for line in lines[3:] if not line.startswith(b'[re-export] ')),
          'LLVM direct export mismatch')
    return len(values)


def check_slots(_, _blocks, _imports, expected):
    for _, word, imp in expected.values():
        if imp is not None and word >> 63 == 0:
            check(word >> 32 & 0x7ffff == 0, 'additional inline addend')


def collect(media, tool):
    used, parts, slots, references = {}, {}, {}, Counter()
    def visit(path, raw, lib):
        counts, usage, fingerprint = pages.measure(path, raw, lib, check_slots)
        check(counts['unreferenced_rows'] == 0, 'unreferenced import row')
        used[path], slots[path] = usage, fingerprint
        if path not in (INIT, LOADER):
            data = b.selected(raw, path)
            parts[path] = sections(data)
            if tool:
                references['direct_exports'] += reference(tool, data, lib.exports)
                references['dylibs'] += 1
    with open_tree() as (tree, meta):
        libs, optional, _, _ = b.libraries(tree, media, visit_required=visit)
    digest = sha256()
    for path, value in sorted(slots.items()):
        digest.update(path.encode()+b'\0'+bytes.fromhex(value))
    names = b.trace(libs, optional)
    check(digest.hexdigest() == SLOTS and names['row_order_sha256'] == NAMES and
          set(libs) == set(used) and len(parts) == 55, 'unreviewed binding graph')
    return libs, used, parts, meta['sha256'], references


def review(media, *, tools=False):
    tool = None
    if tools:
        from . import dyld_tools
        dyld_tools.validate()
        tool = dyld_tools.LLVM
    libs, used, parts, volume, references = collect(media, tool)
    totals, slots, by_section, init, resolver_pairs = (Counter() for _ in range(5))
    plus, endpoints, providers, fingerprint = [], set(), set(), sha256()
    for path, lib in sorted(libs.items()):
        for row, imp in enumerate(lib.imports):
            count = used[path][row]
            check(count > 0, 'unused bind')
            if imp.ordinal == -3:
                routes = [b.search(libs, name, imp.name) for name in libs if imp.name in libs[name].exports]
                kind = 'weak_lookup_candidate'
            else:
                start = lib.paths[imp.ordinal-1][1] if imp.ordinal else path
                if start not in libs:
                    check(imp.weak and start == b.COMBINE, 'unmeasured required target')
                    totals['outside_optional'] += 1
                    slots['outside_optional'] += count
                    continue
                routes = [b.search(libs, start, imp.name)]
                kind = 'in_graph'
            check(routes and all(routes), "missing export route")
            matches = set()
            for route, flags in routes:
                name, item, hops, aliases = endpoint(libs, route, imp.name, flags)
                matches.add((route[-1], name, item))
            check(len(matches) == 1, 'multiple terminal candidates')
            provider, name, item = matches.pop()
            sec, resolver = target(parts[provider], item, imp.addend)
            category = 'instructions' if sec.instructions else 'zero_fill' if sec.zero else 'file_data'
            by_section[sec.name] += 1
            keys = [kind, category, 'measured']
            if kind == 'in_graph' and hops:
                keys.append('explicit_reexport')
                if aliases:
                    keys.append('renamed_reexport')
            if resolver:
                keys.append('resolver')
                resolver_pairs[(provider, item.value, item.auxiliary)] += 1
            if imp.addend:
                plus.append(dict(client=path, row=row, addend=imp.addend, slots=count, section=sec.name,
                                 provider=provider, original=item.value, adjusted=item.value+imp.addend))
            for key in keys:
                totals[key] += 1
                slots[key] += count
                if path == INIT:
                    init[key] += 1
            providers.add(provider)
            endpoints.add((provider, item.value, item.auxiliary, imp.addend))
            fingerprint.update(json.dumps([path, row, count, provider, name.hex(), item, imp.addend,
                                           sec, resolver], default=lambda x:x.hex(), separators=(',',':')).encode()+b'\n')
    check(totals['measured']+totals['outside_optional'] == 6635 and
          slots['measured']+slots['outside_optional'] == 12559 and init['measured'] == 654,
          'binding coverage')
    return dict(scope='26C5035r recovery arm64e static provider ranges', volume_sha256=volume,
                name_order_sha256=NAMES, slot_layout_sha256=SLOTS, rows=totals, bind_slots=slots,
                provider_dylibs=len(providers), unique_targets=len(endpoints), section_rows=by_section,
                launchd_rows=init, resolver_pairs=len(resolver_pairs), addends=plus,
                reference=references or None, target_records_sha256=fingerprint.hexdigest(),
                runtime=dict(trust_accepted=None, initializers=None, weak_selection=None,
                             resolver_results=None, actual_bindings=None, el0_entry=None),
                pid1='HOLD', physical_handoff='HOLD')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--media', required=True, type=Path)
    cli.add_argument('--tools', action='store_true')
    args = cli.parse_args()
    print(json.dumps(review(args.media, tools=args.tools), indent=2, sort_keys=True))
