#!/usr/bin/env python3
"""Compare OPD2511 arm64e MH_EXECUTE link products without changing either file.

Only the pinned __thread_starts and 4K DYLD_CHAINED_PTR_ARM64E_KERNEL (7)
encodings are accepted. This checks unrebased pointers, not PAC execution,
split-info semantics, fileset packaging, kernel identity or bootability.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

LINK = 0xfffffff007004000


def check(ok, message):
    if not ok:
        raise ValueError(message)


def parse(data):
    def read(fmt, off):
        return struct.unpack_from("<" + fmt, data, off)

    magic, cpu, abi, kind, count, size, flags, _ = read("8I", 0)
    check((magic, cpu, abi & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 2)
          and not flags & 0x80000000, "expected a thin arm64e MH_EXECUTE input")
    pos, end = 32, 32 + size
    check(end <= len(data) and count <= size // 8, "invalid load command area")
    segments = []
    sections = {}
    thread = chain = split = None
    for _ in range(count):
        cmd, length = read("II", pos)
        check(length >= 8 and length % 8 == 0 and pos + length <= end, "bad load command")
        if cmd == 0x19:
            name, va, vs, off, fs, _, _, ns, _ = read("16s4Q4I", pos + 8)
            name = name.rstrip(b"\0").decode("ascii")
            check(length == 72 + 80 * ns and off + fs <= len(data)
                  and fs <= vs and va + vs <= 1 << 64, "bad segment " + name)
            check(not any(old == name for old, *_ in segments), "duplicate segment " + name)
            # Preserve even empty segments. The chained index refers to original ordinals.
            segments.append((name, va, vs, off, fs))
            for i in range(ns):
                sec, seg, addr, sz, start, _, _, _, attr = read("16s16sQQ5I", pos + 72 + 80*i)
                key = name, sec.rstrip(b"\0").decode("ascii")
                check(seg.rstrip(b"\0").decode("ascii") == name and key not in sections
                      and va <= addr <= addr + sz <= va + vs, "bad section " + repr(key))
                if sz and attr & 255 not in (1, 12, 18):
                    check(off + addr - va == start and start + sz <= off + fs, "bad section range")
                sections[key] = (addr, addr + sz)
                if key == ("__TEXT", "__thread_starts") and sz:
                    check(start == off + addr - va and start + sz <= off + fs, "bad thread table")
                    thread = start, sz
        elif cmd in (0x80000034, 0x1e):
            off, sz = read("II", pos + 8)
            check(length == 16 and sz and off + sz <= len(data), "invalid linkedit command")
            if cmd == 0x80000034:
                check(chain is None, "duplicate LC_DYLD_CHAINED_FIXUPS")
                chain = off, sz
            else:
                check(split is None, "duplicate LC_SEGMENT_SPLIT_INFO")
                split = off, sz
        pos += length
    check(pos == end, "load command area length mismatch")
    check(segments and segments[0][0:2] == ("__TEXT", LINK) and segments[0][3] == 0
          and segments[0][4] >= end, "unexpected OPD2511 link address or __TEXT")
    for ranges in ([(v, v+s) for _, v, s, _, _ in segments if s],
                   [(o, o+f) for _, _, _, o, f in segments if f],
                   [(a, b) for a, b in sections.values() if a < b]):
        ranges.sort()
        check(all(x[1] <= y[0] for x, y in zip(ranges, ranges[1:])), "overlapping Mach-O ranges")
    for record in (chain, split):
        if record:
            check(any(name == "__LINKEDIT" and off <= record[0] and sum(record) <= off + fs
                      for name, _, _, off, fs in segments), "metadata outside __LINKEDIT")
    return segments, sections, thread, chain, split


def starts(data, segments, thread, chain):
    heads = []
    if thread:
        off, size = thread
        check(size >= 8 and size % 4 == 0, "bad __thread_starts size")
        header, = struct.unpack_from("<I", data, off)
        check(header in (0, 1), "bad threaded stride")
        for pos in range(off + 4, off + size, 4):
            ptr, = struct.unpack_from("<I", data, pos)
            if ptr == 0xffffffff:
                break
            heads.append(LINK + ptr)
        return heads, 4 << header, 0

    off, size = chain
    ver, rel, imports, symbols, nimp, _, symfmt = struct.unpack_from("<7I", data, off)
    check(ver == nimp == symfmt == 0 and 28 <= rel <= imports <= symbols <= size,
          "unsupported chained header or nonempty imports")
    base = off + rel
    ns, = struct.unpack_from("<I", data, base)
    check(ns == len(segments) and rel + 4 + 4*ns <= imports, "bad segment starts array")
    count = 0
    for j, (_, va, _, _, fs) in enumerate(segments):
        delta, = struct.unpack_from("<I", data, base + 4 + 4*j)
        if not delta:
            continue
        count += 1
        check(delta >= 4 + 4*ns and rel + delta + 22 <= imports, "bad segment record")
        size, page, fmt, offset, max_valid, pages = struct.unpack_from("<IHHQIH", data, base + delta)
        check(fmt == 7 and page == 4096 and LINK + offset == va and not va % page
              and not max_valid and size == 22 + 2*pages and rel + delta + size <= imports
              and 0 < pages <= (fs + page - 1)//page, "unsupported fixup segment at " + hex(va))
        for i in range(pages):
            head, = struct.unpack_from("<H", data, base + delta + 22 + 2*i)
            if head == 0xffff:
                continue
            check(head < page and i*page + head + 8 <= fs, "bad or multi-start fixup page")
            heads.append(va + i*page + head)
    return heads, 4, count


def walk(path, collection):
    data = path.read_bytes()
    segments, sections, thread, chain, split = parse(data)
    check(bool(chain) == collection and bool(thread) != collection, "wrong fixup type for " + str(path))
    check(not collection or split, "missing split info on collection input")
    heads, stride, nseg = starts(data, segments, thread, chain)
    check(heads, "empty chain start list")
    count = Counter()
    seen, pointers = set(), {}

    def mapping(va):
        for name, addr, sz, off, fs in segments:
            if addr <= va < addr + sz:
                return name, va - addr, off + va - addr, fs
        raise ValueError("unmapped address " + hex(va))

    def location(va, source=False):
        name, offset, pos, fs = mapping(va)
        if source:
            check(offset + 8 <= fs, "pointer outside file at " + hex(va))
        for key, (lo, hi) in sections.items():
            if lo <= va < hi:
                if source:
                    check(va + 8 <= hi, "pointer crossing section at " + hex(va))
                if not source and key == ("__TEXT", "__cstring"):
                    # ld can fold or reorder literals between the two links.
                    check(offset + hi - va <= fs, "__cstring outside file")
                    end = data.find(b"\0", pos, pos + hi - va)
                    check(end != -1, "unterminated __cstring")
                    count["cstring_targets"] += 1
                    return (*key, data[pos:end]), pos
                return (*key, va - lo), pos
        # Two current targets are start/end labels of empty LLVM profiling
        # sections. Keep the segment-relative offset, never discard a target.
        check(not source and any(a == b == va for a, b in sections.values()),
              "address outside known sections at " + hex(va))
        count["empty_section_targets"] += 1
        return (name, None, offset), pos

    for head in heads:
        va = head
        while True:
            check(not va % 4 and va not in seen and va-4 not in seen and va+4 not in seen,
                  "overlapping or unaligned fixup at " + hex(va))
            check(not collection or head//4096 == va//4096,
                  "fixup start crosses page at " + hex(va))
            # An unaligned 8-byte word can span a page. The linker assigns
            # this slot to the page containing its first byte.
            if va//4096 != (va+7)//4096:
                count["words_spanning_4k"] += 1
            seen.add(va)
            slot, pos = location(va, True)
            word, = struct.unpack_from("<Q", data, pos)
            check(not ((word >> 62) & 1), "unexpected bind at " + hex(va))
            auth = word >> 63
            count["authenticated"] += auth
            if auth:
                target = LINK + (word & 0xffffffff)
                attrs = (word >> 32) & 0x7ffff  # diversity, addrDiv, key
            else:
                low, top = word & ((1 << 43)-1), (word >> 43) & 255
                attrs = 0
                if collection:
                    check(top == 0, "unsupported tagged format-7 rebase at " + hex(va))
                    target = LINK + low
                else:
                    # osfmk/mach/dyld_kernel_fixups.h:rebase_chain, zero slide
                    signed = (low ^ (1 << 42)) - (1 << 42)
                    target = (top << 56) | (signed & ((1 << 56)-1))
            check(slot not in pointers, "duplicate normalized location")
            pointers[slot] = location(target)[0], auth, attrs
            delta = (word >> 51) & 0x7ff
            if not delta:
                break
            va += delta * stride
    check(count["authenticated"] > 0, "no authenticated pointers")
    stats = dict(path=str(path), sha256=hashlib.sha256(data).hexdigest(), segments=len(segments),
                 encoding="arm64e_kernel_7" if collection else "__thread_starts",
                 heads=len(heads), stride=stride, pointers=len(pointers), binds=0, **count)
    if collection:
        stats.update(chained_segments=nseg, page_size=4096, split_info_bytes=split[1])
    return stats, pointers


def compare(standalone, collection):
    left, x = walk(standalone, False)
    right, y = walk(collection, True)
    only_x, only_y = sorted(x.keys()-y.keys()), sorted(y.keys()-x.keys())
    different = [k for k in x if k in y and x[k] != y[k]]
    stats = dict(only_standalone=len(only_x), only_collection=len(only_y), different=len(different))
    if only_x or only_y or different:
        stats["examples"] = [dict(slot=k, standalone=repr(x.get(k))[:200],
                                  collection=repr(y.get(k))[:200])
                             for k in (different + only_x + only_y)[:3]]
    return dict(result="FAIL" if any(stats.values()) else "PASS", standalone=left,
                collection=right, comparison=stats)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("standalone", type=Path)
    parser.add_argument("collection", type=Path)
    args = parser.parse_args()
    try:
        report = compare(args.standalone, args.collection)
    except (OSError, ValueError, struct.error) as exc:
        report = dict(result="FAIL", error=str(exc))
    print(json.dumps(report, indent=2))
    return int(report["result"] != "PASS")


if __name__ == "__main__":
    sys.exit(main())
