"""Read-only recovery segment arithmetic. No relocation or mapping is performed."""
from collections import Counter
from dataclasses import dataclass
import struct

from .compile import digest, need

SMALL, LARGE = 4096, 16384


def rounded(n, page):
    return (n+page-1) & -page


@dataclass(frozen=True)
class Segment:
    name: str
    vm: int
    memory: int
    offset: int
    size: int
    maximum: int
    initial: int


def span(seg, base, limit, length, page):
    """Match the aligned segment path and count bytes in the zero-fill remainder."""
    need(page in (SMALL, LARGE) and 0 < limit < length and 0 <= seg.offset <= length and
         0 <= seg.size <= length-seg.offset and 0 <= base < (1 << 64)-length,
         "segment extent")
    need(seg.vm >= 0 and 0 < seg.memory < (1 << 64)-seg.vm and
         seg.vm % page == seg.memory % page == (base+seg.offset) % page == 0,
         "segment alignment")
    backed = rounded(seg.size, page)
    need(backed <= seg.memory and seg.maximum == seg.initial, "backing or protection")
    if seg.name == "__PAGEZERO":
        need(not (seg.initial or seg.size or seg.vm or seg.offset) and seg.memory == 1 << 32,
             "page zero")
        return 0
    if seg.name == "__TEXT":
        need(seg.initial == 5 and seg.offset == 0 and seg.size == seg.memory and
             backed <= limit, "RX extent intersects unsigned or zero-fill bytes")
    elif seg.name == "__LINKEDIT":
        need(seg.initial == 1 and seg.offset <= limit and seg.offset+seg.size == length,
             "read-only terminal metadata")
    else:
        need(seg.initial == 3 and seg.offset+backed <= limit, "data range or permissions")
    return seg.memory-backed


def geometry(data, base, limit, cd):
    ncmds, size = struct.unpack_from("<II", data, 16)
    header = 32+size
    pos, vm_end, file_end = 32, 0, 0
    counts = Counter(slices=1, signed_16k=rounded(limit, LARGE)//LARGE,
                     touched_4k=rounded(limit, SMALL)//SMALL, initial_4k=rounded(header, SMALL)//SMALL)
    execute = []
    for _ in range(ncmds):
        tag, n = struct.unpack_from("<II", data, pos)
        if tag == 0x19:
            name, *fields = struct.unpack_from("<16s4Q2I", data, pos+8)
            seg = Segment(name.rstrip(b"\0").decode("ascii"), *fields)
            counts["segments"] += 1
            need(seg.vm == vm_end, "VM gap or overlap")
            vm_end += seg.memory
            if seg.size:
                need(seg.offset == file_end, "file gap or overlap")
                file_end += seg.size
                counts["file_backed_segments"] += 1
            small = span(seg, base, limit, len(data), SMALL)
            large = span(seg, base, limit, len(data), LARGE)
            need(small == large or seg.name == "__LINKEDIT", "unexpected mapping difference")
            if seg.name == "__LINKEDIT":
                need(small in range(0, LARGE, SMALL) and not large and limit % SMALL,
                     "LINKEDIT tail")
                counts["linkedit_extra_4k"] += small//SMALL
            if seg.name == "__TEXT":
                execute.append((seg.offset, seg.size))
                counts["rx_4k"] += seg.size//SMALL
        pos += n
    (text,) = execute
    need(pos == header and file_end == len(data) and
         text == struct.unpack_from(">2Q", cd, 64) and rounded(header, LARGE) <= text[1],
         "executable CodeDirectory range or initial page")
    return counts


def recovery(visit=None):
    from offline.root_contract.restore_code import FILES
    from root_path import graph, macho
    from root_path.volume import INIT, LOADER, open_tree

    with open_tree() as (tree, meta):
        def inspect(path):
            blob = tree.read(path, tree.find(path), binary=True)
            need(struct.unpack_from(">II", blob) == (0xcafebabe, 2), "two original slices")
            if path in FILES:
                need(digest(blob) == FILES[path][3], "launchd or dyld digest")
            entries, end, deps = [], 48, None
            for index, cpu_subtype in enumerate(macho.SUBTYPES):
                cpu, sub, base, length, align = struct.unpack_from(">5I", blob, 8+20*index)
                need((cpu, sub, align) == (macho.CPU, cpu_subtype, 14) and
                     end <= base and base % LARGE == 0 and not any(blob[end:base])
                     and 0 < length <= len(blob)-base, "FAT boundary")
                end = base+length
                data = memoryview(blob)[base:end]
                imports, limit, info = macho.commands(data, sub, path, {INIT: 2, LOADER: 7}.get(path, 6))
                need(deps is None or imports == deps, "divergent dependency list")
                deps = imports
                parts = macho.split_signature(data[limit:])
                cd = parts[0]
                metadata = {k: v for k, v in parts.items() if 0 < k < macho.ALTERNATE} | info
                measured = macho.measure_directory(cd, data[:limit], metadata, {}, page_shift=14)
                need(macho.ALTERNATE not in parts and measured["hash_type"] == 2 and
                     rounded(limit, LARGE) <= length, "unexpected signature geometry")
                row = geometry(data, base, limit, cd)
                need(row["signed_16k"] == measured["code_pages"], "slot count")
                if visit:
                    visit(path, sub, data.toreadonly(), limit)
                entries.append(row)
            need(end == len(blob), "FAT trailer")
            return dict(imports=deps, slices=entries)

        images, missing = graph.walk([INIT], inspect, include_weak=False)
        need(len(images) == 57 and not missing, "strong dependency graph")
    counts = Counter()
    for image in images.values():
        for row in image["slices"]:
            counts.update(row)
    need(counts == dict(slices=114, segments=646, file_backed_segments=608, rx_4k=6776,
                        initial_4k=132, signed_16k=3133, touched_4k=12359, linkedit_extra_4k=161),
         "recovery page totals")
    return dict(volume=meta["sha256"], strong_images=len(images), totals=counts,
                first_subtype={p: images[p]["slices"][0] for p in (INIT, LOADER)},
                cms_or_policy_evaluated=False, guest_page_faults_observed=False)
