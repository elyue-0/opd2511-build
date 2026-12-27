"""Measure chained-start intervals on unmodified recovery slices, without applying fixups."""
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import struct

from .compile import M1, WS, digest, need, sealed
from .vm_pages import kernel
from .vm_segments import LARGE, SMALL, recovery

INIT, LOADER = "/sbin/launchd", "/usr/lib/dyld"
SUBTYPES = (0x80000002, 0x8000000c)
DYLD_REV = "fd8d0c4d52320ebf64db34f3cb280310d905c5ae"
PINS = {
    "bsd/vm/vm_unix.c": "075b568d9addea338532c8f165020169920f564d10086ab1ef12464bc351e9b2",
    "EXTERNAL_HEADERS/mach-o/fixup-chains.h": "17db8c0939e96cbba9f0f4078340101b7ca49b8b6aafae34c9fe981b36791021",
    "EXTERNAL_HEADERS/mach-o/loader.h": "f99be61ea63eb480f9ee6daba7c04af377be4932c62e04ef044895f2e556bbd3",
    "osfmk/mach/dyld_pager.h": "6d7e79c679d4985813826c32d1122b3e4dc019af26c2da285642bce5b3512d22",
}


def references():
    unix, header, loader, pager = [sealed(M1/k, v).decode() for k, v in PINS.items()]
    need("DYLD_CHAINED_PTR_ARM64E                 =  1," in header and
         "DYLD_CHAINED_PTR_ARM64E_USERLAND24      = 12," in header and
         "#define SG_READ_ONLY    0x10" in loader and "#define MWL_MAX_REGION_COUNT 5 " in pager,
         "XNU chain metadata constants")
    start = unix.index("if (info_hdr->mwli_page_size != PAGE_SIZE)")
    need("kr = KERN_INVALID_ARGUMENT;" in unix[start:unix.index("}", start)] and
         "default:\n\t\treturn EINVAL;" in unix[start:unix.index("dyld_pager_count,", start)],
         "page comparison result")
    directory = Path(os.getenv("OPD_DESKTOP_MEDIA", WS/"round4/a07"))/"dyld-1378"
    config = sealed(directory/"DyldProcessConfig.cpp",
                    "904df8949879c2949598211cbff61d5a1e3dc8907acecc6f789e21d2cbade70e").decode()
    need("this->dyldCache.addr == nullptr" in config.splitlines()[190] and
         "this->process.pageInLinkingMode = 0;" in config.splitlines()[191],
         "page-in linking mode without a cache")
    return dict(public_dyld=DYLD_REV, disk_dyld="dyld-27200.1", no_cache_reference_mode=0,
                request_16k_to_4k_if_size_check_reached="EINVAL", syscall_observed=False)


@dataclass(frozen=True)
class Page:
    offsets: tuple
    edges: tuple
    quarters: tuple


def measure(page, first):
    """Read only the 11-bit forward distance. Discard all other bits."""
    need(len(page) == LARGE and 0 <= first <= LARGE-8 and first % 8 == 0, "single page start")
    at = first
    offsets, edges, quarters = [], [], set()
    while True:
        offsets.append(at)
        quarters.add(at//SMALL)
        high, = struct.unpack_from("<H", page, at+6)
        step = ((high >> 3) & 0x7ff)*8
        if not step:
            return Page(tuple(offsets), tuple(edges), tuple(sorted(quarters)))
        nxt = at+step
        need(at < nxt <= LARGE-8, "successor outside the declared page")
        if at//SMALL != nxt//SMALL:
            edges.append((at, nxt))
        at = nxt


def commands(data, limit):
    n, size = struct.unpack_from("<II", data, 16)
    position, tables, starts = 32, [], []
    for _ in range(n):
        cmd, length = struct.unpack_from("<II", data, position)
        if cmd == 0x19:
            name, vm, memsz, fileoff, filesz, _, prot, _, flags = struct.unpack_from(
                "<16s4Q4I", data, position+8)
            tables.append((name.rstrip(b"\0").decode("ascii"), vm, memsz, fileoff, filesz, prot, flags))
        if cmd == 0x80000034:
            need(length == 16, "fixups command")
            starts.append(struct.unpack_from("<II", data, position+8))
        position += length
    (begin, extent), = starts
    need(position == 32+size and tables[-1][0] == "__LINKEDIT" and
         position <= tables[-1][3] <= begin and 28 <= extent <= limit-begin,
         "fixups metadata extent")
    version, offset, end = struct.unpack_from("<III", data, begin)
    need(version == 0 and 28 <= offset <= end-4 <= extent-4, "starts table")
    # Stop at the imports boundary. Leave imports and symbol resolution to pid1_trace.
    return data[begin+offset:begin+end], tables


def reference_region(flags, pages, prior):
    """Static shape predicate, conditional on public dyld enabling the syscall."""
    return (bool(flags & 0x10) or pages > 1) and prior < 5


def inspect(data, limit):
    need(data.readonly, "only immutable slice data")
    blob, tables = commands(data, limit)
    count, = struct.unpack_from("<I", blob)
    last = 4 + 4*count
    need(count == len(tables) and last <= len(blob), "segment count")
    vm0, = (v for name, v, *_ in tables if name == "__TEXT")
    values = Counter()
    samples, topology, kinds = [], [], set()
    for seg, pos in zip(tables, struct.unpack_from("<"+"I"*count, blob, 4), strict=True):
        if not pos:
            continue
        need(last <= pos <= len(blob)-22, "starts overlap")
        size, width, kind, offset, high, pages = struct.unpack_from("<IHHQIH", blob, pos)
        last = pos+size
        need(size == 22+2*pages and last <= len(blob) and
             (width, high) == (LARGE, 0) and kind in (1, 12), "unexpected pointer format or page geometry")
        kinds.add(kind)
        need(len(kinds) == 1, "mixed format within one slice")
        values["format_"+str(kind)] += 1
        name, vm, memory, file, filesz, prot, flags = seg
        need(vm0+offset == vm and offset % LARGE == file % LARGE == 0 and
             0 < pages*width <= min(memory, filesz) and file+filesz <= limit and prot == 3,
             "page not inside signed file-backed data")
        eligible = reference_region(flags, pages, values["reference_regions"])
        values["regions"] += 1
        values["reference_regions"] += int(eligible)
        values["reference_pages"] += pages*int(eligible)
        previous = None
        for index, start in enumerate(struct.unpack_from("<"+"H"*pages, blob, pos+22)):
            base = file+index*width
            if start == 0xffff:
                previous = None
                topology.append((name, index, ()))
                values["empty_pages"] += 1
                continue
            page = measure(data[base:base+width], start)
            topology.append((name, index, page.offsets))
            touched = len(page.quarters)
            values["late_starts"] += start >= SMALL
            values["skipped_quarters"] += sum(b//SMALL-a//SMALL-1 for a, b in page.edges)
            values["pages"] += 1
            values["slots"] += len(page.offsets)
            values["touched_4k"] += touched
            values["crossings"] += len(page.edges)
            values["crossing_pages"] += bool(page.edges)
            values["cover_"+str(touched)] += 1
            values["crossings_in_reference_regions"] += len(page.edges)*int(eligible)
            values["at_adjacent_page_edges"] += int(previous == base-8 and start == 0)
            previous = base+page.offsets[-1]
            samples.append(dict(segment=name, index=index, file_interval=[base, base+width],
                                first=start, last=page.offsets[-1], sites=len(page.offsets),
                                crossings=page.edges, reference_region_shape=eligible))
    values["images_with_starts"] = int(values["pages"] != 0)
    values["reference_images"] = int(values["reference_regions"] != 0)
    need(values["pages"]+values["crossings"] == values["touched_4k"],
         "site coverage")
    # Offsets only. Do not persist payloads, symbol names or pointer values.
    return values, samples, digest(json.dumps(topology, separators=(",", ":")).encode())


def run():
    totals = {sub: Counter() for sub in SUBTYPES}
    fingerprints, examples, no_starts = {}, {}, set()
    ref = references()

    def collect(path, subtype, data, limit):
        if path == LOADER:
            need(b"PROJECT:dyld-27200.1\n\0" in data.tobytes(), "recovery dyld version")
        counts, pages, shape = inspect(data, limit)
        totals[subtype].update(counts)
        fingerprints.setdefault(path, {})[subtype] = shape
        if not pages:
            no_starts.add(path)
        if path in (INIT, LOADER) and subtype == SUBTYPES[0]:
            examples[path] = pages

    evidence = recovery(collect)
    xnu = kernel(evidence["volume"])
    need(all(row["bsd_page_size"] == SMALL for row in xnu["runs"].values()), "kernel page size")
    need(all(set(pair) == set(SUBTYPES) and len(set(pair.values())) == 1 for pair in fingerprints.values())
         and no_starts == {"/usr/lib/swift/libswift_Builtin_float.dylib"}, "relative chain comparison")
    counts = totals[SUBTYPES[0]]
    need(counts == totals[SUBTYPES[1]] and counts == dict(
        regions=161, format_12=161, images_with_starts=56, pages=182, crossing_pages=46,
        crossings=105, cover_1=136, cover_2=11, cover_3=11, cover_4=24, slots=51425,
        touched_4k=287, at_adjacent_page_edges=6, reference_regions=12, reference_pages=33,
        crossings_in_reference_regions=77, reference_images=9, late_starts=0, skipped_quarters=0),
        "strong dependency shape")
    return dict(source=ref, volume=evidence["volume"], image_count=len(fingerprints),
                no_starts=sorted(no_starts),
                identical_relative_offsets=sum(len(set(pair.values())) == 1 for pair in fingerprints.values()),
                by_subtype={hex(sub): row for sub, row in totals.items()}, examples=examples,
                page_size=LARGE, pointer_format=12, kernel_page_size=SMALL,
                applied_fixups=False, guest_launched=False, physical_handoff="HOLD")


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
