"""Read-only post-exec layout preflight for the 26C5035r restore image.

No symbol binding, pointer traversal, guest execution, signature changes or
processor state changes. Reuse root_path's APFS reader and dependency walk.
"""
import argparse
from collections import Counter, deque
from hashlib import sha256
import json
from pathlib import Path
import stat
import struct

from root_path import graph, macho
from root_path.volume import open_tree, INIT, LOADER, check
from .entry_profile import identify
from .historical import DEFAULT_KERNEL, KERNEL, LINK, Mach, ROOT, named, prelink, replay_read, sealed
from .test_reason import FRESH


def census(tree):
    """Count names in this snapshot alone. Do not follow symlinks or other volumes."""
    dirs = deque([tree.root])
    seen = set()
    sizes = Counter()
    matches = 0
    while dirs:
        node = dirs.popleft()
        check(node.identifier not in seen and len(seen) < 1000, "directory repeat or count")
        seen.add(node.identifier)
        for name, item in tree.children(node).items():
            kind = stat.S_IFMT(item.file_mode)
            sizes[kind] += 1
            if name.casefold().startswith("dyld_shared_cache"):
                matches += 1
            if kind == stat.S_IFDIR:
                dirs.append(item)
    check(sizes == {stat.S_IFDIR: 818, stat.S_IFLNK: 519, stat.S_IFREG: 1388}, "snapshot census")
    return dict(directories_including_root=len(seen), links=sizes[stat.S_IFLNK],
                files=sizes[stat.S_IFREG], dyld_shared_cache_names=matches)


def page_starts(blob, starts, limit, tables):
    """Read only chained-start tables. Never load or interpret a fixup target."""
    check(28 <= starts <= limit - 4 <= len(blob) - 4, "starts extent")
    count, = struct.unpack_from("<I", blob, starts)
    check(count == len(tables) and starts + 4 + count*4 <= limit, "segment count")
    vm0, = [vm for name, vm, *_ in tables if name == b"__TEXT"]
    offsets = struct.unpack_from(f"<{count}I", blob, starts+4)
    last = starts + 4 + count*4
    pages = {}
    for (name, vm, memsz, filesz, off), delta in zip(tables, offsets, strict=True):
        if delta == 0:
            continue
        begin = starts + delta
        check(last <= begin <= limit - 22, "segment starts overlap")
        size, page, fmt, seg, high, n = struct.unpack_from("<IHHQIH", blob, begin)
        last = begin + size
        check(size == 22+2*n and last <= limit and page == 16384 and fmt == 12 and high == 0,
              "chained segment geometry")
        check(vm0+seg == vm and seg % page == 0 and 0 < n*page <= min(memsz, filesz),
              "segment backing")
        locations = struct.unpack_from(f"<{n}H", blob, begin+22)
        for location in locations:
            if location != 0xffff:
                check(location <= page-8 and location % 8 == 0, "page start")
        check(name not in pages and off % page == 0, "segment identity or alignment")
        pages[name] = (off, locations)
    return pages


def segments(blob, starts, limit, tables):
    pages = page_starts(blob, starts, limit, tables)
    all_starts = [v for _, locations in pages.values() for v in locations]
    return dict(segments=len(pages), pages=len(all_starts),
                pages_with_starts=sum(v != 0xffff for v in all_starts))


def metadata(raw, path):
    check(struct.unpack_from(">II", raw) == (0xcafebabe, 2), "fat header")
    cpu, subtype, start, size, align = struct.unpack_from(">5I", raw, 8)
    check((cpu, subtype, align) == (macho.CPU, 0x80000002, 14)
          and start % 16384 == 0 and 48 <= start < start+size <= len(raw), "fat selection")
    data = memoryview(raw)[start:start+size]
    deps, sig, _ = macho.commands(data, subtype, path, {INIT: 2, LOADER: 7}.get(path, 6))
    ncmds, = struct.unpack_from("<I", data, 16)
    pos, tables, headers = 32, [], []
    for _ in range(ncmds):
        cmd, length = struct.unpack_from("<II", data, pos)
        if cmd == 0x19:
            name, vm, memsz, off, filesz = struct.unpack_from("<16s4Q", data, pos+8)
            check(off + filesz <= len(data), "segment file size")
            tables.append((name.rstrip(b"\0"), vm, memsz, filesz, off))
        elif cmd == 0x80000034:
            check(length == 16, "chained command")
            headers.append(struct.unpack_from("<II", data, pos+8))
        pos += length
    (at, n), = headers
    check(n >= 28 and pos <= at and at+n <= sig, "chained extent")
    blob = data[at:at+n]
    ver, starts, imports, symbols, _, fmt, comp = struct.unpack_from("<7I", blob)
    check(ver == comp == 0 and fmt in (1, 2) and imports <= symbols <= n, "chained header")
    return deps, blob, starts, imports, tables


def layout(raw, path):
    deps, blob, starts, imports, tables = metadata(raw, path)
    return dict(imports=deps, **segments(blob, starts, imports, tables))


def kernel_profile(chain, kernel, volume):
    (name, digest), = FRESH.items()
    folder = chain/name
    report = json.loads(sealed(folder/"result.json", digest))
    check(report["kernel_sha256"] == prelink.COMPRESSED[0] and report["root_follow"]["stop"] == "_panic"
          and report["guest_ram_bytes"] == 4 << 30 and report["boot_demonstrated"] is False
          and report["ram_fixture"]["sha256"] == volume["sha256"]
          and report["ram_fixture"]["size"] == volume["size"],
          "guest profile")
    data = sealed(kernel, *prelink.COMPRESSED)
    member = Mach(data, Mach(data, 0, 12).files[KERNEL][1], 2)
    symbols = named(member, {"_PAGE_SHIFT_CONST", "_page_size", "_map_with_linking_np", "_bsd_init"})

    def read(key):
        return json.loads(sealed(folder/key, report["files"][key]))

    regs, snap = read("_bsd_init.json"), read("_bsd_init-translations.json")
    check(int(regs["pc"], 16) == symbols["_bsd_init"] and int(regs["cpsr"], 16) & 31 in (4, 5)
          and int(regs["TTBR1_EL1"], 16) & 0x0000fffffffff000 == int(snap["root"], 16), "BSD stop")
    desc = {}
    check(replay_read(snap, "pc", symbols["_bsd_init"], 4, desc, 0x140000000) ==
          struct.unpack_from("<I", data, symbols["_bsd_init"]-LINK)[0], "BSD instruction")
    shift = replay_read(snap, "abi._PAGE_SHIFT_CONST", symbols["_PAGE_SHIFT_CONST"], 4, desc, 0x140000000)
    page = replay_read(snap, "abi._page_size", symbols["_page_size"], 8, desc, 0x140000000)
    # The pinned instructions load the halfword in mwli_page_size, read
    # _PAGE_SHIFT_CONST, shift 1 by that value and branch if sizes differ.
    pc = symbols["_map_with_linking_np"] + 0x420
    code = data[pc-LINK:pc-LINK+32]
    check(pc == 0xfffffff00bf6de98 and symbols["_PAGE_SHIFT_CONST"] == 0xfffffff007dda120
          and sha256(code).hexdigest() == "3f280569dc3721d0917be3cfa02379737bf6d99c0d219f33f9ea5d547a840146"
          and page == 1 << shift == 4096, "kernel page comparison")
    return dict(result_sha256=digest, bsd_init_page_size=page, bsd_init_page_shift=shift,
                static_comparison_site=hex(pc), map_with_linking_observed=False)


def run(chain, kernel):
    versions = {LOADER: "dyld-27200.1", INIT: "libxpc-3298.60.14"}
    with open_tree() as (tree, meta):
        names = census(tree)

        def load(path):
            raw = tree.read(path, tree.find(path), binary=True)
            if path in (INIT, LOADER):
                identify(raw, path)
                marker = ("PROJECT:" + versions[path]).encode("ascii") + b"\n\0"
                check(raw.count(marker) == 2, "project version")
            return layout(raw, path)

        files, missing = graph.walk([INIT], load, include_weak=False)
        check(not missing and len(files) == 57, "strong dependency count")
    totals = {key: sum(f[key] for f in files.values()) for key in ("segments", "pages", "pages_with_starts")}
    check(tuple(totals.values()) == (161, 182, 182) and names["dyld_shared_cache_names"] == 0,
          "unexpected layout")
    return dict(volume_sha256=meta["sha256"], names=names, strong_files=len(files),
                selected_subtype="0x80000002", chained_page_size=16384, pointer_format=12,
                **totals, kernel=kernel_profile(chain, kernel, meta), project_versions=versions,
                el0_observed=False, boot_demonstrated=False,
                physical_handoff="HOLD", scope="Static image layout and captured EL1 VM page size only")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--chain", type=Path, default=ROOT/"chain")
    cli.add_argument("--kernel", type=Path, default=DEFAULT_KERNEL)
    print(json.dumps(run(**vars(cli.parse_args())), indent=2))
