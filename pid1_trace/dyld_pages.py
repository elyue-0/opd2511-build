"""Measure 16 KiB chain occupancy in 4 KiB units on pinned recovery files.

Read only format-12 link geometry and bind row numbers. Never interpret
rebase targets or construct a mapped, relocated or signed pointer.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct

from root_path.volume import INIT, LOADER, check, open_tree
from . import dyld_binding as binding, dyld_layout

PAGE = 16384
UNIT = 4096
EMPTY = 0xffff


def chain(page, start, rows):
    """Return byte offsets, optional import indices and the format's auth flag."""
    check(len(page) == PAGE and 0 <= start <= PAGE-8 and start % 8 == 0, "chain start")
    slots = []
    pos = start
    while True:
        word, = struct.unpack_from("<Q", page, pos)
        bind = (word >> 62) & 1
        row = None
        if bind:
            row = word & 0xffffff
            check((word >> 24) & 0xff == 0 and row < rows, "bind row or reserved bits")
        slots.append((pos, row, word >> 63))
        step = (word >> 51) & 0x7ff
        if step == 0:
            return slots
        pos += step*8
        check(pos <= PAGE-8, "next outside chain page")


def measure(path, raw, lib, compare=None):
    data = binding.selected(raw, path)
    _, blob, starts, end, tables = dyld_layout.metadata(raw, path)
    blocks = dyld_layout.page_starts(blob, starts, end, tables)
    linkedit, = [off for name, _, _, _, off in tables if name == b"__LINKEDIT"]
    counts = Counter(files=1, segments=len(blocks), import_rows=len(lib.imports), bind_slots=0,
                     rebase_slots=0, auth_flag_binds=0, weak_import_slots=0, weak_lookup_slots=0,
                     edges_crossing_units=0, edges_skipping_units=0)
    indices, offsets, expected = Counter(), set(), {}
    addresses = {name: vm for name, vm, *_ in tables}
    check(len(addresses) == len(tables), "unique segment names")
    digest = hashlib.sha256()
    for name, (base, locations) in blocks.items():
        check(name not in (b"__LINKEDIT", b"__TEXT", b"__PAGEZERO")
              and base+len(locations)*PAGE <= linkedit, "fixup data extent")
        for number, start in enumerate(locations):
            at = base + number*PAGE
            check(at not in offsets, "overlapping chain pages")
            offsets.add(at)
            counts["pages_16k"] += 1
            if start == EMPTY:
                continue
            slots = chain(data[at:at+PAGE], start, len(lib.imports))
            counts["active_pages_16k"] += 1
            units = {pos//UNIT for pos, _, _ in slots}
            counts["occupied_units_4k"] += len(units)
            counts["pages_spanning_units"] += int(len(units) > 1)
            counts["slots"] += len(slots)
            last = None
            for pos, row, auth in slots:
                check(pos//UNIT == (pos+7)//UNIT, "split record")
                if last is not None and last//UNIT != pos//UNIT:
                    counts["edges_crossing_units"] += 1
                    counts["edges_skipping_units"] += int(pos//UNIT > last//UNIT+1)
                last = pos
                counts["auth_flag_slots"] += auth
                if row is not None:
                    indices[row] += 1
                    counts["bind_slots"] += 1
                    counts["auth_flag_binds"] += auth
                    counts["weak_import_slots"] += int(lib.imports[row].weak)
                    counts["weak_lookup_slots"] += int(lib.imports[row].ordinal == -3)
                else:
                    counts["rebase_slots"] += 1
                if compare is not None:
                    address = addresses[name] + number*PAGE + pos
                    check(address not in expected, "duplicate slot address")
                    word, = struct.unpack_from("<Q", data, at+pos)
                    expected[address] = (name, word, None if row is None else lib.imports[row])
                digest.update(struct.pack("<QiB", at+pos, -1 if row is None else row, auth))
    counts["referenced_rows"] = len(indices)
    counts["unreferenced_rows"] = len(lib.imports)-len(indices)
    counts["repeated_rows"] = sum(n > 1 for n in indices.values())
    check(counts["bind_slots"] == sum(indices.values())
          and counts["bind_slots"]+counts["rebase_slots"] == counts["slots"]
          and counts["occupied_units_4k"] == counts["active_pages_16k"]+counts["edges_crossing_units"],
          "slot count reconciliation")
    if compare is not None:
        compare(data, blocks, lib.imports, expected)
    return counts, indices, digest.hexdigest()


def review(media, *, tools=False):
    compare = references = None
    if tools:
        from . import dyld_tools
        references = dyld_tools.validate()
        compare = dyld_tools.compare
    totals = Counter()
    observed = {}
    row_use = {}
    fingerprint = hashlib.sha256()

    def visit(path, raw, lib):
        counts, usage, digest = measure(path, raw, lib, compare)
        totals.update(counts)
        observed[path] = (counts, digest)
        if path == INIT:
            row_use.update(usage)

    with open_tree() as (tree, meta):
        libs, optional, _, _ = binding.libraries(tree, media, visit_required=visit)
    check(observed.keys() == libs.keys(), "required paths")
    names = binding.trace(libs, optional)
    check(names["rows"]["total"] == totals["import_rows"], "name and row totals")
    for path, (_, digest) in sorted(observed.items()):
        fingerprint.update(path.encode()+b"\0"+bytes.fromhex(digest))
    special = {i["name"]: row_use.get(i["row"], 0) for i in names["launchd"]["first_and_special_rows"]}
    return dict(scope="26C5035r recovery, required arm64e 0x80000002 slices, static file layout",
                apfs_sha256=meta["sha256"], receipt_sha256=binding.canonical.RESTORE,
                page_bytes=PAGE, unit_bytes=UNIT, totals=totals, references=references,
                images_without_slots=sorted(p for p, (c, _) in observed.items() if not c["slots"]),
                launchd=observed[INIT][0], dyld=observed[LOADER][0],
                launchd_selected_row_uses=special, slot_layout_sha256=fingerprint.hexdigest(),
                row_order_sha256=names["row_order_sha256"],
                runtime=dict(guest_4k_fixups=None, trust_accepted=None, el0_entry=None,
                             bindings=None, initializers=None), physical_handoff="HOLD", pid1="HOLD")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--media", required=True, type=Path, help="pinned recovery receipt directory")
    cli.add_argument("--tools", action="store_true", help="also check LLVM 22 and B32 otool on WSL")
    args = cli.parse_args()
    print(json.dumps(review(args.media, tools=args.tools), indent=2, sort_keys=True))
