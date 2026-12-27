"""Inventory only executable-mode regular files on the sealed recovery volume."""
from collections import Counter
import json
import stat
import struct

from .dyld_pages import SUBTYPES, LARGE, SMALL, inspect, need


def slices(raw):
    need(len(raw) >= 48 and struct.unpack_from(">II", raw) == (0xcafebabe, 2), "FAT count")
    last = 48
    for i, expected in enumerate(SUBTYPES):
        cpu, sub, start, size, shift = struct.unpack_from(">5I", raw, 8+20*i)
        end = start+size
        need((cpu, sub, shift) == (0x100000c, expected, 14) and start % LARGE == 0 and
             last <= start and 32 <= size and end <= len(raw) and not any(raw[last:start]), "FAT extent")
        data = memoryview(raw)[start:end]
        magic, arch, subtype, kind, count, length = struct.unpack_from("<6I", data)
        need((magic, arch, subtype) == (0xfeedfacf, cpu, sub) and kind in (2, 6, 7, 8) and
             0 < count <= 1024 and 32+length < size, "Mach-O header")
        pos, sig = 32, []
        for _ in range(count):
            need(pos+8 <= 32+length, "command extent")
            cmd, n = struct.unpack_from("<II", data, pos)
            need(n >= 8 and n % 8 == 0 and pos+n <= 32+length, "command size")
            if cmd == 0x19:
                need(n >= 72 and n == 72+80*struct.unpack_from("<I", data, pos+64)[0],
                     "segment command")
            if cmd in (0x1d, 0x80000034):
                need(n == 16, "linkedit command")
            if cmd == 0x1d:
                sig.append(struct.unpack_from("<II", data, pos+8))
            pos += n
        (limit, allocation), = sig
        need(pos == 32+length and pos < limit and allocation and limit+allocation == size,
             "signature allocation")
        yield sub, data, limit
        last = end
    need(last == len(raw), "FAT trailer")


def files(tree):
    # The three special-mode records are file metadata on the original inert
    # image. No permission is changed and no program from the volume is run.
    special = {"/bin/ps": (2658, 0o4755, 203200), "/usr/bin/quota": (2897, 0o4555, 167696),
               "/usr/bin/su": (2925, 0o4755, 137568)}
    todo, seen, regular = [(tree.root, "")], set(), 0
    while todo:
        parent, prefix = todo.pop()
        need(parent.identifier not in seen and len(seen) < 1000, "directory cycle")
        seen.add(parent.identifier)
        for name, item in tree.children(parent).items():
            path = prefix+"/"+name
            if stat.S_ISDIR(item.file_mode):
                todo.append((item, path))
            elif stat.S_ISREG(item.file_mode):
                regular += 1
                if not item.file_mode & 0o111:
                    continue
                mode = stat.S_IMODE(item.file_mode)
                need(item.owner_identifier == item.group_identifier == 0, "owner")
                if path in special:
                    need(special.pop(path) == (item.identifier, mode, item.size), "special file")
                else:
                    need(mode in (0o755, 0o555), "unreviewed executable mode")
                # Tree.read handles inline decmpfs data only in its <=1 MiB reader.
                raw = tree.read(path, item, binary=item.size > 1 << 20)
                yield path, raw
    need((len(seen), regular) == (819, 1388) and not special, "census")


def run():
    from root_path.volume import open_tree
    totals = {sub: Counter() for sub in SUBTYPES}
    examples, filesets = {}, Counter()
    with open_tree() as (tree, meta):
        for path, raw in files(tree):
            filesets["regular_with_execute_bit"] += 1
            if not raw.startswith(b"\xca\xfe\xba\xbe"):
                need(raw[:4] not in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbf"),
                     "unreviewed Mach-O header")
                filesets["other_headers"] += 1
                filesets["shebang"] += raw.startswith(b"#!")
                continue
            filesets["fat"] += 1
            shapes = []
            for sub, data, limit in slices(raw):
                row, samples, shape = inspect(data, limit)
                shapes.append(shape)
                totals[sub].update(row)
                if sub != SUBTYPES[0]:
                    continue
                for kind in ("format_1", "format_12"):
                    if row[kind]:
                        filesets[kind] += 1
                filesets["no_starts"] += not row["pages"]
                for page in samples:
                    if page["first"] >= SMALL:
                        example = (path, page["segment"], page["index"], page["first"], page["last"])
                        examples["late"] = min(examples.get("late", example), example)
                if row["empty_pages"]:
                    examples.setdefault("empty", path)
            filesets["same_relative_offsets"] += len(set(shapes)) == 1
    need(filesets == dict(regular_with_execute_bit=574, fat=546, format_1=71, format_12=454,
                          no_starts=21, other_headers=28, shebang=27, same_relative_offsets=546),
         "recovery format census")
    need(totals[SUBTYPES[0]] == totals[SUBTYPES[1]] == dict(
        regions=1310, format_1=133, format_12=1177, images_with_starts=525,
        pages=2173, empty_pages=1, late_starts=8, skipped_quarters=0, crossing_pages=1154,
        crossings=3070, cover_1=1019, cover_2=152, cover_3=88, cover_4=914,
        slots=1222674, touched_4k=5243, at_adjacent_page_edges=263,
        reference_regions=352, reference_pages=1216, crossings_in_reference_regions=2778,
        reference_images=304), "recovery interval census")
    return dict(profile=filesets, by_subtype={hex(k): v for k, v in totals.items()},
                volume=meta["sha256"], examples=examples, page_size=LARGE,
                signatures_verified_by_census=False, executed=False)


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
