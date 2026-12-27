"""Match authenticated App streams to the original trca module, with no cache export."""
from collections import Counter
from hashlib import sha256
import struct

from . import macho
from .volume import check

TRCA = "Cryptex1,AppTrustCache"
X86 = (0x1000007, 3)
A0, A2, AC = [(macho.CPU, subtype) for subtype in (0,) + macho.SUBTYPES]
read = struct.unpack_from


def parts_of(data, architecture):
    magic, cpu, sub, kind, count, size, _, reserved = read("<8I", data)
    check(magic == 0xFEEDFACF and (cpu, sub) == architecture and kind in (2, 6, 8) and
          not reserved and 0 < count <= 256 and 32+size < len(data), "App Mach-O identity")
    pos, info, signature = 32, [], []
    for _ in range(count):
        cmd, n = read("<II", data, pos)
        check(8 <= n <= 32+size-pos and n % 8 == 0, "App load command")
        if cmd == 0x19:
            sections, = read("<I", data, pos+64)
            check(n == 72+80*sections, "App segment")
            for j in range(sections):
                name, seg, _, length, off = read("<16s16sQQI", data, pos+72+80*j)
                if name.rstrip(b"\0") == b"__info_plist":
                    check(seg.rstrip(b"\0") == b"__TEXT", "embedded Info segment")
                    info.append((off, length))
        elif cmd == 0x1d:
            check(n == 16, "App signature command")
            signature.append(read("<II", data, pos+8))
        pos += n
    check(pos == 32+size and len(signature) == 1 and len(info) <= 1, "App load command counts")
    start, length = signature[0]
    check(pos <= start < len(data) and start+length == len(data), "App signature allocation")
    parts = macho.split_signature(data[start:], app=True)
    check(macho.ALTERNATE not in parts, "unexpected alternate App directory")
    if info:
        off, length = info[0]
        check(pos <= off < off+length <= start, "App embedded Info extent")
        parts[1] = data[off:off+length]
    return start, parts


def verify(files, paths, entries):
    index = {(h, kind) for h, kind, _, _, _ in entries}
    check(len(index) == len(entries) == 87 and
          all((t, f, z) == (2, 0, 0) and k in (1, 2, 4, 5) for _, t, f, k, z in entries),
          "App trust cache metadata")
    hits, shapes, pages, external = set(), Counter(), 0, Counter()
    for path in sorted(paths):
        blob = files[path]
        magic, count = read(">II", blob)
        check(magic == 0xCAFEBABE and count in (2, 3), "App universal binary")
        end = 8+20*count
        architectures = []
        for i in range(count):
            cpu, sub, pos, size, align = read(">5I", blob, 8+20*i)
            arch = (cpu, sub)
            check(arch in (X86, A0, A2, AC) and align == 14 and not pos % 16384 and
                  end <= pos < pos+size <= len(blob) and not any(blob[end:pos]), "App fat bounds")
            architectures.append(arch)
            end = pos+size
            data = blob[pos:end]
            start, parts = parts_of(data, arch)
            directory, cms = parts.pop(0), parts.pop(macho.CMS)
            hashes, _, special = read(">3I", directory, 16)
            check(read(">3B", directory, 36) == (32, 2, 27) and
                  9 >= special >= 2 and special*32 <= hashes <= len(directory), "App directory fields")
            for slot, name in ((1, "Info.plist"), (3, "_CodeSignature/CodeResources")):
                if slot in parts or slot > special or not any(directory[hashes-32*slot:][:32]):
                    continue
                prefix, marker, _ = path.rpartition("/Contents/MacOS/")
                check(marker, "unexpected App bundle")
                parts[slot] = files[prefix + "/Contents/" + name]
                external[name] += 1
            result = macho.measure_directory(directory, data[:start], parts, {TRCA: index},
                                             page_shift=12 if arch == X86 else 14)
            identity = (sha256(directory).digest()[:20], 2)
            check(result["members"] == [TRCA] and not result["missing_metadata"] and identity not in hits,
                  "App metadata, membership or duplicate")
            macho.restore_code.cms_verify(cms[8:], directory)
            pages += result["code_pages"]
            hits.add(identity)
        check(end == len(blob), "App universal trailer")
        shapes[tuple(architectures)] += 1
    check(hits == index and shapes == {(X86, A2, AC): 26, (A2, AC): 3, (X86, A0, AC): 1} and
          pages == 1293 and external == {"Info.plist": 47, "_CodeSignature/CodeResources": 47},
          "App signed coverage")
    return dict(files=len(paths), directories=len(hits), trca_rows=len(index), pages=pages,
                cms_checked=len(hits), external_metadata=external, missing_metadata=0,
                arm64e_subtype_2=29, arm64e_subtype_12=30, arm64_subtype_0=1, x86_64=27)
