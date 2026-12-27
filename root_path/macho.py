"""Bounded Mach-O dependency and signature checks for the pinned restore volume.

The CMS authenticates the primary CodeDirectory. Alternate directories are
checked against their own pages and the original restore cache separately.
"""
import hashlib
import struct

from offline.root_contract import restore_code
from .volume import INIT, LOADER, check, path_parts

CPU = 0x100000C
SUBTYPES = (0x80000002, 0x8000000C)
IMPORTS = {0xC: "load", 0x80000018: "weak", 0x8000001F: "reexport",
           0x80000023: "upward", 0xE: "loader"}
SLOTS = {1: "Resources/Info.plist", 3: "_CodeSignature/CodeResources"}
ALTERNATE = 0x1000
CMS = 0x10000


def split_signature(blob, *, app=False):
    check(len(blob) >= 12, "short signature")
    magic, total, count = struct.unpack_from(">3I", blob)
    cursor = 12 + count * 8
    check(magic == 0xFADE0CC0 and 3 <= count <= (7 if app else 6) and cursor < total <= len(blob),
          "invalid signature header")
    result = {}
    for idx in range(count):
        slot, start = struct.unpack_from(">II", blob, 12 + 8 * idx)
        check(slot not in result and cursor == start and start + 8 <= total, "signature slot bounds")
        size, = struct.unpack_from(">I", blob, start + 4)
        check(8 <= size <= total - start, "signature component extent")
        result[slot] = blob[start:start+size]
        cursor += size
    check(cursor == total and {0, 2, CMS} <= result.keys() <= {0, 2, 5, 7, 8, 9, ALTERNATE, CMS}
          and result[CMS][:4] == b"\xfa\xde\x0b\x01", "unsupported signature slots")
    return result


def code_directory(cd, payload, metadata, caches):
    item = measure_directory(cd, payload, metadata, caches, page_shift=14)
    check("RestoreTrustCache" in item["members"], "directory absent from original recovery cache")
    return item


def measure_directory(cd, payload, metadata, caches, *, page_shift):
    """Check page and metadata bytes. The calling volume must enforce its own cache role."""
    check(page_shift in (12, 14), "invalid page size")
    check(len(cd) >= 88, "short CodeDirectory")
    (magic, size, version, _, hashes, identifier, special, pages, limit, stride,
     kind, platform, shift) = struct.unpack_from(">9I4B", cd)
    check((magic, size, limit, shift) == (0xFADE0C02, len(cd), len(payload), page_shift) and
          (version, identifier) in ((0x20400, 88), (0x20500, 96)) and
          (kind, stride) in ((2, 32), (1, 20)) and platform in (0, 27) and
          struct.unpack_from(">I", cd, 44)[0] == 0, "unsupported CodeDirectory")
    chunk = 1 << shift
    check(2 <= special <= 9 and all(0 < slot <= special for slot in metadata)
          and identifier < hashes - special * stride and
          pages == (limit + chunk - 1) // chunk and hashes + pages * stride == len(cd),
          "CodeDirectory bounds")
    digest = {1: hashlib.sha1, 2: hashlib.sha256}[kind]
    for index, off in enumerate(range(0, limit, chunk)):
        at = hashes + index * stride
        check(cd[at:at+stride] == digest(payload[off:off+chunk]).digest(), "code page hash")
    missing = []
    for slot in range(1, special + 1):
        at = hashes - slot * stride
        want = cd[at:at+stride]
        if slot in metadata:
            check(digest(metadata[slot]).digest() == want, "signed metadata mismatch")
        elif any(want):
            check(slot in SLOTS, "missing embedded signature metadata")
            missing.append(SLOTS[slot])
    cdhash = digest(cd).digest()[:20]
    matched = [name for name, entries in caches.items() if (cdhash, kind) in entries]
    return dict(hash_type=kind, code_pages=pages, missing_metadata=missing, members=matched)


def dependency(cmd, body):
    check(len(body) >= 16, "short path command")
    off, = struct.unpack_from("<I", body, 8)
    if cmd in (0xE, 0xF):
        check(off == 12, "unexpected dyld command")
    else:
        check(len(body) >= 24 and off in (24, 28), "unexpected dependency command")
        if off == 28:
            # Newer dylib_use_command also stores its weak-link bit in flags.
            check(len(body) >= 32, "short dylib_use_command")
            stamp, = struct.unpack_from("<I", body, 12)
            flags, = struct.unpack_from("<I", body, 24)
            check(stamp == 0x1A741800 and not flags & ~0xF and
                  bool(flags & 1) == (cmd == 0x80000018), "dylib use flags")
    path, zero, pad = bytes(body[off:]).partition(b"\0")
    check(zero and not any(pad), "unterminated path or nonzero padding")
    text = path.decode("ascii")
    path_parts(text)
    return text


def commands(data, subtype, path, kind):
    check(len(data) > 32, "short Mach-O")
    magic, cpu, actual, filetype, ncmd, length, _, reserved = struct.unpack_from("<8I", data)
    check((magic, cpu, actual, filetype, reserved) == (0xFEEDFACF, CPU, subtype, kind, 0)
          and 0 < ncmd <= 256 and 32 + length < len(data), "unexpected Mach-O")
    pos, deps, aliases, signatures, info = 32, [], [], [], []
    for _ in range(ncmd):
        check(pos + 8 <= 32 + length, "short load command")
        cmd, n = struct.unpack_from("<II", data, pos)
        check(n >= 8 and n % 8 == 0 and n <= 32 + length - pos, "load command size")
        body = data[pos:pos+n]
        if cmd in IMPORTS:
            deps.append((IMPORTS[cmd], dependency(cmd, body)))
        elif cmd in (0xD, 0xF):
            aliases.append((cmd, dependency(cmd, body)))
        elif cmd == 0x1D:
            check(n == 16, "signature command")
            signatures.append(struct.unpack_from("<II", body, 8))
        elif cmd == 0x19:
            check(n >= 72, "short segment")
            sections, = struct.unpack_from("<I", body, 64)
            check(n == 72 + 80 * sections, "section table")
            for j in range(sections):
                name, seg, _, size, off = struct.unpack_from("<16s16sQQI", body, 72 + j * 80)
                if name.rstrip(b"\0") == b"__info_plist":
                    check(seg.rstrip(b"\0") == b"__TEXT" and size, "embedded plist")
                    info.append((off, size))
        else:
            check(cmd in (0x2, 0x5, 0xB, 0x12, 0x14, 0x1B, 0x1E, 0x26, 0x29, 0x2A,
                          0x32, 0x37, 0x38, 0x3A, 0x8000001C, 0x80000028, 0x80000033, 0x80000034),
                  "unreviewed load command")
        pos += n
    check(pos == 32 + length and len(signatures) == 1 and len(info) <= 1, "Mach-O command counts")
    check(aliases == {2: [], 6: [(0xD, path)], 7: [(0xF, LOADER)]}[kind], "install name mismatch")
    check([name for how, name in deps if how == "loader"] == ([LOADER] if kind == 2 else []),
          "unexpected loader path")
    start, size = signatures[0]
    check(pos <= start < len(data) and start + size == len(data), "signature out of bounds")
    embedded = {}
    if info:
        off, length = info[0]
        check(pos <= off < off + length <= start, "embedded plist bounds")
        embedded[1] = data[off:off+length]
    return deps, start, embedded


def analyze(blob, path, kind, external, caches):
    check(len(blob) >= 48 and struct.unpack_from(">II", blob) == (0xCAFEBABE, 2), "fat binary")
    if path in (INIT, LOADER):
        check(hashlib.sha256(blob).hexdigest() == restore_code.FILES[path][3], "init binary drift")
    end, slices, imports = 48, [], None
    for index, sub in enumerate(SUBTYPES):
        cpu, subtype, start, size, align = struct.unpack_from(">5I", blob, 8 + index * 20)
        check((cpu, subtype, align) == (CPU, sub, 14) and end <= start and not start % 16384 and
              0 < size <= len(blob) - start and not any(blob[end:start]), "fat slice bounds")
        end = start + size
        data = memoryview(blob)[start:end]
        deps, code_limit, embedded = commands(data, sub, path, kind)
        check(imports is None or imports == deps, "dependency list differs between slices")
        imports = deps
        parts = split_signature(data[code_limit:])
        check(not external.keys() & embedded.keys(), "ambiguous plist")
        metadata = {k: b for k, b in parts.items() if 0 < k < ALTERNATE} | embedded | external
        primary = code_directory(parts[0], data[:code_limit], metadata, caches)
        restore_code.cms_verify(bytes(parts[CMS][8:]), bytes(parts[0]))
        if ALTERNATE in parts:
            other = code_directory(parts[ALTERNATE], data[:code_limit], metadata, caches)
            check(primary["hash_type"] == 1 and other["hash_type"] == 2 and
                  primary["code_pages"] == other["code_pages"], "unexpected alternate directory")
            primary["alternate"] = other
        else:
            check(primary["hash_type"] == 2, "no SHA-256 CodeDirectory")
        slices.append(dict(cpu_subtype=hex(sub), **primary))
    check(end == len(blob), "unexpected fat trailer")
    return dict(imports=imports, slices=slices)
