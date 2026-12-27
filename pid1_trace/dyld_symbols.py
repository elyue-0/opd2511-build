"""Read the import-name table and export trie in pinned recovery Mach-O files.

Only link-edit metadata is interpreted. No fixup slots, code, runtime mappings
or pointer-authentication fields are followed.
"""
from typing import NamedTuple
import struct

from root_path.volume import check

REEXPORT = 0x08
WEAK_DEF = 0x04
RESOLVER = 0x10
VARIANT = 0x20
MAX_NAME = 4096


class Import(NamedTuple):
    ordinal: int
    weak: bool
    name: bytes
    addend: int


class Export(NamedTuple):
    flags: int
    ordinal: int = 0
    alias: bytes = b""
    value: int | None = None
    auxiliary: int | None = None


def uleb(blob, pos, end):
    check(0 <= pos < end <= len(blob), "ULEB extent")
    value = 0
    for bit in range(0, 64, 7):
        check(pos < end <= len(blob), "truncated ULEB")
        digit = blob[pos]
        pos += 1
        check(bit < 63 or digit <= 1, "overflowing ULEB")
        value |= (digit & 127) << bit
        if not digit & 128:
            check(not bit or digit, "noncanonical ULEB")
            return value, pos
    raise ValueError("unterminated ULEB")


def cstring(blob, start, end, *, empty=False):
    check(0 <= start < end <= len(blob), "string extent")
    stop = blob.find(b"\0", start, min(end, start+MAX_NAME+1))
    check(stop > start or (empty and stop == start), "empty, unterminated or long string")
    return blob[start:stop], stop+1


def imports(blob, count):
    """Decode only formats 1 and 2 with uncompressed symbol strings."""
    check(28 <= len(blob) <= 8 << 20, "chained header bounds")
    ver, starts, base, pool, n, fmt, compressed = struct.unpack_from("<7I", blob)
    check(ver == compressed == 0 and fmt in (1, 2) and n <= 65536, "import format")
    stride = fmt * 4
    limit = base + n*stride
    check(28 <= starts < base <= limit <= pool <= len(blob) and pool-limit < 8
          and not any(blob[limit:pool]), "chained imports extent")
    result = []
    for pos in range(base, limit, stride):
        packed, = struct.unpack_from("<I", blob, pos)
        ordinal = packed & 255
        if ordinal > 240:
            ordinal -= 256
        check(ordinal == -3 or 0 <= ordinal <= count, "unexpected library ordinal")
        name, _ = cstring(blob, pool + (packed >> 9), len(blob))
        addend = struct.unpack_from("<i", blob, pos+4)[0] if fmt == 2 else 0
        result.append(Import(ordinal, bool(packed & 256), name, addend))
    return result


def terminal(blob, pos, end, count):
    flags, pos = uleb(blob, pos, end)
    value, pos = uleb(blob, pos, end)
    kind = flags & 3
    check(flags < 64 and kind != 3 and (flags & 0x38) in (0, REEXPORT, RESOLVER, VARIANT)
          and not (kind and flags & 0x38), "unsupported export flags")
    item = Export(flags, value=value)
    if flags & REEXPORT:
        check(1 <= value <= count, "re-export ordinal")
        alias, pos = cstring(blob, pos, end, empty=True)
        item = Export(flags, value, alias)
    elif flags & (RESOLVER | VARIANT):
        auxiliary, pos = uleb(blob, pos, end)
        item = Export(flags, value=value, auxiliary=auxiliary)
    check(pos == end, "trailing terminal data")
    return item


def exports(blob, count):
    """Require unique, bounded, nonoverlapping nodes and a NUL-padded tail."""
    check(0 < len(blob) <= 8 << 20, "export trie size")
    pending = [(0, b"", 0)]
    ends, result = {}, {}
    while pending:
        start, prefix, depth = pending.pop()
        check(0 <= start < len(blob) and start not in ends and len(ends) < 250000
              and len(prefix) <= MAX_NAME and depth < 256, "export node repetition or bounds")
        length, pos = uleb(blob, start, len(blob))
        end = pos + length
        check(end < len(blob), "export record extent")
        if length:
            check(prefix and prefix not in result, "duplicate or anonymous export")
            result[prefix] = terminal(blob, pos, end, count)
        pos, labels = end+1, set()
        for _ in range(blob[end]):
            label, pos = cstring(blob, pos, len(blob))
            target, pos = uleb(blob, pos, len(blob))
            check(label[0] not in labels and 0 < target < len(blob), "ambiguous export edge")
            check(len(prefix)+len(label) <= MAX_NAME and len(ends)+len(pending) < 250000,
                  "export trie growth")
            labels.add(label[0])
            pending.append((target, prefix+label, depth+1))
        ends[start] = pos
    end = 0
    for begin, pos in sorted(ends.items()):
        # Each pinned provider has a short zero run immediately after the root.
        check(begin == end or (end == ends[0] and 0 < begin-end <= 7 and not any(blob[end:begin])),
              "unaccounted or overlapping trie data")
        end = pos
    check(len(blob)-end <= 7 and not any(blob[end:]), "export trie padding")
    return result
