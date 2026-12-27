"""Narrow, offline index reader for the pinned clear 26C5035r msys member."""
from collections import Counter
import ctypes
from hashlib import sha256
from pathlib import Path
import re
import struct
import tempfile

from .volume import inputs, check

ROLE = "Ap,SystemVolumeCanonicalMetadata"
MEMBER = "Firmware/141-22233-021.dmg.aea.mtree"
SIZE = 79018205
PIN = "1b6698c1482d4f02b58623a422b71075db8ed99ff7894bb6b50d78ed5a7d9196"
CODEC = inputs.LAB/"stock/tools/lib/liblzfse.so"
LIB = "b8c6dac99d1565990b451c3f6ed2fa6182004640e880f7fd71f7ede2b46c3ae6"
ARCHIVE = "8a514f7e58a315c6208a765cefd02c4ce48855b3abac11dde5e644839f176a66"
FILES = (
    (b"digest.db", 135528448, "789701fffec02abe9b1946349216bfbd6ec5293c7b87ee218e3cf559d037f558"),
    (b"mtree.txt", 91429842, "2c0db13583602ec39381a8d512cbd4c82d4f35c4481feefa9cf94a00a5f840cd"),
)
PAGE = 16384
B = 4096


def _expand(raw, decoder):
    block = 4 << 20
    check(raw[:27] == bytes.fromhex("308404b5b8d71604494d345016046d737973160130048404b5b8c2")
          and raw[27:39] == b"pbze"+struct.pack(">Q", block), "msys IM4P or PBZE")
    buf, archive, at = ctypes.create_string_buffer(block+1), bytearray(), 39
    for i in range(55):
        size, packed = struct.unpack_from(">QQ", raw, at)
        at += 16
        check(size == (block if i < 54 else 466118) and 0 < packed < size
              and at+packed <= len(raw), "msys chunk bounds")
        frame = raw[at:at+packed]
        check(frame[:4] == b"bvx2" and frame[-4:] == b"bvx$" and
              decoder(buf, block+1, frame, packed, None) == size, "msys frame")
        archive.extend(buf[:size])
        at += packed
    check(at == len(raw) and sha256(archive).hexdigest() == ARCHIVE, "msys archive")
    return memoryview(archive).toreadonly()


def unpack(raw, codec=CODEC):
    """Return digest.db and mtree.txt as read-only views. Never extract archive paths."""
    check(len(raw) == SIZE and sha256(raw).hexdigest() == PIN, "msys pin")
    binary = inputs.regular(codec, 64 << 10)
    check(sha256(binary).hexdigest() == LIB, "LZFSE decoder drift")
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp)/"liblzfse.so"
        source.write_bytes(binary)
        decode = ctypes.CDLL(str(source)).lzfse_decode_buffer
        decode.restype = ctypes.c_size_t
        decode.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                           ctypes.c_size_t, ctypes.c_void_p]
        data = _expand(raw, decode)
    check(data[:17] == b"AA01F\0TYP1DPATP\0\0", "msys root")
    at, items = 70, []
    for name, size, pin in FILES:
        check(data[at:at+26] == b"AA01W\0TYP1FPATP\x09\0"+name
              and data[at+79:at+87] == b"DATB"+struct.pack("<I", size), "msys member")
        at += 87
        item = data[at:at+size]
        check(len(item) == size and sha256(item).hexdigest() == pin, "msys content")
        items.append(item)
        at += size
    check(at == len(data), "msys extra file")
    return tuple(items)


def catalog(mtree, targets):
    """Index exact paths only, keeping links opaque and missing paths absent."""
    counts, rows, stack = Counter(), {}, []
    defaults = root = False
    for line in bytes(mtree).replace(b"\\\n", b"").splitlines():
        if not line or line.startswith(b"#"):
            continue
        if line.startswith(b"/"):
            check(not defaults and not root and line == b"/set type=file xattrsdigest=none.0",
                  "mtree defaults")
            defaults = True
            continue
        if line == b"..":
            check(bool(stack), "mtree underflow")
            stack.pop()
            continue
        raw_name, *attrs = line.split()
        name = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), raw_name).decode()
        fields = dict(entry.split(b"=", 1) for entry in attrs)
        kind = fields.get(b"type", b"file").decode()
        inode = int(fields[b"inode"])
        check(len(fields) == len(attrs) and inode > 0 and kind in ("file", "dir", "link"),
              "mtree fields")
        if name == ".":
            check(defaults and not root and kind == "dir" and inode == 2, "mtree root")
            root = True
            stack.append("")
            continue
        check(0 < len(stack) <= 32 and name != ".." and "/" not in name and "\0" not in name
              and "\\" not in name, "mtree component")
        path = "/".join((*stack, name))
        counts[kind] += 1
        if len(stack) == 4 and stack[1:3] == ["System", "Library"] and stack[3] in (
                "LaunchDaemons", "LaunchAgents"):
            counts[stack[3]] += 1
        if name.startswith("dyld_shared_cache_"):
            counts["shared_cache_names"] += 1
        if path in targets:
            check(path not in rows, "mtree duplicate path")
            key = fields.get(b"xattrsdigest", b"none.0")
            check(re.fullmatch(rb"(?:none\.0|authapfs\.\d+)", key), "mtree attribute key")
            stream = (int(key.split(b".")[1]) or inode) if kind == "file" else None
            rows[path] = dict(kind=kind, inode=inode, stream=stream)
        if kind == "dir":
            stack.append(name)
    check(root and not stack, "mtree incomplete")
    counts.setdefault("shared_cache_names", 0)
    return rows, dict(counts)


def _level(db, parent, kind):
    """Follow the internal page references in order and cross-check sibling links."""
    for i, (number, first) in enumerate(parent):
        page = db[number*PAGE:(number+1)*PAGE]
        check(0 < number < len(db)//PAGE and len(page) == PAGE, "B-tree page bounds")
        left = parent[i-1][0] if i else 0
        right = parent[i+1][0] if i+1 < len(parent) else 0
        pgno, prev, nxt, flags, lo, hi = struct.unpack_from("<4IHH", page)
        check((pgno, prev, nxt, flags) == (number, left, right, kind)
              and 20 < lo <= hi < PAGE and lo % 2 == 0, "B-tree page links")
        offsets = struct.unpack_from(f"<{(lo-20)//2}H", page, 20)
        check(hi == min(offsets) and max(offsets) <= PAGE-9
              and len(set(offsets)) == len(offsets), "B-tree slots")
        yield page, offsets, first


def _children(db, parents):
    children = []
    for page, offsets, first in _level(db, parents, 1):
        for i, start in enumerate(offsets):
            size, child, flags = struct.unpack_from("<IIB", page, start)
            check(size == (16 if children else 0) and not flags and start+9+size <= PAGE,
                  "B-tree branch")
            key = struct.unpack_from("<QQ", page, start+9) if size else (0, 0)
            check((i or key == first) and (not children or children[-1][1] < key), "B-tree separator")
            children.append((child, key))
    return children


def lookup(db, wanted):
    """Validate Berkeley tree geometry and leaf keys. Return only requested streams."""
    check(len(db) == FILES[0][1] and struct.unpack_from("<6I", db) == (0x53162, 3, PAGE, 0, 0, 32)
          and not any(db[24:PAGE]), "digest.db header")
    branches = _children(db, [(1, (0, 0))])
    leaves = _children(db, branches)
    check(len(branches) == 16 and len(leaves) == 8254 and
          sorted(x[0] for x in branches+leaves) == list(range(2, len(db)//PAGE)), "B-tree coverage")
    selected = {i: [] for i in wanted}
    last = (-1, -1)
    total = streams = 0
    for page, offsets, first in _level(db, leaves, 2):
        for j, start in enumerate(offsets):
            ks, vs, flags, stream, pos = struct.unpack_from("<IIBQQ", page, start)
            key = stream, pos
            check(ks == 16 and not flags and start+25+vs <= PAGE and key > last
                  and (j or key == first), "B-tree key or order")
            if stream == 0:
                check(pos == 0 and vs == 64 and page[start+25:start+89] == struct.pack("<II56x", 1, 1),
                      "digest.db metadata")
            else:
                n, size, digest, pad = struct.unpack_from("<HB32sB", page, start+25)
                check(vs == 36 and size == 32 and not pad and 1 <= n <= 4
                      and pos % PAGE in (0, 2, 4), "digest.db measurement")
                total += 1
                streams += last[0] != stream
                if stream in selected:
                    selected[stream].append((pos, n, digest))
            last = key
    check((total, streams) == (2038430, 254306), "digest.db totals")
    return selected, dict(branch_pages=1+len(branches), leaf_pages=len(leaves),
                          records=total, streams=streams)


def compare(rows, data=None):
    """Check the observed 4 KiB span and alternate tail measurements, if bytes exist."""
    check(bool(rows), "empty digest stream")
    expected, primary, span, matched, covered = [], 0, 0, 0, 0
    for pos, n, digest in rows:
        check(len(digest) == 32 and 1 <= n <= 4, "digest row shape")
        if expected:
            check((pos, n) == expected.pop(0), "unexpected tail measurement")
        else:
            check(pos == span and span % PAGE == 0, "digest offset")
            primary += 1
            if n < 4:
                expected = [(pos+2, (n+1)//2), (pos+4, 1)]
            span += n*B
        tag = pos % PAGE
        start, size = pos-tag, n*B*(tag or 1)
        if data is not None and start < len(data):
            covered += 1
            matched += sha256(data[start:start+size].ljust(size, b"\0")).digest() == digest
    check(not expected, "missing tail measurement")
    result = dict(primary_segments=primary, auxiliary_segments=len(rows)-primary, padded_bytes=span)
    if data is not None:
        fits = span-B < len(data) <= span
        result.update(recovery_bytes=len(data), size_in_range=fits, compared_segments=covered,
                      matching_segments=matched, all_match=fits and matched == len(rows))
    return result
