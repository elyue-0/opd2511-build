"""Read only the signed 26C5035r AppCryptex. No mounting or APFS repair."""
from hashlib import sha256
import struct
from uuid import UUID

from offline.apfs_fixture import preflight
from .volume import check

B = preflight.BS
SIZE = 54525952
DIGEST = "797bb1e07e354e80e75d3be2658d8f586b343dbdc05cb93cb880e772ab0d23d1"
APP = "141-22106-021.dmg"
VOLUME = "F2AEA010-C8EB-4AF8-92A9-4B90781CD668"
OMAP, FEXT = 11, 31
head = preflight.header
read = struct.unpack_from


def checkpoint(block):
    # The App volume has a REAP_LIST in addition to the four kinds handled
    # by the restore preflight. Keep the restore reader's allowlist intact.
    zero = block(0)
    check(head(zero) == (1, 18, preflight.NX, 0) and
          read("<4sIQ", zero, 32) == (b"NXSB", B, SIZE // B), "App block zero")
    count, _, base = read("<IIQ", zero, 104)
    check((count, base) == (8, 11881), "descriptor range")
    candidates = [(read("<Q", block(i), 16)[0], i) for i in range(base, base + count)
                  if block(i)[32:36] == b"NXSB"]
    check(sorted(candidates)[-2:] == [(17, 11886), (18, 11888)], "checkpoint selection")
    nx, table = block(11888), block(11887)
    check(head(nx) == (1, 18, preflight.NX, 0) and nx[32:48] == zero[32:48]
          and nx[72:88] == zero[72:88] and read("<IIQQ6I", nx, 104) ==
          (8, 124, 11881, 11741, 0, 37, 6, 2, 32, 5), "active checkpoint")
    check(head(table) == (11887, 18, preflight.CPM, 0) and read("<II", table, 32) == (1, 5),
          "active checkpoint map")
    types = (0x80000011, 0x80000005, 0x80000002, 0x80000002, 0x80000012)
    for j, typ in enumerate(types):
        actual, sub, size, pad, fs, oid, pos = preflight.MAP.unpack_from(table, 40 + j*preflight.MAP.size)
        check((actual, sub, size, pad, fs, pos) == (typ, 9 if j in (2, 3) else 0, B, 0, 0, 11773+j)
              and head(block(pos)) == (oid, 18, typ, sub), "App ephemeral object")
    check(read("<IQ", nx, 180) == (1, 1026) and not any(nx[192:184+100*8]), "App volume set")
    return read("<Q", nx, 160)[0]


def pairs(node, flags, level):
    observed, depth, count, off, size = read("<HHIHH", node, 32)
    fixed = bool(flags & 4)
    width = 4 if fixed else 8
    end = B - (40 if flags & 1 else 0)
    check((observed, depth, off) == (flags, level, 0) and 0 < width*count <= size < end-56,
          "node flags or table bounds")
    floor = end
    top = 56 + size
    for i in range(count):
        if fixed:
            key, val = read("<HH", node, 56 + i*width)
            kl, vl = 16, 8 if level else 16
        else:
            key, kl, val, vl = read("<4H", node, 56 + i*width)
        start, stop = 56 + size + key, end - val
        floor = min(floor, stop)
        top = max(top, start+kl)
        check(8 <= kl and 0 < vl and top <= floor and stop+vl <= end, "node record bounds")
        yield node[start:start+kl], node[stop:stop+vl]


def fixed_tree(block, root, kind, depth):
    """Read the physical object map or file-extent index on this fixture."""
    check(depth in (0, 1) and kind in (OMAP, FEXT), "unexpected fixed tree")
    seen = set()

    def visit(addr, level):
        check(addr not in seen, "repeated index node")
        seen.add(addr)
        node = block(addr)
        is_root = addr == root
        oid, xid, typ, sub = head(node)
        check((oid, typ, sub) == (addr, 0x40000002 if is_root else 0x40000003, kind)
              and xid in ((13,) if kind == FEXT else (13, 18)), "fixed index identity")
        for key, val in pairs(node, 4 | int(is_root) | (2 if not level else 0), level):
            k = read("<QQ", key)
            if level:
                rows = list(visit(read("<Q", val)[0], level-1))
                check(rows[0][0] == k, "child key mismatch")
                yield from rows
            else:
                yield k, read("<IIQ" if kind == OMAP else "<QQ", val)

    rows = list(visit(root, depth))
    keys = [key for key, _ in rows]
    check(keys == sorted(set(keys)) and read("<6IQQ", block(root), B-40) ==
          (18, B, 16, 16, 16, 16, len(rows), len(seen)), "index counts or ordering")
    return dict(rows)


def omap(block, addr, container):
    obj = block(addr)
    flags, snaps, typ, _, tree = read("<4IQ", obj, 32)
    check(head(obj) == (addr, 18, 0x4000000b, 0) and
          (flags, snaps, typ) == (int(container), 0, 0x40000002), "App OMAP")
    return fixed_tree(block, tree, OMAP, 0 if container else 1)


def file_tree(block, addr, mapping, root_hash):
    """All child IDs in this measured B-tree are relative to the root OID."""
    seen = set()

    def visit(oid, level, digest):
        check(oid not in seen and level >= 0, "repeated or deep filesystem node")
        seen.add(oid)
        node = block(mapping[oid])
        check(not any(node[:32]) and sha256(node).digest() == digest, "filesystem node hash")
        flags = 24 | int(oid == addr) | (2 if not level else 0)
        for key, val in pairs(node, flags, level):
            if not level:
                yield key, val
            else:
                check(len(val) == 40, "hashed child extent")
                child, = read("<Q", val)
                yield from visit(addr + child, level-1, val[8:])

    rows = list(visit(addr, 2, root_hash))
    check(seen == mapping.keys() and len(seen) == 321 and len(rows) == 15274 and
          read("<6IQQ", block(mapping[addr]), B-40) ==
          (450, B, 0, 0, 83, 208, len(rows), len(seen)), "sealed B-tree counts")
    return rows


def catalog(data, root_hash):
    check(isinstance(data, bytes) and len(data) == SIZE and sha256(data).hexdigest() == DIGEST,
          "AppOS whole-image digest")

    def block(addr):
        check(0 <= addr < SIZE//B, "App block range")
        return data[addr*B:(addr+1)*B]

    container = omap(block, checkpoint(block), True)
    check(container == {(1026, 18): (0, B, 7)}, "container volume mapping")
    volume = block(7)
    check(head(volume) == (1026, 18, 13, 0) and volume[32:40] == b"APSB\0\0\0\0" and
          read("<Q", volume, 56) == (33,) and read("<Q", volume, 264) == (1,) and
          volume[240:256] == UUID(VOLUME).bytes and volume[704:960].split(b"\0", 1)[0] == b"AppCryptex"
          and read("<HHQ", volume, 964) == (0, 0, 0) and not any(volume[1008:1024]), "App volume identity")
    index, root = read("<QQ", volume, 128)
    seal, fext, kind = read("<QQI", volume, 1024)
    check((root, seal, kind) == (1371, 1369, 0x40000002), "App volume trees")
    mapping = omap(block, index, False)
    flags, size, loc = mapping.pop((seal, 13))
    meta = block(loc)
    check((flags, size) == (0, B) and head(meta) == (seal, 13, 30, 0) and
          read("<IIIIQ", meta, 32) == (2, 0, 1, 128, 0) and meta[128:160] == root_hash,
          "App signed root hash or seal state")
    nodes = {i: v for (i, t), (f, n, v) in mapping.items() if (t, f, n) == (13, 8, B)}
    check(len(nodes) == len(mapping) and len(set(nodes.values())) == len(nodes), "App node mappings")
    rows = file_tree(block, root, nodes, root_hash)
    extents = fixed_tree(block, fext, FEXT, 1)
    check(len(extents) == 2136, "App file extent count")
    return rows, extents, block
