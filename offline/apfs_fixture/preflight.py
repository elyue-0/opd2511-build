"""Read-only APFS checkpoint-order preflight. Python 3.11+. No arbitrary media paths.

CLI: python3 -B offline/apfs_fixture/preflight.py [--fixed] [--require-order] [--self-test]
The CLI is pinned to two laboratory blank files. inspect_container(data) also
accepts read-only raw APFS container bytes from a separately authorized fresh
blank sample (e.g. hdiutil without partitioning or UDIF wrapping). It neither
opens files nor mounts anything. This narrow check is not filesystem validation.

Structures: Apple File System Reference (2020-06-22), pp. 26-31 and 40-42
https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf
The order check is a separate compatibility constraint, not inferred just from
the structure definitions. See linux-apfs/apfsprogs upstream commits
19b8d6d835ecd0ed146a41cf3264703e106fb249 (check), de8104f57a8cc816cb1431ce8efff2717e594326
(formatter) and d7c51ee27a7a5a919897c5200fa5a73b9c9d2a20 (ring wrap).
"""
import argparse
from dataclasses import dataclass, asdict
from hashlib import sha256
import json
import mmap
import os
from pathlib import Path
import stat
import struct
import sys

WORK = Path(__file__).resolve().parents[3] / "m1-work"
OLD = ("apfs-empty-7b_tv5y2", "752a9d600cf0683d5128a3c8f7770cadfe698866914ec4e3bba676daf18cdf88")
NEW = ("apfs-resolute-blank-deb6f57a", "557aed57429e95cdaae6c47dc67d9d783b8ce1c7eaa35b3ea2dfb815991bbb73")
BS = 4096
MAP = struct.Struct("<IIIIQQQ")
NX, CPM = 0x80000001, 0x4000000c
ROLES = {(0x80000011, 0): "NX_REAPER", (0x80000005, 0): "SPACEMAN",
         (0x80000002, 9): "SPACEMAN_FREE_QUEUE_ROOT", (0x80000003, 9): "SPACEMAN_FREE_QUEUE_NODE"}


def require(valid, message):
    if not valid:
        raise ValueError(message)


def header(obj):
    # APFS stores one Fletcher-64 per object, including multi-block objects.
    m = 0xffffffff
    a = b = 0
    for word, in struct.iter_unpack("<I", obj[8:]):
        a = (a + word) % m
        b = (b + a) % m
    lo = m - (a + b) % m
    require(obj[:8] == struct.pack("<II", lo, m - (a + lo) % m), "object checksum")
    return struct.unpack_from("<QQII", obj, 8)


@dataclass(frozen=True)
class Ring:
    base: int
    capacity: int
    index: int
    length: int
    next_index: int

    def validate(self, total):
        require(0 < self.capacity < (1 << 31) and 0 < self.base <= total - self.capacity, "ring bounds")
        require(0 <= self.index < self.capacity and 0 < self.length <= self.capacity
                and self.next_index == (self.index + self.length) % self.capacity, "ring cursor")

    def address(self, offset):
        return self.base + (self.index + offset) % self.capacity

    def span(self, addr, size):
        require(size > 0 and size % BS == 0, "object size")
        require(self.base <= addr < self.base + self.capacity, "outside data ring")
        start = (addr - self.base - self.index) % self.capacity
        require(start + size // BS <= self.length, "outside active data")
        return range(start, start + size // BS)


def order(ring, entries):
    """Preserve on-disk order. Check extent coverage separately from ordering."""
    used = set()
    mismatch = None
    cursor = 0
    for i, (addr, size) in enumerate(entries):
        span = ring.span(addr, size)
        require(used.isdisjoint(span), "object overlap")
        used.update(span)
        expected = ring.address(cursor)
        if addr != expected and mismatch is None:
            mismatch = dict(entry=i, address=hex(addr), expected=hex(expected))
        cursor += len(span)
    require(len(used) == ring.length, "active data hole")
    return mismatch


def inspect_container(data):
    """Parse the highest-XID checkpoint. Fail closed instead of fallback or repair."""
    require(memoryview(data).readonly and len(data) >= 4*BS and len(data) % BS == 0, "raw read-only APFS bytes")
    total = len(data) // BS

    def block(n):
        require(0 <= n < total, "block outside container")
        return data[n*BS:(n+1)*BS]

    zero = block(0)
    require(zero[32:36] == b"NXSB" and header(zero)[2:] == (NX, 0), "block-zero NXSB")
    require(struct.unpack_from("<IQ", zero, 36) == (BS, total), "expected exact 4 KiB raw container")
    count, = struct.unpack_from("<I", zero, 104)
    base, = struct.unpack_from("<Q", zero, 112)
    require(2 <= count < (1 << 31) and 0 < base <= total - count, "contiguous descriptor area required")
    # Block zero can be stale. Its ring cursors are not used to select the checkpoint.
    candidates = []
    for n in range(base, base + count):
        raw = block(n)
        if raw[32:36] == b"NXSB":
            xid, = struct.unpack_from("<Q", raw, 16)
            candidates.append((xid, n))
    require(candidates, "no checkpoint NXSB")
    xid, at = max(candidates)
    require(xid and sum(x == xid for x, _ in candidates) == 1, "ambiguous checkpoint")
    nx = block(at)
    require(header(nx) == (1, xid, NX, 0) and nx[32:48] == zero[32:48]
            and nx[72:88] == zero[72:88], "checkpoint identity")
    dc, cc, db, cb, dn, cn, di, dl, ci, cl = struct.unpack_from("<IIQQ6I", nx, 104)
    desc = Ring(db, dc, di, dl, dn)
    area = Ring(cb, cc, ci, cl, cn)
    desc.validate(total)
    area.validate(total)
    require((base, count) == (db, dc) and (db + dc <= cb or cb + cc <= db), "ring identity or overlap")
    require(dl >= 2 and desc.address(dl - 1) == at, "checkpoint descriptor tail")
    spaceman, _, reaper = struct.unpack_from("<QQQ", nx, 152)
    entries, ids, spans = [], set(), []
    for j in range(dl - 1):
        n = desc.address(j)
        raw = block(n)
        require(header(raw) == (n, xid, CPM, 0), "checkpoint map identity")
        flags, count = struct.unpack_from("<II", raw, 32)
        require(flags == int(j == dl - 2) and 0 < count <= (BS - 40) // MAP.size, "map flags or count")
        for k in range(count):
            typ, sub, size, pad, fs, oid, addr = MAP.unpack_from(raw, 40 + k * MAP.size)
            require(not pad and not fs and oid and oid not in ids, "container ephemeral identity")
            require((typ, sub) in ROLES, "unsupported ephemeral type")
            ids.add(oid)
            spans.append((addr, size))
            entries.append(dict(map_block=hex(n), slot=k, role=ROLES[typ, sub], oid=hex(oid),
                                paddr=hex(addr), size=size, type=hex(typ), subtype=hex(sub)))
    mismatch = order(area, spans)
    for e, (addr, size) in zip(entries, spans):
        obj = b"".join(block(area.address(i)) for i in area.span(addr, size))
        require(header(obj) == (int(e["oid"], 16), xid, int(e["type"], 16), int(e["subtype"], 16)),
                "ephemeral object identity")
    for role, oid in (("NX_REAPER", reaper), ("SPACEMAN", spaceman)):
        require([e["oid"] for e in entries if e["role"] == role] == [hex(oid)], role + " reference")
    return dict(scope="raw checkpoint geometry only", block_size=BS, container_blocks=total,
                checkpoint_xid=xid, nxsb_block=hex(at), descriptor=asdict(desc), data=asdict(area),
                entries=entries, object_checksums=True, active_coverage=True, first_mismatch=mismatch,
                sequential=mismatch is None, apple_mount_verified=False)


def inspect_pinned(fixed):
    directory, digest = NEW if fixed else OLD
    path = WORK / directory / "empty.apfs"
    st = path.lstat()
    require(path.resolve() == path and stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and
            stat.S_IMODE(st.st_mode) == 0o400 and st.st_nlink == 1 and st.st_size == 128 << 20, "fixture identity")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        require(os.path.samestat(st, os.fstat(fd)), "fixture replaced")
        with mmap.mmap(fd, 0, access=mmap.ACCESS_READ) as data:
            require(sha256(data).hexdigest() == digest, "fixture digest")
            result = inspect_container(data)
            require(st.st_mtime_ns == os.fstat(fd).st_mtime_ns and sha256(data).hexdigest() == digest,
                    "fixture changed during read")
        expected = None if fixed else dict(entry=1, address="0x44", expected="0x42")
        require(result["first_mismatch"] == expected, "unexpected observation")
        return dict(sample=directory, sha256=digest, **result)
    finally:
        os.close(fd)


def controls():
    # Synthetic extents only. No alternative image or checksum is generated.
    r = Ring(100, 8, 7, 4, 3)
    r.validate(108)
    require(order(r, [(107, 2*BS), (101, BS), (102, BS)]) is None, "wrapped extent")
    require(order(r, [(107, 2*BS), (102, BS), (101, BS)]) ==
            dict(entry=1, address="0x66", expected="0x65"), "permutation")
    cases = [("object overlap", [(107, 2*BS), (100, BS)]), ("active data hole", [(107, BS)]),
             ("object size", [(107, BS - 1)]), ("outside data ring", [(108, BS)]),
             ("outside active data", [(102, 2*BS)])]
    for reason, entries in cases:
        try:
            order(r, entries)
        except ValueError as exc:
            require(str(exc) == reason, "wrong rejection")
        else:
            raise ValueError("missed " + reason)
    return ["wrapped extent", "permutation"] + [reason for reason, _ in cases]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fixed", action="store_true", help="check the pinned Resolute blank file")
    p.add_argument("--require-order", action="store_true", help="exit 2 on sequential-order mismatch")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    result = inspect_pinned(args.fixed)
    if args.self_test:
        result["controls"] = controls()
    print(json.dumps(result, indent=2))
    return 2 if args.require_order and not result["sequential"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, struct.error) as exc:
        sys.exit(f"FAIL: {exc}")
