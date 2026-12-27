"""Compare offline fileset registration paths against the four historical APFS stops."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import plistlib
import struct

from .apfs_roles import check, pinned
from .mount_sample import extent
from offline.root_contract import prelink
from policy_restore import prelink as p

APFS, STORAGE, ZLIB, KERNEL = prelink.APFS, prelink.STORAGE, prelink.ZLIB, p.cc.KERNEL
SELECT = sorted(prelink.ADDED | {ZLIB})
NEW = p.LAB / "enforced/52137415235/mapping-00xaopgp/apfs"
OLD, PREVIOUS = p.HISTORY["apfs"]
CURRENT = "413d4610e93230d8d84853f4080f8498171bc68b013d1796f60d8adad45217af"
PINS = {
    PREVIOUS: ("1424f5c4ef21456a8ca8b59f27999d679ad8fda8ccba4a955414d365c47a07af",
               "a3020e0c7a5e69b1d3fd2e066e64f31dce4db1d45903c8e2827f5530cfeae589"),
    CURRENT: ("fb183c3da511810ed1ce9fe89f14027c971be2142d740cffd7aea6632a1c0546",
              "3050ffae7696f5479ab1945c31c7b7445a2259f454e21bbb272bdd2db334418c"),
}
TYPES = [3, 4, 7, 8, 9, 10, 11, 12]
CLIENTS = [(APFS, APFS, "IOResources"), (ZLIB, ZLIB, "IOResources"),
           (APFS, "AppleAPFSMediaBSDClient", "AppleAPFSMedia"),
           (APFS, "AppleAPFSVolumeBSDClient", "AppleAPFSVolume"),
           (STORAGE, "IOMediaBSDClient", "IOMedia")]
KEY_IMPORTS = {
    APFS: ("_vfs_fsadd", "_vfs_fsremove", "_vfs_isrdonly", "_IOBSDNameMatching",
           "_IOBSDMountChange", "_decmpfs_init", "_decmpfs_read_compressed",
           "_decmpfs_pagein_compressed", "_decmpfs_validate_compressed_file"),
    ZLIB: ("_register_decmpfs_decompressor", "_unregister_decmpfs_decompressor"),
}
CALLS = {
    "_bsd_init": {0x4a0: "_vfsinit", 0x4d0: "_OSKextLoadKextWithIdentifier",
                  0x534: "_native_apfs_probe_checkpoint", 0x69c: "_IOKitBSDInit",
                  0x72c: "_IOFindBSDRoot", 0x780: "_vfs_mountroot", 0x7f0: "_VFS_ROOT"},
    "_IOKitBSDInit": {0x18: "__ZN9IOService15publishResourceEPKcP8OSObject"},
    "_IOFindBSDRoot": {0xc0: "__ZN9IOService22waitForMatchingServiceEP12OSDictionaryy"},
    "_vfs_fsadd": {0x3d8: "_vfstable_add"},
}


def resources(meta):
    for bid, name, provider in CLIENTS:
        entry = meta[bid]["IOKitPersonalities"][name]
        check(entry["IOProviderClass"] == provider and entry["IOResourceMatch"] == "IOBSD"
              and entry["CFBundleIdentifier"] == bid, "IOBSD resource " + name)
    plugin = meta[ZLIB]["IOKitPersonalities"][ZLIB]
    prefix = "com.apple.AppleFSCompression.providesType"
    offered = {int(k[len(prefix):]): v for k, v in plugin.items() if k.startswith(prefix)}
    check(sorted(offered) == TYPES and all(v is True for v in offered.values()),
          "compression type declarations")


def got(image):
    """Resolve only the two non-lazy pointer sections of these four storage consumers."""
    data = image.data
    st, n, strings, length = struct.unpack_from("<4I", data, image.commands[2])
    indirect, total = struct.unpack_from("<II", data, image.commands[11]+48)
    check(st+16*n <= len(data) and strings+length <= len(data) and
          indirect+4*total <= len(data), "storage import table bounds")
    cursor = image.base + 32
    for _ in range(struct.unpack_from("<I", data, image.base+16)[0]):
        cmd, size = struct.unpack_from("<II", data, cursor)
        if cmd == 25:
            for pos in range(cursor+72, cursor+size, 80):
                sec, seg, va, width = struct.unpack_from("<16s16sQQ", data, pos)
                sec = sec.rstrip(b"\0")
                if sec not in (b"__auth_got", b"__got"):
                    continue
                flags, first = struct.unpack_from("<II", data, pos+64)
                check(seg.rstrip(b"\0") == b"__DATA_CONST" and flags & 255 == 6 and
                      width % 8 == 0 and first + width//8 <= total, "storage pointer section")
                for i in range(width//8):
                    index, = struct.unpack_from("<I", data, indirect+4*(first+i))
                    check(index < n, "storage symbol index")
                    off, typ = struct.unpack_from("<IB", data, st+16*index)
                    check(off < length and typ == 1, "expected external storage reference")
                    key = data[strings+off:data.index(0, strings+off, strings+length)].decode()
                    yield va+8*i, key, sec == b"__auth_got"
        cursor += size


def bindings(kc, meta, members, symbols):
    owner = p.cc.spans(members)[1]
    expected, initializers = {}, {}
    for bid in SELECT:
        image = members[bid]
        for va, name, auth in got(image):
            check(va not in expected and owner(va, 8) == (bid, "__DATA_CONST"), "GOT owner")
            expected[va] = bid, name, auth
        off, length = image.sections["__DATA_CONST", "__mod_init_func"]
        check(length and length % 8 == 0, "module initializer bounds")
        for pos in range(off, off+length, 8):
            va = p.cc.LINK + pos
            check(va not in initializers and owner(va, 8) == (bid, "__DATA_CONST"), "init owner")
            initializers[va] = bid
    slots = expected.keys() | initializers.keys()
    found = {va: (target, auth, attrs) for va, target, auth, attrs in p.cc.chains(kc, 8, {})
             if va in slots}
    check(found.keys() == slots and len(expected) == 894 and len(initializers) == 17,
          "storage GOT or initializer count")
    names, targets = {}, {found[va][0] for va in expected}
    for bid in {owner(target)[0] for target in targets}:
        check(bid in members, "unknown storage provider")
        names.update(p.cc.symbol_names(members[bid], targets))
    records, counts, calls = {}, {k: Counter() for k in SELECT}, {}
    for va, (bid, symbol, requires_auth) in expected.items():
        target, auth, attrs = found[va]
        provider, segment = owner(target)
        check(symbol in names.get(target, ()) and auth == requires_auth and
              (not auth or segment == "__TEXT_EXEC") and
              (provider == KERNEL or provider in p.sec.libraries(meta[bid])), "storage binding " + symbol)
        if symbol in KEY_IMPORTS.get(bid, ()):
            check(auth and provider == KERNEL and target == symbols[symbol] and symbol not in calls,
                  "registration import " + symbol)
            calls[symbol] = va
        counts[bid][provider] += 1
        records[va] = bid, symbol, provider, segment, auth, attrs, target
    check(set(calls) == set().union(*KEY_IMPORTS.values()), "missing registration imports")
    for va, bid in initializers.items():
        target, auth, attrs = found[va]
        check(owner(target, 4) == (bid, "__TEXT_EXEC") and not target % 4, "module initializer")
        records[va] = bid, "__mod_init_func", bid, "__TEXT_EXEC", auth, attrs, target
    return records, counts, Counter(initializers.values())


def registration(kernel):
    wanted = (set(CALLS) | set().union(*[set(row.values()) for row in CALLS.values()]) |
              set().union(*KEY_IMPORTS.values()) | {"_decompressors", "_Type1Reg", "_vfstbllist",
              "_gIOBSDKey", "_gIOResourceMatchedKey"})
    sym = p.abi.named(kernel, wanted)
    start, size, offset, extent_bytes = kernel.segments["__TEXT_EXEC"]
    check(start == p.cc.LINK + offset and extent_bytes == size, "XNU text extent")

    def code(pc):
        check(start <= pc <= start+size-4 and pc % 4 == 0, "registration instruction")
        return struct.unpack_from("<I", kernel.data, pc-p.cc.LINK)[0]

    def page(pc, reg):
        adrp = code(pc)
        check(adrp & 0x9f00001f == 0x90000000 | reg, "resource page")
        imm = (adrp >> 5 & 0x7ffff) << 2 | (adrp >> 29 & 3)
        return (pc & -4096) + (((imm ^ 0x100000)-0x100000) << 12)

    def address(pc, reg):
        add = code(pc+4)
        check(add & 0xffc003ff == 0x91000000 | reg << 5 | reg, "resource address")
        return page(pc, reg) + (add >> 10 & 4095)

    for name, row in CALLS.items():
        for delta, dest in row.items():
            pc = sym[name] + delta
            op = code(pc)
            distance = (((op & 0x3ffffff) ^ 0x2000000) - 0x2000000) * 4
            check(op >> 26 == 0x25 and pc+distance == sym[dest], "registration call " + dest)
    for name, delta, text in (("_bsd_init", 0x4a8, "offline-apfs-load"), ("_bsd_init", 0x4c8, APFS),
                              ("_IOKitBSDInit", 0xc, "IOBSD")):
        pos = address(sym[name]+delta, 0)-p.cc.LINK
        check(0 < pos < len(kernel.data) and kernel.data[pos:pos+len(text)+1] == text.encode()+b"\0",
              "registration literal " + text)
    lookup = sym["_IOFindBSDRoot"]
    check(address(lookup+0x68, 8) == sym["_gIOResourceMatchedKey"] and
          address(lookup+0x74, 8) == sym["_gIOBSDKey"] and code(lookup+0x70) == 0xf9400101 and
          code(lookup+0x7c) == 0xf9400102, "IOBSD match keys")
    reg, init = sym["_register_decmpfs_decompressor"], sym["_decmpfs_init"]
    check(address(reg+0x68, 8) == sym["_decompressors"] and code(reg+0x70) == 0xf8735909 and
          code(reg+0x80) == 0xf8335914 and address(init+0x68, 9) == sym["_Type1Reg"] and
          code(init+0x70) == 0xf9018d09 and
          page(init+0x5c, 8) + 8*(code(init+0x70) >> 10 & 4095) == sym["_decompressors"]+8, "decompressor registration stores")
    return sym


def inspect(folder, digest):
    summary_sha, report_sha = PINS[digest]
    summary = json.loads(pinned(folder/"summary.json", summary_sha))
    report = json.loads(pinned(folder/"kernel.json", report_sha))
    kc = p._image(folder/"kernel.macho", digest, 12)
    meta = p._metadata(kc)
    check(tuple(summary["roots"]) == p.ROOTS["apfs"] and
          summary["candidate_sha256"] == digest == report["candidate_sha256"] and
          summary["stock_sha256"] == p.sec.KC_SHA == report["inputs"]["kernelcache_sha256"] and
          len(kc.data) == summary["candidate_bytes"] == report["candidate_bytes"] and
          report["page_size"] == 4096 and report["mapping_complete"] and
          not any(report[k] for k in ("missing", "stubbed", "allow_missing", "runtime_qualified", "loadable"))
          and not summary["boot_demonstrated"], "fileset receipt")
    check(len(meta) == 18 and sorted(meta) == p.sec.closure(meta, summary["roots"]) == report["closure"],
          "metadata closure")
    resources(meta)
    members = {k: p.sec.Mach(kc.data, off, 2 if k == KERNEL else 11) for k, (_, off) in kc.files.items()}
    sym = registration(members[KERNEL])
    slots, imports, inits = bindings(kc, meta, members, sym)
    modules = {}
    for bid in SELECT:
        m, row = members[bid], meta[bid]
        check(row["OSBundleUUID"] == m.uuid.bytes and
              row["_PrelinkExecutableLoadAddr"] & p.sec.MASK == kc.files[bid][0] == m.segments["__TEXT"][0]
              and row["OSBundleRequired"] == ("Root" if bid == ZLIB else "Local-Root") and
              all(p.sec.accepts(meta[k], v) for k, v in p.sec.libraries(row).items()), "module " + bid)
        _, _, off, length = m.segments["__TEXT_EXEC"]
        modules[bid] = dict(uuid=str(m.uuid), version=row["CFBundleVersion"],
                            required=row["OSBundleRequired"], libraries=p.sec.libraries(row),
                            initializers=inits[bid], imports=dict(imports[bid]),
                            metadata_sha256=sha256(plistlib.dumps(row, fmt=plistlib.FMT_BINARY)).hexdigest(),
                            code_sha256=sha256(kc.data[off:off+length]).hexdigest())
    return modules, slots, sym, members[APFS].segments


def historical(captures, pin, symbols, segments):
    """Observe only pre-PID 1 EL1 fields and the occupied registration indices."""
    from platform_lab import vfs
    folder = captures / pin[0]
    report = json.loads(pinned(folder/"result.json", pin[1], 1 << 20))
    check(report["kernel_sha256"] == PREVIOUS and report["physical_handoff"] == "HOLD",
          "historical scope")
    trace = report["root_follow"]
    rows = trace["samples"]
    order = ["_vfsinit", vfs.PROBE, "_IOKitBSDInit", "_IOFindBSDRoot", "_vfs_fsadd", "_vfstable_add",
             vfs.FSRET, "_IORecursiveLockWakeup", "_timer_intr", "_vfs_mountroot", "md_mount_ret"]
    check([s for s in trace["stages"] if s in order] == order and trace["root_mounted"] and
          rows["md_mount_ret"]["md"]["w0"] == 0 and
          rows[vfs.PROBE]["probe"] == dict(load_status="0x0", ops="0x0", registered=False),
          "historical registration order")

    def load(name):
        return json.loads(pinned(folder/name, report["files"][name]))

    def field(stage, key, va, width):
        rec = load(stage+"-translations.json")["reads"][key]
        check(extent(rec) == (va, va+width), "EL1 field " + key)
        return bytes.fromhex(rec["raw"])

    def regs(stage):
        regs = {k: int(v, 16) for k, v in load(stage+".json").items()}
        check(regs["cpsr"] & 31 == 4, "registration EL1")
        return regs

    def inside(va, seg):
        base, size, _, _ = segments[seg]
        return base <= va < base + size

    add, insert, returned = map(regs, order[4:7])
    check(add["pc"] == symbols["_vfs_fsadd"] and insert["pc"] == symbols["_vfstable_add"] and
          insert["x30"] == add["pc"]+0x3dc and inside(add["x1"], "__DATA") and
          inside(add["x30"], "__TEXT_EXEC") and add["x30"] == returned["pc"] and
          add["sp"] == returned["sp"] and returned["x0"] == 0, "APFS request and return")
    req = field("_vfs_fsadd", "root.fsentry", add["x0"], vfs.ENTRY.size)
    ops, count, _, _, name, flags, *_ = vfs.ENTRY.unpack(req)
    check(vfs.name(name) == "apfs" and count == 7 and flags == 0x16479 and
          inside(ops, "__DATA_CONST"), "APFS fsentry")
    slot = symbols["_vfstbllist"]+4*vfs.SLOT.size
    callback = None
    for stage in order[6:10]:
        raw = field(stage, "root.list.4", slot, vfs.SLOT.size)
        check(int.from_bytes(field(stage, "root.handle", add["x1"], 8), "little") == slot and
              vfs.node(raw)[0] == rows[stage]["live"]["entries"][4] and
              rows[stage]["live"]["entries"][4]["ops"] == hex(ops), "live APFS handle")
        opaque = raw[40:48]
        check(any(opaque) == (stage != vfs.FSRET) and (callback is None or callback == opaque),
              "APFS callback chronology")
        if any(opaque):
            callback = opaque
    for stage, wanted in (("_vfsinit", []), ("_IOFindBSDRoot", [1]),
                          ("_timer_intr", [1, *TYPES]), ("md_mount_ret", [1, *TYPES])):
        opaque = field(stage, "root.decompressors", symbols["_decompressors"], 13*8)
        occupied = [i for i in range(13) if any(opaque[8*i:8*i+8])]
        check(occupied == wanted == rows[stage]["decmpfs"], "decompressor indices " + stage)
    return dict(report_sha256=pin[1], timebase=report["timebase"],
                callback_at_fsadd_return=False, callback_at_iobsd_wake=True,
                callback_retained_to_mount=True, mount_return=0, occupied_at_mount=occupied)


def compare(old, new):
    a, b = old[1], new[1]
    check(old[0] == new[0] and old[3] == new[3], "storage metadata, code or layout drift")
    check(a.keys() == b.keys() and all(a[x][:-1] == b[x][:-1] for x in a),
          "storage import identities or attributes")
    moved = [x for x in a if a[x][-1] != b[x][-1]]
    check(all(a[x][2] == KERNEL for x in moved), "unexpected module target movement")
    return len(moved)


def review(captures, candidate=NEW):
    from pid1_trace.trace_pair import PINS as pair
    from platform_lab.test_recovery_runtime import ORIGINALS
    old, new = inspect(OLD, PREVIOUS), inspect(candidate, CURRENT)
    moved = compare(old, new)
    runs = {k: historical(captures, pin, *old[2:]) for k, pin in
            [("native19", ORIGINALS["native19"]), ("scaled24", ORIGINALS["scaled24"]),
             *((r[0], r) for r in pair)]}
    check(len({r["report_sha256"] for r in runs.values()}) == 4, "historical controls")
    return dict(historical_sha256=PREVIOUS, candidate_sha256=CURRENT, storage_modules=new[0],
                storage_got_slots=894, relocated_xnu_targets=moved, initializers=17,
                iobsd_consumers=[name for _, name, _ in CLIENTS], declared_compression=TYPES,
                verified_kernel_calls=sum(map(len, CALLS.values())),
                changed_entry_addresses=sorted(key for key in old[2] if new[2][key] != old[2][key]),
                historical_observations=runs, candidate_runtime_registration=None,
                candidate_mount_return=None, guest_started=False, physical_handoff="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--captures", type=Path, default=p.ROOT/"chain")
    parser.add_argument("--candidate", type=Path, default=NEW)
    print(json.dumps(review(**vars(parser.parse_args())), indent=2, sort_keys=True))
