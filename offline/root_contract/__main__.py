"""Read-only md root preflight for the saved two-root fileset and QEMU BSD captures.

python3 -B offline/root_contract [--chain chain/test-...] [--self-test]
Exit 0 means consistent evidence. --require-ready returns 2 on a readiness hold.
LP64 IOFindBSDRoot accepts up to UINT_MAX pages. The md backend uses 32-bit
byte lengths, so a 4 KiB aligned disk must be at most 0xfffff000 bytes.
This bound applies to the length only. It does not imply block write protection.
No guest, disk image, extension contents or device access.
"""
import argparse
import hashlib
import json
import mmap
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
LAB = ROOT.parent / "m1-work"
XNU = LAB / "check4/xnu"
sys.path.insert(0, str(ROOT / "board"))
from audit import parse_adt, require

SHA = "0e21cb26e21ad99b4ba34373df5fd6f964ac3d7e9e0755ac6e5971ca53fa6c7f"
KERNEL = LAB / "stock/pair-p015aykd/kernel.macho"
SOURCES = {
    "bsd/kern/bsd_init.c": "d204162174eb22df967aef18177a13d92fdd0fa1b3f9b2bc0acdb142c70cadbe",
    "bsd/vfs/vfs_conf.c": "6d230506e246ed2cb27a378951c3bd459fb61e846026375dd868243405ac6eb1",
    "bsd/vfs/vfs_subr.c": "c0f63e9b6fb7c69a01e08a62e674086b1fa10a04a8975a77868dd51e39130835",
    "bsd/vfs/vfs_init.c": "734a379580255f13c95ae64decc3cbd20e2129347a7500429a76125d7f4da009",
    "bsd/vfs/kpi_vfs.c": "28571515c902b76377fc834902eb94948a7619b8c92daa164aa1ccdd873fe295",
    "bsd/sys/mount_internal.h": "97e1f94d70a59d9f6605fbec754dbfe87b8a622223968e1ca38b77e0ae98d77d",
    "bsd/sys/mount.h": "99256b2072295acfe112c8ed0954f9fe0adf04ad1a390378cebb54faa201200f",
    "bsd/dev/memdev.c": "4d50d2fb61096aca3ab354f402069c4ffea1f82d6b6be719518954588e97747a",
    "bsd/miscfs/devfs/devfs_tree.c": "506762c70c2ce05464750f4e5e96dec3c1c1eee24d2322582cfd91456283063f",
    "bsd/miscfs/devfs/devfs_vfsops.c": "6f8ceb56edab542323d40a6487a6afa3ca0049bcb29a646861ccef27eb206aa4",
    "iokit/bsddev/IOKitBSDInit.cpp": "fb154d4536a2253e0c59da629f5871f0655785a4144d766b9b8762a611e1f0e1",
}
# bsd/sys/mount_internal.h:307-327, bsd/sys/mount.h:98. LP64, 15-byte name.
# vfc_mountroot +40, vfc_vfsflags +64. Only nullness of pointer fields matters.
SLOT = struct.Struct("<Q15sxiii4xQQiiI4xQI4xQ")
REQUIRED = {
    "_bsd_init", "_IOKitBSDInit", "_IOFindBSDRoot", "_ml_static_ptovirt",
    "_mdevadd", "_mdevlookup", "_mdevstrategy", "_mdevopen", "_mdevioctl",
    "_mdevbdevsw", "_mdevcdevsw", "_bdevsw_add", "_cdevsw_add_with_bdev",
    "_devfs_make_node", "_devfs_init", "_devfs_mount", "_vfsinit", "_vfs_mountroot",
    "_vfs_rootmountalloc_internal", "_bdevvp", "_rootdev", "_rootdevice",
    "_vfsconf", "_vfstbllist", "_maxvfsslots", "_vfstable_add", "_vfs_fsadd",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sources():
    for rel, expected in SOURCES.items():
        require(sha((XNU / rel).read_bytes()) == expected, "source drift: " + rel)
    mem = (XNU / "bsd/dev/memdev.c").read_text()
    # mdevadd sets mdInited and optionally mdPhys. The standard RAMDisk path
    # does not set mdRO, and DKIOCISWRITABLE explicitly reports a writable disk.
    require(re.search(r"case DKIOCISWRITABLE:\s*\*f = 1;", mem) and
            not re.search(r"mdFlags\s*\|?=.*\bmdRO\b", mem), "revisit block writability")
    require("mp->mnt_flag = MNT_RDONLY | MNT_ROOTFS;" in (XNU / "bsd/vfs/vfs_subr.c").read_text(),
            "revisit mount flags")
    require(SLOT.size == 96, "vfstable size")


def slots(blob, count):
    require(count > 0 and len(blob) == SLOT.size * count, "vfstable byte count")
    rows, stop = [], False
    for ops, raw_name, _, _, _, callback, _, _, _, flags, *_ in SLOT.iter_unpack(blob):
        name = raw_name.rstrip(b"\0").decode("ascii")
        require(name and "\0" not in name and bool(ops) == (name != "<unassigned>"), "vfstable slot")
        # vfs_init.c:340-346 stops at the first empty slot.
        stop |= ops == 0
        # vfs_subr.c:1245-1258 accepts a callback or VFC_VFSCANMOUNTROOT.
        rows.append(dict(name=name, static_init_candidate=not stop, flags=hex(flags),
                         callback_present=bool(callback), can_mountroot=not stop and bool(callback or flags & 0x20)))
    return rows


def inspect(data):
    require(sha(data) == SHA, "not the reviewed fileset")

    def commands(base, kind):
        magic, cpu, _, ftype, count, size = struct.unpack_from("<6I", data, base)
        require((magic, cpu, ftype) == (0xfeedfacf, 0x100000c, kind), "Mach-O header")
        p, limit = base + 32, base + 32 + size
        for _ in range(count):
            cmd, length = struct.unpack_from("<II", data, p)
            require(length >= 8 and p + length <= limit, "load command")
            yield cmd, p, length
            p += length
        require(p == limit, "command area")

    members = {}
    for cmd, p, length in commands(0, 12):
        if cmd == 0x80000035:
            offset, name = struct.unpack_from("<QI", data, p + 16)
            key = data[p+name:data.find(b"\0", p+name, p+length)].decode("ascii")
            require(key not in members, "duplicate fileset entry")
            members[key] = offset
    # Do not visit any extension headers, sections or code.
    kernel = members["com.apple.kernel"]
    mappings = []
    for cmd, p, _ in commands(kernel, 2):
        if cmd == 0x19:
            va, _, off, size = struct.unpack_from("<4Q", data, p + 24)
            if size:
                mappings.append((va, off, size))
        elif cmd == 2:
            table, n, strings, size_strings = struct.unpack_from("<4I", data, p + 8)

    def kernel_bytes(va, size):
        pos, = (fo + va - start for start, fo, nbytes in mappings if start <= va and va+size <= start+nbytes)
        return data[pos:pos+size]

    syms = {}
    for s, typ, _, _, addr in struct.iter_unpack("<IBBHQ", data[table:table+n*16]):
        if s >= size_strings or typ & 0xee != 0x0e:
            continue
        name = data[strings+s:data.find(b"\0", strings+s, strings+size_strings)].decode()
        if name in REQUIRED or name.endswith("_vfsops") or name.endswith("_mountroot"):
            syms[name] = addr
    require(REQUIRED <= syms.keys(), "missing BSD symbols: " + str(sorted(REQUIRED - syms.keys())))
    count, = struct.unpack("<I", kernel_bytes(syms["_maxvfsslots"], 4))
    rows = slots(kernel_bytes(syms["_vfstbllist"], count * SLOT.size), count)
    for entry in rows:
        if entry["static_init_candidate"]:
            require("_" + entry["name"] + "_vfsops" in syms, "missing VFS operations")
    storage = sorted(k for k in members if "filesystems." in k or "storage" in k.lower())
    return syms, dict(member_count=len(members), storage_or_filesystem_bundle_ids=storage,
                      linked_required_symbols=len(REQUIRED), static_slots=rows,
                      static_local_root_types=[v["name"] for v in rows if v["can_mountroot"]],
                      initial_vfs_flags="MNT_RDONLY | MNT_ROOTFS", md_reports_writable=True,
                      runtime_vfs_registration_verified=False)


def md_range(value, tree_end, top):
    if value is None:
        return None
    require(len(value) == 16, "RAMDisk must be two LP64 words")
    pa, size = struct.unpack("<QQ", value)
    # IOKitBSDInit.cpp:846-855 checks UINT_MAX pages, then shifts both
    # fields by 12. Reject truncation, zero length and page-count overflow.
    require(pa % 4096 == size % 4096 == 0 and 0 < size <= (0xffffffff << 12), "RAMDisk units")
    # bsd/dev/memdev.c:162,245,283,437,763. The expressions mdSize << 12
    # in mdevrw, mdevstrategy, DKIOCGETBLOCKCOUNT and mdevgetrange shift a
    # uint32_t before any wider assignment. A 4 GiB byte length wraps to 0.
    require(size < (1 << 32), "RAMDisk exceeds md 32-bit byte length")
    require(tree_end <= pa and pa+size <= top, "RAMDisk outside post-ADT reservation")
    return dict(base=hex(pa), bytes=size, page_count=size >> 12)


def capture(folder, syms):
    report = json.loads((folder / "result.json").read_bytes())

    def read(name):
        raw = (folder / name).read_bytes()
        require(report["files"][name] == sha(raw), "capture drift: " + name)
        return raw

    require(report["kernel_sha256"] == SHA and report["fileset"] and report["uefi_used"] and
            not report["synthetic_fixture"] and not report["boot_demonstrated"] and
            report["physical_handoff"] == "HOLD", "scope")
    advance = json.loads(read("advance.json"))
    require(advance["stages"] == report["advance"]["stages"] and
            advance["status"] == report["status"] == "QEMU_BSD_INIT_ENTRY" and
            advance["stop"] == advance["stages"][-1] == "_bsd_init", "BSD entry")
    snap = json.loads(read("_bsd_init.json"))
    pc, = re.findall(rb"\bPC=([0-9a-fA-F]+)", read("_bsd_init.txt"))
    require(int(pc, 16) == int(snap["pc"], 16) == syms["_bsd_init"], "BSD PC")
    reads = json.loads(read("_bsd_init-translations.json"))["reads"]
    counters = {}
    for key in ("registered", "gic_ready", "timer_interrupts"):
        saved = reads["timer._armcpu_" + key]
        raw = bytes.fromhex(saved["raw"])
        require(len(raw) == (8 if key == "timer_interrupts" else 4) and sha(raw) == saved["sha256"], key)
        counters[key] = int.from_bytes(raw, "little")

    layout = json.loads(read("layout.json"))
    args, tree = read("boot_args.bin"), read("qemu.adt")
    require(sha(tree) == layout["adt_sha256"] == report["adt_va_sha256"] and
            sha(args) == layout["boot_args_sha256"], "boot data")
    va, pa, size, top = struct.unpack_from("<4Q", args, 8)
    ptr, length = struct.unpack_from("<QI", args, 0x60)
    tree_pa = pa + ptr - va
    require(tree_pa == int(layout["adt_pa"], 16) and length == len(tree) and
            pa <= tree_pa < tree_pa + length <= top <= pa + size and top == int(layout["top_pa"], 16),
            "boot geometry")
    command = args[108:1132].split(b"\0", 1)[0].decode("ascii")
    require(command == layout["command_line"], "command line")
    selectors = [s.split("=", 1)[1] for s in command.split() if s.startswith(("rd=", "rootdev="))]
    require(len(selectors) <= 1, "ambiguous root selectors")
    md = bool(selectors and re.fullmatch(r"md[0-9a-fA-F]", selectors[0]))
    nodes = parse_adt(tree)
    chosen, memory = nodes["/chosen"], nodes["/chosen/memory-map"]
    bound = (tree_pa + length + 4095) & -4096
    disk = md_range(memory.get("RAMDisk"), bound, top)
    return dict(source=folder.name, profile=report["timebase"], bsd_entry=hex(syms["_bsd_init"]),
                armcpu_at_entry=counters, md_selector=md, ramdisk=disk,
                chosen_root_hint=any(key in chosen for key in ("root-matching", "boot-uuid")),
                post_adt_aligned_span=top-bound, mount_observed=False)


def self_test():
    # Pure argument/shape tests. Never alter a capture or build an input image.
    rejected = 0
    for value, diagnostic in ((b"", "RAMDisk must be two LP64 words"),
                              (struct.pack("<QQ", 0, 0), "RAMDisk units"),
                              (struct.pack("<QQ", 4097, 4096), "RAMDisk units"),
                              (struct.pack("<QQ", 4096, 1 << 44), "RAMDisk units"),
                              (struct.pack("<QQ", 4096, 8192), "RAMDisk outside post-ADT reservation")):
        try:
            md_range(value, 4096, 8192)
        except ValueError as exc:
            require(str(exc) == diagnostic, "unexpected rejection")
            rejected += 1
        else:
            raise ValueError("accepted invalid range")
    require(md_range(struct.pack("<QQ", 4096, 4096), 4096, 8192)["page_count"] == 1, "range boundary")
    # Fully contain each range so the reservation test cannot mask a size
    # error. A PA above 4 GiB is valid independently of the byte-count limit.
    pa = 0x100004000
    size = 0xfffff000
    require(md_range(struct.pack("<QQ", pa, size), pa, pa + size) ==
            dict(base=hex(pa), bytes=size, page_count=0xfffff), "last representable aligned length")
    for size in (1 << 32, (1 << 32) + 4096, 0xffffffff << 12, 1 << 44):
        try:
            md_range(struct.pack("<QQ", pa, size), pa, pa + size)
        except ValueError as exc:
            expected = "RAMDisk units" if size == (1 << 44) else "RAMDisk exceeds md 32-bit byte length"
            require(str(exc) == expected, "RAMDisk rejected at the wrong layer")
            rejected += 1
        else:
            raise ValueError("accepted unrepresentable RAMDisk length")
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, default=KERNEL)
    parser.add_argument("--chain", type=Path, action="append")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--require-ready", action="store_true")
    args = parser.parse_args()
    sources()
    with args.kernel.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        syms, static = inspect(data)
    paths = args.chain or [ROOT / "chain/test-ykwulbz9", ROOT / "chain/test-30wxha_6"]
    rows = [capture(p, syms) for p in paths]
    holds = []
    if not static["static_local_root_types"] and not static["storage_or_filesystem_bundle_ids"]:
        holds.append("No mountroot-capable static local VFS or named filesystem/storage extension")
    if any(not r["ramdisk"] for r in rows):
        holds.append("No reserved /chosen/memory-map/RAMDisk")
    if any(not r["md_selector"] for r in rows):
        holds.append("No memory-device root selector")
    if static["md_reports_writable"]:
        holds.append("Memory-device layer does not enforce read-only access")
    if not all(r["mount_observed"] for r in rows):
        holds.append("Captures stop at BSD entry, before root selection and mount")
    result = dict(kernel_sha256=SHA, **static, captures=rows, holds=holds,
                  read_only_root_ready=not holds, physical_handoff="HOLD")
    if args.self_test:
        result["negative_range_tests"] = self_test()
    print(json.dumps(result, indent=2))
    return 2 if args.require_ready and holds else 0


if __name__ == "__main__":
    sys.exit(main())
