"""Recover the last mnt_flag store before VFS_ROOT from saved EL1 HMP stops only."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct

from .apfs_roles import check, observation, pinned

REGISTRY = "6b3d6057d4ccf3ab1bc9e998c624e7ba62c6b92e07d8d4783b32c2990e83194e"
PREFIX = ("md_mount_ret", "init_secure", "init_root", "init_root_ret", "init_root_set",
          "init_devfs", "init_devfs_ret", "init_bootstrap")
GLOBALS = {"_rootdevice", "_rootvp", "_rootdev", "_rootvnode", "_mountlist", "_vfs_context0"}
FUNCTIONS = {"_VFS_ROOT", "_bsd_init", "_vfs_isrdonly", "_vfs_statfs",
             "_vfs_context_kernel", "_IOSecureBSDRoot"}
FLAGS = dict(MNT_RDONLY=1, MNT_NOEXEC=4, MNT_LOCAL=0x1000, MNT_ROOTFS=0x4000,
             MNT_DOVOLFS=0x8000, MNT_JOURNALED=0x800000, MNT_MULTILABEL=0x4000000,
             MNT_SNAPSHOT=0x40000000)
# Pinned callers from _bsd_init+0x7c4 (return from IOSecureBSDRoot) to the
# inclusive BL _VFS_ROOT. Require the entire intervening callee body as well.
CALLER = (0xd00056e8, 0x912b6108, 0xf9400114,            # X20 = mountlist.tqh_first
          0xb9407288, 0x32120108, 0xb9007288,            # W8 = flags | ROOTFS, store W8
          0x97f65e3a, 0xaa0003f3, 0xd10183a1,            # context, X19, X1
          0xaa1403e0, 0xaa1303e2, 0x97f656d4)            # X0 = X20, X2 = X19, BL
CONTEXT = (0xd503245f, 0xd0fe1080, 0x9121c000, 0xd65f03c0)  # BTI, ADRP/ADD X0, RET


def check_sources():
    from offline.root_contract import __main__ as contract
    contract.sources()
    bsd = contract.XNU / "bsd"
    header = (bsd/"sys/mount.h").read_text()
    check(all(re.search(r"^#define\s+" + name + r"\s+0x0*" + format(bit, "x") + r"\b",
                        header, re.M) for name, bit in FLAGS.items()), "XNU flag definitions")
    init = (bsd/"kern/bsd_init.c").read_text()
    check(init.index("IOSecureBSDRoot(rootdevice);") <
          init.index("mountlist.tqh_first->mnt_flag |= MNT_ROOTFS;") <
          init.index("VFS_ROOT(mountlist.tqh_first, &init_rootvnode, vfs_context_kernel())"),
          "XNU root selection")
    return contract.LAB / "root-prelink"


def check_flow(caller, context, syms):
    """Do not assume X8 survives an arbitrary ABI call. Require this exact leaf."""
    check(caller == CALLER and context == CONTEXT, "review W8 lifetime")
    start = syms["_bsd_init"] + 0x7c4

    def address(pc, adrp, add):
        page = (adrp >> 5 & 0x7ffff) << 2 | (adrp >> 29 & 3)
        return (pc & -4096) + (((page ^ 0x100000) - 0x100000) << 12) + (add >> 10 & 4095)

    check(address(start, *caller[:2]) == syms["_mountlist"] and
          address(syms["_vfs_context_kernel"] + 4, *context[1:3]) == syms["_vfs_context0"],
          "root or context symbol")
    for idx, callee in ((6, "_vfs_context_kernel"), (11, "_VFS_ROOT")):
        delta = ((caller[idx] & 0x3ffffff) ^ 0x2000000) - 0x2000000
        check(start + 4*(idx + delta) == syms[callee], "call target " + callee)


def layout(path, digest):
    """Use the existing fileset parser only on the hash-locked historical kernels."""
    from pid1_trace.historical import KERNEL, LINK, Mach, named
    data = pinned(path, digest, 144 << 20)
    kc = Mach(data, 0, 12)
    kernel = Mach(data, kc.files[KERNEL][1], 2)
    syms = named(kernel, GLOBALS | FUNCTIONS)
    text, size, offset, extent = kernel.segments["__TEXT_EXEC"]
    check(text == LINK + offset and size == extent and all(text <= syms[k] < text + size
          for k in FUNCTIONS), "XNU text layout")

    def words(pc, count=1):
        check(text <= pc <= text + size - count*4 and pc % 4 == 0, "XNU instruction bounds")
        return struct.unpack_from(f"<{count}I", data, pc-LINK)

    start = syms["_bsd_init"]
    check_flow(words(start+0x7c4, len(CALLER)), words(syms["_vfs_context_kernel"], 4), syms)
    check(words(syms["_vfs_isrdonly"], 4) == (0xd503245f, 0xb9407008, 0x12000100, 0xd65f03c0)
          and words(syms["_vfs_statfs"], 3) == (0xd503245f, 0x91021000, 0xd65f03c0),
          "historical mount layout")
    pcs = {syms["_VFS_ROOT"], syms["_IOSecureBSDRoot"]}
    pcs.update(start + delta for delta in (0x784, 0x7c0, 0x7f0, 0x7f4, 0x930))
    return syms, {pc: words(pc)[0] for pc in pcs}


def decode_flags(value):
    check(type(value) is int and 0 <= value < 1 << 32 and value & FLAGS["MNT_ROOTFS"],
          "W8 zero extension or root identity")
    return dict(value=hex(value), bits={name: bool(value & mask) for name, mask in FLAGS.items()},
                other_bits=hex(value & ~sum(FLAGS.values())))


def hmp_store(text, regs, syms, mount):
    from pid1_trace.identity import hmp_value
    check(text.count("CPU#0") == 1 and text.count("CPU#") == 1 and regs["cpsr"] & 31 == 4,
          "single EL1t stop")
    for key in ("pc", "cpsr", "sp", "x0", "x1", "x2", "x20", "x30"):
        check(hmp_value(text, key) == regs[key], "RSP/HMP disagreement " + key)
    check(regs["pc"] == syms["_VFS_ROOT"] and regs["x30"] == syms["_bsd_init"] + 0x7f4 and
          regs["x0"] == regs["x20"] == mount and regs["x1"] == regs["sp"] + 0x70 ==
          hmp_value(text, "x29") - 0x60 and
          regs["x2"] == hmp_value(text, "x19") == syms["_vfs_context0"], "VFS_ROOT arguments")
    return decode_flags(hmp_value(text, "x8"))


def extent(record):
    """Count only the explicit kernel virtual spans. A translation path adds no data."""
    pages = record["pages"]
    check(pages, "empty read record")
    first = pos = int(pages[0]["va"], 16)
    for page in pages:
        n = page["size"]
        check(int(page["va"], 16) == pos and 0xffffff8000000000 <= pos and
              type(n) is int and 0 < n <= 4096 - (pos & 4095) and pos+n <= 1 << 64,
              "kernel-only read extent")
        pos += n
    raw = bytes.fromhex(record["raw"])
    check(len(raw) == pos - first and sha256(raw).hexdigest() == record["sha256"], "read contents")
    return first, pos


def capture(captures, record, item, layouts):
    from pid1_trace.historical import replay_read
    name, digest = record[:2]
    folder = captures / name
    report = json.loads(pinned(folder/"result.json", digest, 1 << 20))
    check(report["physical_handoff"] == "HOLD" and report["guest_ram_bytes"] == 4 << 30
          and report["kernel_sha256"] in layouts, "ArmVirt fileset")
    syms, ops = layouts[report["kernel_sha256"]]
    result = observation(captures, record, item)
    follow = report["root_follow"]
    samples = follow["samples"]
    stages = follow["stages"]
    begin = stages.index(PREFIX[0])
    check(tuple(stages[begin:begin+len(PREFIX)]) == PREFIX and follow["root_mounted"] and
          follow["init_trace"] and result["mount_complete"], "missing successful root prefix")

    def raw(filename):
        return pinned(folder/filename, report["files"][filename])

    bank = json.loads(raw("volatile.json"))
    check(bank == report["volatile_platform"] and bank["scope"] == "qemu-virt-only" and
          bank["format"] == "CHRP-v1" and bank["initial_variables"] == 0 and
          bank["persistent_controller"] is False, "volatile platform")
    regs, stops, descriptors, spans = {}, {}, {}, []
    for stage in PREFIX:
        r = regs[stage] = {k: int(v, 16) for k, v in json.loads(raw(stage+".json")).items()}
        stop = stops[stage] = json.loads(raw(stage+"-translations.json"))
        check(r["cpsr"] & 31 == 4 and r["TTBR1_EL1"] & 0x0000fffffffff000 ==
              int(stop["root"], 16), "EL1 / TTBR1 " + stage)
        spans.extend(extent(row) for row in stop["reads"].values())
        descriptors[stage] = {}

    def field(stage, label, va, n=8):
        return replay_read(stops[stage], label, va, n, descriptors[stage], 0x140000000)

    bsd = syms["_bsd_init"]
    for stage, pc in zip(PREFIX[:5], (bsd+0x784, syms["_IOSecureBSDRoot"], syms["_VFS_ROOT"],
                                    bsd+0x7f4, bsd+0x930), strict=True):
        check(regs[stage]["pc"] == pc and field(stage, "pc", pc, 4) == ops[pc] and
              regs[stage]["sp"] == regs["init_root"]["sp"], "root PC or stack " + stage)
    for stage, ret in (("init_secure", bsd+0x7c4), ("init_root", bsd+0x7f4)):
        check(regs[stage]["x30"] == ret and field(stage, "init.caller", ret-4, 4) == ops[ret-4],
              "caller " + stage)
    md, root, after, done = PREFIX[0], PREFIX[2], PREFIX[3], PREFIX[4]
    device = stops[md]["reads"]["md._rootdevice"]
    check(extent(device) == (syms["_rootdevice"], syms["_rootdevice"]+32) and
          bytes.fromhex(device["raw"]) == b"md0" + bytes(29) and
          regs["init_secure"]["x0"] == syms["_rootdevice"] and
          regs[md]["x0"] == samples[md]["md"]["w0"] == 0, "RAM root name")
    dev = field(md, "md._rootdev", syms["_rootdev"], 4)
    rootvp = field(md, "md._rootvp", syms["_rootvp"])
    check(dev == field(done, "init._rootdev", syms["_rootdev"], 4) == 0x03000000 and
          samples[md]["md"]["rootdev"] == dict(raw=hex(dev), major=3, minor=0) and
          rootvp == field(done, "init._rootvp", syms["_rootvp"]) != 0, "BSD device vnode")

    mount = field(root, "init._mountlist", syms["_mountlist"])
    check(0xffffff8000000000 <= mount <= (1 << 64)-4096 and mount % 8 == 0 and
          hex(mount) == samples[root]["init"]["mount"], "VFS_ROOT mount")
    store = hmp_store(raw(root+".txt").decode("ascii"), regs[root], syms, mount)
    check(regs[after]["x0"] == samples[after]["init"]["w0"] == 0 and
          regs[after]["x20"] == mount and samples[after]["init"]["same_sp"], "VFS_ROOT return")
    vnode = field(after, "init.root_out", regs[root]["x1"])
    check(vnode == field(done, "init._rootvnode", syms["_rootvnode"]) != 0 and
          hex(vnode) == samples[after]["init"]["vnode"] == samples[done]["init"]["rootvnode"] and
          samples[done]["init"]["matches_output"], "root vnode installation")
    # No read of this range is expected in the locked historical captures.
    # A future direct sample needs its own stop-specific pointer binding.
    hits = sum(max(0, min(mount+4096, b)-max(mount, a)) for a, b in spans)
    check(hits == 0, "review newly sampled mount object")
    volume = item["volume"]
    return dict(**result, capture=name, kernel_sha256=report["kernel_sha256"],
                device="md0", major=3, minor=0, apfs_log_device="md0s1",
                apfs_log_volume=volume["name"], apfs_log_uuid=volume["uuid"],
                volatile_platform={k: bank[k] for k in ("format", "bank_bytes", "persistent_controller")},
                vfs_root_rc=regs[after]["x0"], vnode_installed=True,
                last_mnt_flag_store=store, direct_mnt_flag=None, cached_f_mntfromname=None,
                saved_reads=len(spans), saved_bytes=sum(b-a for a, b in spans),
                bytes_in_mount_first_4096=hits)


def review(media, captures):
    from pid1_trace.trace_pair import PINS
    from platform_lab import vfs
    from platform_lab.test_init_runtime import ORIGINALS as blanks
    from platform_lab.test_recovery_runtime import ORIGINALS as recovery
    base = check_sources()
    layouts = {sha: layout(base/("apfs-"+name)/"kernel.macho", sha)
               for name, sha in (("zeiwmyax", vfs.STORAGE), ("w08yv6tg", vfs.COMPRESSION))}
    fixtures = json.loads(pinned(media/"apfs-roles.json", REGISTRY))["fixtures"]
    records = list(blanks.items())
    records += [("restore", recovery[k]) for k in ("enotsup", "native19", "scaled24")]
    records += [("restore", pin) for pin in PINS]
    rows = [capture(captures, record, fixtures[kind], layouts) for kind, record in records]
    check(len(rows) == len({row["report_sha256"] for row in rows}) == 7, "capture roster")
    return dict(media_receipt_sha256=REGISTRY, stages=PREFIX, observations=rows,
                source="EL1 HMP X08 at VFS_ROOT after bsd_init mnt_flag store",
                same_value=len({r["last_mnt_flag_store"]["value"] for r in rows}) == 1,
                saved_reads=sum(r["saved_reads"] for r in rows),
                saved_bytes=sum(r["saved_bytes"] for r in rows),
                mounted_by_audit=False, guest_started=False, physical_handoff="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--media", type=Path, required=True)
    parser.add_argument("--captures", type=Path, default=Path(__file__).resolve().parents[1]/"chain")
    print(json.dumps(review(**vars(parser.parse_args())), indent=2, sort_keys=True))
