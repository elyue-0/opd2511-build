"""Pinned APFS controls and a separate unmodified recovery volume in transient ArmVirt RAM.

Never select a host block device. QEMU receives only the image bytes in its
temporary read-only ESP. The XNU md device is writable RAM, not a disk.
"""
from contextlib import contextmanager
import json
import os
import re
from pathlib import Path
import stat
import struct

from entry import check, digest, emit, WINDOW, HIGH_DRAM
from offline.ram_layout import layout
from platform_lab import vfs

LARGE = layout.LARGE_WINDOW
SIZE = 128 << 20
SHA = "752a9d600cf0683d5128a3c8f7770cadfe698866914ec4e3bba676daf18cdf88"
LAB = Path(__file__).resolve().parents[2] / "m1-work"
SAMPLE = LAB / "apfs-empty-7b_tv5y2" / "empty.apfs"
FIXED = "557aed57429e95cdaae6c47dc67d9d783b8ce1c7eaa35b3ea2dfb815991bbb73"
MACOS = "58e6771d5fd8d149e236ff7c4c4ee04f764501cd93963a4eadfbd18bb4c053c2"
RESTORE = "bf50583775b5617c9e9c18760625f01b0a0410a424cd9dd72e5453ec3f5e21f7"
SOURCES = {
    "restore": (RESTORE, LAB/("volume-"+RESTORE[:16])/"volume.apfs"),
    "macos": (MACOS, LAB/("volume-"+MACOS[:16])/"volume.apfs"),
    "noble": (SHA, SAMPLE),
    "resolute": (FIXED, LAB/"apfs-resolute-blank-deb6f57a"/"empty.apfs"),
}
RD_PA = 0x110800000
BOOT_PA = 0x108004000


def origin_for(report):
    sha = report["ram_fixture"]["sha256"]
    origin, = [key for key, (expected, _) in SOURCES.items() if sha == expected]
    return origin


def size_for(origin):
    check(origin in SOURCES, "unknown RAM input")
    return layout.RESTORE_BYTES if origin=="restore" else SIZE


def window_for(origin):
    check(origin in SOURCES, "unknown aperture")
    return layout.RESTORE_WINDOW if origin=="restore" else LARGE


@contextmanager
def _fixture(origin):
    # Inspect the file type before opening anything for I/O, then pin the
    # descriptor. Accept only the exact, independently checked volume.
    size = size_for(origin)
    expected, sample = SOURCES[origin]
    variable = "OPD_RESTORE_APFS" if origin=="restore" else "OPD_EMPTY_APFS_"+origin.upper()
    path = Path(os.environ.get(variable,sample))
    anchor = os.open(path,os.O_PATH|os.O_NOFOLLOW)
    try:
        st = os.fstat(anchor)
        check(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o400 and st.st_nlink==1 and
              st.st_uid == os.getuid() and st.st_size==size, "APFS fixture type or size")
        with open(f"/proc/self/fd/{anchor}","rb") as f:
            check(os.path.samestat(st,os.fstat(f.fileno())), "fixture identity")
            yield f, size, expected
    finally:
        os.close(anchor)


def _check_fixture(data, size, expected):
    check(len(data)==size and digest(data)==expected and data[32:36]==b"NXSB","APFS fixture drift")


def source(origin):
    with _fixture(origin) as (stream, size, expected):
        data = stream.read(size+1)
        _check_fixture(data, size, expected)
        return data


def _restore_volume(mem, origin):
    """Append to the private replay buffer and undo the entire append on any failure."""
    offset = len(mem)
    try:
        with _fixture(origin) as (stream, size, expected):
            remaining = size
            while remaining:
                block = stream.read(min(1 << 20, remaining))
                check(0 < len(block) <= remaining, "APFS fixture drift")
                mem.extend(block)
                remaining -= len(block)
            check(stream.read(1) == b"", "APFS fixture drift")
            with memoryview(mem)[offset:] as volume:
                _check_fixture(volume, size, expected)
    except BaseException:
        if len(mem) > offset:
            del mem[offset:]
        raise


def manifest(p, origin):
    size, window = size_for(origin), window_for(origin)
    check(p.pa==BOOT_PA and p.rd_pa==RD_PA and p.rd_bytes==size and p.top==RD_PA+size and
          p.window==window, "unexpected RAMDisk placement")
    scope = "original recovery volume" if origin=="restore" else "empty volume"
    return dict(scope="ArmVirt private RAM, "+scope, sha256=SOURCES[origin][0], size=size, pa=hex(p.rd_pa),
                top=hex(p.top), window=window, host_backing=False, md_read_only=False)


def enabled(report):
    if "ram_fixture" not in report:
        return False
    follow = report["root_follow"]
    check(report["kernel_sha256"] in vfs.MOUNTABLE and report["guest_ram_bytes"]==HIGH_DRAM
          and follow["registration"] is True and follow["irq_trace"] is True and vfs.command_requested(report),
          "unreviewed RAM device route")
    check(origin_for(report)!="restore" or follow.get("md_trace") is True, "recovery requires md trace")
    return True


def original(tree, origin="noble"):
    return layout.original_tree(tree,window=window_for(origin))


def verify_recovery(report, folder, tail, manifest):
    """Bind the read-only ESP and the writable in-RAM copy to the same guest.

    manifest is independently recomputed over the original pre-GOP bytes.
    Path checks here operate only on strings. The ESP is already gone.
    """
    from chain import esp
    size, window = size_for("restore"), window_for("restore")
    expected = dict(scope="ArmVirt private RAM, original recovery volume", sha256=RESTORE,
                    size=size, pa=hex(RD_PA), top=hex(RD_PA+size), window=window,
                    host_backing=False, md_read_only=False)
    def exact(a, b):
        return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    check(exact(report.get("ram_fixture"), expected) and
          type(report.get("l2_blocks_each")) is int and report["l2_blocks_each"] == window//(2<<20)
          and type(report.get("guest_ram_bytes")) is int and report["guest_ram_bytes"] == HIGH_DRAM,
          "recovery RAM geometry")
    follow = report["root_follow"]
    check(report.get("boot_demonstrated") is False and report.get("physical_handoff")=="HOLD"
          and report.get("synthetic_fixture") is False and report.get("uefi_used") is True
          and follow.get("physical_handoff")=="HOLD" and follow.get("boot_demonstrated") is False
          and enabled(report), "recovery observation scope")
    check(follow.get("stages") and follow["stages"][-1]==follow.get("stop"), "recovery terminal stage")
    check(isinstance(manifest, dict) and exact(report.get("esp"), manifest) and
          manifest.get("efi_sha256")==report.get("efi_sha256") and
          manifest.get("payload_bytes")==RD_PA+size-BOOT_PA==esp.PAYLOAD and
          manifest.get("bytes")==esp.DISK and manifest.get("format")=="raw", "recovery ESP bytes")
    name = folder.name
    check(re.fullmatch(r"test-[a-z0-9_]{8}",name) and len(tail)==8 and
          tail[::2]==["-drive","-device","-qmp","-gdb"] and tail[3]=="virtio-blk-device,drive=e",
          "recovery VM device list")
    root = Path(__file__).resolve().parents[1]/"chain"/name
    matched = re.fullmatch(r"if=none,format=raw,file=("+re.escape(str(root))+
                           r"/tmp[a-z0-9_]{8})/esp\.raw,id=e,readonly=on", tail[1])
    check(matched and [f"unix:{matched[1]}/{s},server=on,wait=off" for s in "qg"]==tail[5::2],
          "recovery disk is not the isolated temporary ESP")


def restore(mem, blob, tree, args, report, recorded):
    # Recreate the entire payload during replay. Only the transient md copy can
    # change later. Never infer on-guest contents from a mounted filesystem.
    origin = origin_for(report)
    window = window_for(origin)
    p = layout.verify(blob,tree,args,size_for(origin),window=window)
    check(report["ram_fixture"] == manifest(p,origin) and recorded["window"]==window and
          recorded["tree_bytes"]==len(tree) and recorded["top_pa"]==hex(p.top) and
          p.pa+len(mem) == p.rd_pa, "saved RAMDisk layout drift")
    _restore_volume(mem, origin)
    return p


def attach(mem, tree, pa, args, out, origin):
    import adt
    size, window = size_for(origin), window_for(origin)
    check(pa==BOOT_PA and pa+len(mem)==RD_PA, "RAMDisk outside guest profile")
    old = struct.pack("<32sIQ",b"darwinboot-memory-size",8,WINDOW)
    new = struct.pack("<32sIQ",b"darwinboot-memory-size",8,window)
    check(tree.count(old)==1, "guest memory property")
    tree=tree.replace(old,new,1)
    off=args-pa
    before=bytearray(mem[off:off+0x480])
    for at in (0x18,0x478):
        check(struct.unpack_from("<Q",before,at)[0]==WINDOW,"unexpected old memory window")
        struct.pack_into("<Q",before,at,window)
    blob,tree,p=layout.bind(bytes(before),tree,args,size,window=window)
    check(layout.verify(blob,tree,args,size,window=window)==p, "RAMDisk forward and reverse layout")
    meta=manifest(p, origin)
    mem[off:off+len(blob)] = blob
    mem[off+4096:off+4096+len(tree)] = tree
    mem.extend(source(origin))
    check(len(mem)==p.used,"wrong ESP extent")
    (out/"boot_args.bin").write_bytes(blob)
    (out/"qemu.adt").write_bytes(tree)
    r=json.loads((out/"layout.json").read_bytes())
    r.update(window=window,tree_bytes=len(tree),top_pa=hex(p.top),
             boot_args_sha256=digest(blob),adt_sha256=digest(tree))
    emit(out/"layout.json",r)
    adt.verify(out,r["cntfrq"],ram=True,origin=origin)
    return tree,meta


MOUNT_PATH = ["cpu_rtclock_ret","_mdevadd","md_add_ret","md_lookup","md_lookup_ret",
              "md_find_ret","_vfs_mountroot","md_bdevvp","md_bdevvp_ret","md_mount_ret"]


def messages(text, records, previous=-1):
    for message in records:
        pos = text.find(message)
        check(pos > previous, "root trace message missing or reordered: "+message)
        previous = pos
    return previous


def verify_mount(report, stages, text):
    follow = report["root_follow"]
    check(enabled(report) and stages == MOUNT_PATH, "unexpected md route")
    check(follow["service"]["status"]["cpu_rtclock"]=="returned" and
          follow["service"]["events"]["cpu_rtclock_ret"]["same_sp"], "unconfirmed clock service")
    rows = follow["samples"]
    md = {key:rows[key]["md"] for key in MOUNT_PATH[1:]}
    check(all(item.get("same_sp") is True for stage,item in md.items() if stage.endswith("_ret")),
          "unconfirmed md return stack")
    add, lookup, root = (md[k] for k in ("md_add_ret","md_lookup_ret","md_find_ret"))
    check(not md["_mdevadd"]["md0_nodes"] and md["_mdevadd"]["matches_ramdisk"] and
          add["matches_ramdisk"] and add["matches_md0"] and lookup["matches_md0"] and
          lookup["matches_add"] and md["md_lookup"]["devid"] == 0, "inconsistent RAM disk assignment")
    for stage in MOUNT_PATH[2:]:
        item = md[stage]
        check(item["md0_geometry"] and item["md0_nodes"] and not item["mdev"][0]["read_only"] and
              item["mdev"][0]["flags"]==1 and item["mdev"][0]["sector_bytes"]==512 and
              len(item["mdev"])==1, "md0 changed at "+stage)
        if stage in MOUNT_PATH[5:]:
            check(item["root_is_md0"] and item["selection_consistent"], "root selection drift")
    check(root["oflags"] == root["w0"] == 0 and not root["rootvp_present"] and
          md["md_bdevvp"]["matches_root"] and md["md_bdevvp_ret"]["w0"]==0 and
          md["md_bdevvp_ret"]["matches_root"] and md["md_bdevvp_ret"]["rootvp_present"],
          "root vnode not confirmed")
    live = rows["_vfs_mountroot"]["live"]
    check(live == rows["_timer_intr"]["live"] and live["entries"][4]["mountroot"],
          "live APFS mount callback missing")
    at = messages(text,["Added memory device md0/rmd0", "BSD root: md0, major %d, minor 0" % root["block_major"],
                   "apfs: mountroot called!", "boot from ramdisk /dev/md0",
                   "md0 device_handle block size 512 block count %d" % (size_for(origin_for(report))//512)])
    if report["ram_fixture"]["sha256"] == SHA:
        messages(text,["md0 unexpected checkpoint map entry address: 0x44, expected 0x42",
                       "md0 failed to find valid checkpoint: 2", "apfs: mountroot failed, error: 2",
                       "apfs_mountroot failed: 2"],at)
        check(md["md_mount_ret"]["w0"]==19 and not follow["root_mounted"], "expected ENODEV")
        print("ArmVirt md0 selected, apfsprogs checkpoint rejected, VFS returned ENODEV")
    elif report["ram_fixture"]["sha256"] in (MACOS,FIXED,RESTORE):
        origin = origin_for(report)
        uuid, xid, ix, desc, data = {
            "macos": ("1527CD4E-360F-4EDD-8320-6DEEF7728555",2,3,2,2),
            "resolute": ("F9339E0B-33B5-46BB-8B80-B40D55C7AEC4",1,1,0,0),
            "restore": ("0523EF47-5136-4374-9186-0A14FCBB735F",8,3,2,3),
        }[origin]
        label = "ramdisk" if origin=="restore" else "ArmVirtBlank"
        blocks = size_for(origin)//4096
        messages(text,[f"md0 checkpoint search: largest xid {xid}, best xid {xid} @ {ix}",
                       f"md0 stable checkpoint indices: desc {desc} data {data}",
                       f"md0s1 mounting volume {label}, requested by: kernel_task (pid 0)",
                       f"md0s1 vol-uuid: {uuid} block size: 4096 block count: {blocks}",
                       f"Volume {label} role 0x0 is not a System or Data volume",
                       f"md0s1 mount-complete volume {label}, requested by: kernel_task (pid 0)"],at)
        check(md["md_mount_ret"]["w0"]==0 and follow["root_mounted"] and
              md["md_mount_ret"]["rootvp_present"] and "apfs_mountroot failed" not in text,
              "missing APFS mount return")
        print("ArmVirt APFS mounted",label,"on md0s1. No system or userspace claim.")
    else:
        raise ValueError("unreviewed md0 result")


def verify_init(report, stages, text):
    """Validate only the EL1 prefix, including both calls and their returns."""
    from offline.root_contract.init_runtime import PATHS
    follow = report["root_follow"]
    check(follow["root_mounted"] and follow["init_trace"] is True, "unconfirmed vnode route")
    expected = ["init_secure","init_root","init_root_ret","init_root_set","init_devfs",
                "init_devfs_ret","init_bootstrap","init_task","init_load",
                "init_path","init_path_ret","init_fallback","init_fallback_ret"]
    compressed = report["kernel_sha256"] in vfs.COMPRESSED and origin_for(report)=="restore"
    if compressed:
        expected[-1]="_panic"
    check(stages == expected, "unexpected init stop order")
    rows = follow["samples"]
    md = rows["md_mount_ret"]["md"]
    data = {key:rows[key]["init"] for key in stages if key.startswith("init_")}
    root = data["init_root_set"]
    check(all(r["el0_observed"] is False for r in data.values()) and
          all(data[k]["same_sp"] is True for k in stages if k.endswith("_ret")), "unconfirmed init context")
    check(data["init_root_ret"]["w0"]==0 and root["matches_output"] and
          data["init_root_ret"]["vnode"]==root["rootvnode"] and
          root["rootvp"] not in ("0x0",root["rootvnode"]) and
          root["rootdev"]==md["rootdev"]["raw"] and data["init_task"]["initproc_present"],
          "root vnode or BSD init task not confirmed")
    check(data["init_task"]["entry_sp"]!=data["init_bootstrap"]["entry_sp"] and
          data["init_path_ret"]["w0"]==2 and data["init_devfs_ret"]["path"]=="/dev",
          "unexpected BSD task, first lookup or devfs")
    messages(text, ["load_init_program: attempting to load "+path for path in PATHS.values()])
    if compressed:
        check(data["init_devfs_ret"]["w0"]==0 and "devfs_kernel_mount: kernel_mount failed" not in text,
              "recovery devfs failed")
        measured = report['kernel_sha256'] in vfs.STRICT
        if measured:
            from . import loader_trace
            loader_trace.verify(rows, follow["stages"], cold_stacks=report["kernel_sha256"] == vfs.DELAYED)
        verify_rejection(rows,text,measured=measured)
        return
    ret = data["init_fallback_ret"]["w0"]
    if origin_for(report) in ("resolute","macos"):
        check(data["init_devfs_ret"]["w0"]==2 and ret==2, "expected absent /dev and launchd")
        print("ArmVirt empty volume, root vnode installed, /dev and both init paths returned ENOENT at EL1")
    elif origin_for(report)=="restore":
        check(data["init_devfs_ret"]["w0"]==0 and ret==45, "unexpected recovery devfs or exec result")
        failure = "tried to access a compressed file of unregistered type 4"
        check(text.count(failure)==2 and "devfs_kernel_mount: kernel_mount failed" not in text,
              "unexpected compression error count")
        messages(text,["load_init_program: attempting to load /sbin/launchd",failure,
                       "decmpfs_read_compressed: <private>: err 45"])
        print("ArmVirt recovery root and /dev mounted, compressed read and /sbin/launchd returned ENOTSUP at EL1")
    else:
        raise ValueError("unreviewed recovery init result")


def verify_init_panic(detail,p,caller,regs,mem,symbols,buf,base,report):
    """Require the reviewed direct initproc SIGKILL site. Decode no varargs."""
    reason = "unexpected SIGKILL of %s %s with reason -- namespace %d code 0x%llx description %.800s"
    from pid1_trace.reason import STRICT, DELAYED, HISTORY
    site = {vfs.MEASURED: STRICT, vfs.DELAYED: DELAYED,
            vfs.COMPRESSION: HISTORY}[report["kernel_sha256"]]
    check(p=={"format":reason} and caller==site.resume-4 and regs["x0"]==site.fmt and
          regs["cpsr"]&0x1f in (4,5) and regs["sp"]%16==0, "unreviewed init SIGKILL site")
    raw=mem.read(regs["x0"],1024,"format")
    offset=regs["x0"]-base
    check(raw==buf[offset:offset+len(raw)] and raw.startswith(reason.encode()+b"\0"), "init panic format")
    before = report["advance"]["interfaces"]["_bsd_init"]
    actual = {k:hex(int.from_bytes(mem.read(symbols[k],8,k),"little")) for k in ("_img4if","_amfi")}
    check(actual==before and detail["interfaces"]=={"_panic":actual}, "interface drift at PID 1 denial")


def verify_rejection(rows,text,*,measured=False):
    # Diagnostic evidence only. No success inference from init_path_ret or
    # from reading a compressed executable on a volatile recovery volume.
    wanted = [1,3,4,7,8,9,10,11,12]
    def registered(stage, expected):
        ids = rows[stage].get("decmpfs")
        return ids == expected and all(type(n) is int for n in ids)
    check(registered("_vfsinit",[]) and registered("_IOFindBSDRoot",[1]) and
          all(registered(n,wanted) for n in ("_timer_intr","md_mount_ret","init_fallback")),
          "missing filesystem decompressor registration")
    check("unregistered type 4" not in text and "decmpfs_read_compressed:" not in text and
          text.count("check_signature[pid: 1]: error = 1") == (1 if measured else 2), "unexpected executable read result")
    order=["load_init_program: attempting to load /sbin/launchd"]
    paths = ("/sbin/launchd",) if measured else ("/sbin/launchd","/usr/lib/dyld")
    for path in paths:
        order += [f"AMFI: {path}: Rejecting signature, binary has platform identifier but is not in the trustcache",
                  f"mac_vnode_check_signature: {path}: code signature validation failed fatally",
                  "check_signature[pid: 1]: error = 1",
                  f'proc 1: load code signature error 4 for file "{path.rsplit("/",1)[1]}"']
    if measured:
        check("/usr/lib/dyld" not in text and "AMFI: hook..execve() killing init" not in text and
              text.rstrip().endswith(order[-1]), "unexpected continuation after launchd denial")
    else:
        order.append("AMFI: hook..execve() killing init (pid 1)")
    # The same PID error occurs twice. Associate one error with each path.
    pos = 0
    for marker in order:
        at = text.find(marker,pos)
        check(at>=pos, "root trace message missing or reordered: "+marker)
        pos = at+len(marker)
    if measured:
        print("ArmVirt recovery /dev mounted. Strict launchd check failed, LOAD_FAILURE, PID 1 SIGKILL at EL1.")
    else:
        print("ArmVirt recovery /dev mounted. AMFI rejected launchd and dyld, PID 1 SIGKILL panic at EL1.")
