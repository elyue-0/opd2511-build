"""Replay the APFS and VFS prefix of measured ArmVirt captures, offline and EL1 only."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

from . import apfs_roles, mount_sample as flags, storage_contract as storage, volume
from .apfs_roles import check, inputs, pinned
from .storage_contract import p
from offline import vm_aperture
from pid1_trace.identity import hmp_value
from platform_lab import irq, vfs
from source_checks.bootlog import translated

PARTIAL = "test-vh31_rc_"
CONTROL = "4aebdabc4c35d64a45fa2e8b514852321bd15109b834c542c95eefbc62adfca0"
COMPLETE = {"test-nmw420yp": "b7cab2b432546e20ebc712a754d7b67356a3d5936124f9f13a0965719329608f"}
FIND = "_IOFindBSDRoot"
MOUNT = "_vfs_mountroot"
RETURN = "md_mount_ret"
PROBE = vfs.PROBE
REGISTER = ("_vfs_fsadd", "_vfstable_add", vfs.FSRET, irq.NOTIFY, irq.WAKE, irq.TIMER, MOUNT)
STAGES = ("_vfsinit", PROBE, "_IOKitBSDInit", FIND, irq.MATCH, irq.SLEEP, *REGISTER,
          RETURN, "init_secure", "init_root", "init_root_ret", "init_root_set")
NAMES = ("root-stages.json", "volatile.json", "layout.json", "audit.json", RETURN+"-msgbuf.bin",
         *(stage+suffix for stage in STAGES for suffix in (".json", ".txt", "-translations.json")))
# The new fileset has two different BL displacements in the old W8 lifetime.
CALLER = (*flags.CALLER[:6], 0x97f65e61, *flags.CALLER[7:11], 0x97f656fb)


def prefix_digest(data):
    hashes = {name: sha256(raw).hexdigest() for name, raw in data.items()}
    return sha256(json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def archive(folder, digest):
    if digest is None:
        check(folder.name == PARTIAL, "unreviewed partial control")
        raw = {n: inputs.regular(folder/n, 128 << 10) for n in ("partial.json", *NAMES)}
        check(prefix_digest(raw) == CONTROL, "partial control drift")
        report = json.loads(raw["partial.json"])
    else:
        report = json.loads(pinned(folder/"result.json", digest, 2 << 20))
        check(report["guest_ram_bytes"] == 4 << 30, "ArmVirt RAM")
        raw = {n: pinned(folder/n, report["files"][n]) for n in NAMES}
        follow = report["root_follow"]
        check(follow["stages"] == json.loads(raw["root-stages.json"])["stages"] and
              follow["root_mounted"] and follow["init_trace"], "saved root stages")
    stages = json.loads(raw["root-stages.json"])["stages"]
    check([s for s in stages if s in STAGES] == list(STAGES) and
          stages.index(STAGES[-1]) < stages.index("init_task"), "pre-PID 1 stop order")
    ram = report["ram_fixture"]
    check(report["kernel_sha256"] == storage.CURRENT and report["ebs_status"] == "0x0" and
          report["physical_handoff"] == "HOLD" and not report["boot_demonstrated"] and
          ram["sha256"] == volume.SHA and ram["size"] == volume.BYTES and not ram["host_backing"]
          and not ram["md_read_only"] and json.loads(raw["volatile.json"]) == report["volatile_platform"],
          "measured ArmVirt scope")
    layout = json.loads(raw["layout.json"])
    check(layout["guest_memory_only"] and int(layout["kernel_base"], 16) == p.cc.LINK and
          layout["top_pa"] == ram["top"] and
          int(ram["pa"], 16) + ram["size"] == int(ram["top"], 16), "root RAM geometry")
    pa, args, top = [int(layout[name], 16) for name in ("kernel_pa", "args_pa", "top_pa")]
    check((pa, args, top, layout["window"]) == (0x108004000, 0x1107fc000, 0x127800000, 768 << 20),
          "kernel and RAM extents")
    gaps = [(pa+a, pa+b) for a, b in json.loads(raw["audit.json"])["unmapped_ranges"]]
    return report, raw, vm_aperture.Window(pa, args, top, 0, 0, gaps, layout["window"])


def flow(caller, context, sym):
    check(caller == CALLER and context == flags.CONTEXT, "measured W8 lifetime")
    start = sym["_bsd_init"] + 0x7c4
    for idx, key in ((6, "_vfs_context_kernel"), (11, "_VFS_ROOT")):
        offset = ((caller[idx] & 0x3ffffff) ^ 0x2000000) - 0x2000000
        check(start + 4*(idx+offset) == sym[key], "measured VFS branch")
    for pc, ops, key in ((start, caller, "_mountlist"),
                         (sym["_vfs_context_kernel"]+4, context[1:], "_vfs_context0")):
        imm = (ops[0] >> 5 & 0x7ffff) << 2 | (ops[0] >> 29 & 3)
        va = (pc & -4096) + (((imm ^ 0x100000)-0x100000) << 12) + (ops[1] >> 10 & 4095)
        check(va == sym[key], "measured root or context")


def kernel(candidate):
    data = p._image(candidate/"kernel.macho", storage.CURRENT, 12)
    native = p.sec.Mach(data.data, data.files[storage.KERNEL][1], 2)
    extra = {*vfs.APFS, *vfs.COUNTERS, "_cpu_ttep", irq.NOTIFY, irq.MATCH_SYMBOL, irq.TIMER,
             irq.SLEEP, irq.WAKE}
    sym = storage.registration(native) | p.abi.named(native, flags.GLOBALS | flags.FUNCTIONS | extra)

    def words(key, off, count):
        return struct.unpack_from(f"<{count}I", data.data, sym[key]+off-p.cc.LINK)

    flow(words("_bsd_init", 0x7c4, 12), words("_vfs_context_kernel", 0, 4), sym)
    check(words("_vfs_isrdonly", 0, 4) == (0xd503245f, 0xb9407008, 0x12000100, 0xd65f03c0),
          "measured read-only field")
    return data.data, sym


class Stop:
    """Recheck archived TTBR1 mappings and RSP / HMP agreement before using fields."""

    def __init__(self, raw, win, data, syms, stage):
        self.regs = regs = {k: int(v, 16) for k, v in json.loads(raw[stage+".json"]).items()}
        self.text = raw[stage+".txt"].decode("ascii")
        for key in ("pc", "sp", "x0", "x1", "x20", "x30", "cpsr"):
            check(hmp_value(self.text, key) == regs[key], "HMP disagreement " + stage)
        check(regs["cpsr"] & 31 == 4 and regs["TCR_EL1"] == 0x80022a5192511, "EL1t and translation regime")
        trans = json.loads(raw[stage+"-translations.json"])
        self.items = trans["reads"]
        self.chunks, _, _ = vm_aperture.sample(win, stage, regs, trans)
        paths = {}
        for item in self.items.values():
            flags.extent(item)
            full = bytes.fromhex(item["raw"])
            offset = 0
            for part in item["pages"]:
                for slot, desc in part["path"]:
                    check(paths.setdefault(slot, desc) == desc, "TTBR1 descriptor drift")
                chunk = full[offset:offset+part["size"]]
                piece = dict(raw=chunk.hex(), sha256=sha256(chunk).hexdigest(), pages=[part])
                va = int(part["va"], 16)
                translated(piece, regs["TTBR1_EL1"], va, int(part["pa"], 16)-va)
                offset += part["size"]
        pc = regs["pc"]
        check(self.integer(syms["_cpu_ttep"], 8, "_cpu_ttep") == regs["TTBR1_EL1"] and
              0 <= pc-p.cc.LINK <= len(data)-4 and
              self.read(pc, 4, "pc") == data[pc-p.cc.LINK:pc-p.cc.LINK+4], "kernel stop "+stage)

    def read(self, va, n, name):
        item = self.items[name]
        check(flags.extent(item) == (va, va+n), "field location "+name)
        return bytes.fromhex(item["raw"])

    def integer(self, va, n, name):
        return int.from_bytes(self.read(va, n, name), "little")


def registration(stops, data, symbols, rows):
    def confirm(stage, key, value):
        if rows is not None:
            check(rows[stage][key] == value, "summary drift "+stage+" "+key)
        return value

    for stage in STAGES[:STAGES.index(RETURN)]:
        if stage != vfs.FSRET:
            key = irq.MATCH_SYMBOL if stage == irq.MATCH else stage
            check(stops[stage].regs["pc"] == symbols[key], "registration stop "+stage)
    before = []
    for stage in (PROBE, "_IOKitBSDInit", FIND):
        live = confirm(stage, "live", vfs.table(stops[stage], symbols))
        check(live["static"] == live["registered"] == 4 and
              [r["name"] for r in live["entries"]] == ["devfs", "nullfs", "bindfs", "routefs"],
              "pre-registration VFS")
        before.append(live)
    probe = confirm(PROBE, "probe", vfs.probe(stops[PROBE], symbols, before[0]))
    check(probe == dict(load_status="0x0", ops="0x0", registered=False) and
          before[0] == before[1] == before[2], "early load state")
    wait, sleep, wake = [stops[s].regs for s in (irq.MATCH, irq.SLEEP, irq.WAKE)]
    check(wait["x30"] == symbols[FIND]+0xc4 and wait["x1"] == 30000000000 and
          all(sleep[k] == wake[k] != 0 for k in ("x0", "x1")) and
          wake["x30"] == symbols[irq.NOTIFY]+0x64, "IOBSD wait and wake")
    add, insert, ret = REGISTER[:3]
    check(stops[insert].regs["x30"] == symbols[add]+0x3dc and
          stops[ret].regs["pc"] == stops[add].regs["x30"], "registration call sites")
    observer, watch, requests = vfs.Register(data), {}, {}
    for stage in REGISTER:
        stop = stops[stage]
        observed = {}
        if stage in (add, insert):
            observed["request"] = requests[stage] = vfs.registration(stage, stop, stop.regs)
        observer.observe(stage, observed, stop.regs, stop.text, stop, symbols, watch)
        for key, value in observed.items():
            confirm(stage, key, value)
        if "live" in observed:
            node = observed["live"]["entries"][4]
            check(node["ops"] == requests[add]["ops"] and node["mountroot"] == (stage != ret),
                  "APFS operations or callback")
    check(requests[add]["name"] == requests[insert]["name"] == "apfs" and
          requests[add]["ops"] == requests[insert]["ops"] and requests[add]["descriptors"] == 7 and
          not requests[add]["requests_root"] and not requests[insert]["mountroot"],
          "APFS request")
    occupied = {}
    for stage, expected in (("_vfsinit", []), (FIND, [1]), (irq.TIMER, [1, *storage.TYPES]),
                            (RETURN, [1, *storage.TYPES])):
        opaque = stops[stage].read(symbols["_decompressors"], 104, "root.decompressors")
        ids = [i for i in range(13) if any(opaque[8*i:8*i+8])]
        check(ids == expected, "decompressor occupancy "+stage)
        occupied[stage] = confirm(stage, "decmpfs", ids)
    return dict(probe_registered=probe["registered"], fsadd_return=stops[ret].regs["x0"],
                live_apfs_slot_one_based=5, callback_at_fsadd_return=False,
                wait_wake_same_lock_and_event=True, callback_at_wake=True,
                callback_retained_to_mount=True, decompressor_indices_0_to_12=occupied)


def mounted(stops, raw, symbols, data, fixture, rows):
    md, secure, root, after, done = [stops[stage] for stage in STAGES[-5:]]
    bsd = symbols["_bsd_init"]
    check([s.regs["pc"] for s in (md, secure, root, after, done)] ==
          [bsd+0x784, symbols["_IOSecureBSDRoot"], symbols["_VFS_ROOT"], bsd+0x7f4, bsd+0x930]
          and len({s.regs["sp"] for s in (md, secure, root, after, done)}) == 1, "root PCs and stack")
    for stop, offset in ((secure, 0x7c0), (root, 0x7f0)):
        caller = bsd+offset
        pos = caller-p.cc.LINK
        check(stop.regs["x30"] == caller+4 and
              stop.read(caller, 4, "init.caller") == data[pos:pos+4], "kernel root caller")
    check(secure.regs["x0"] == symbols["_rootdevice"] and
          md.read(symbols["_rootdevice"], 32, "md._rootdevice") == b"md0"+bytes(29)
          and md.integer(symbols["_rootdev"], 4, "md._rootdev") ==
          done.integer(symbols["_rootdev"], 4, "init._rootdev") == 0x3000000 and
          md.integer(symbols["_rootvp"], 8, "md._rootvp") ==
          done.integer(symbols["_rootvp"], 8, "init._rootvp") != 0, "root device")
    ring = b"".join(bytes.fromhex(md.items[k]["raw"]) for k in ("log.ring1", "log.ring2") if k in md.items)
    check(ring == raw[RETURN+"-msgbuf.bin"] and md.regs["x0"] == 0, "APFS log and mount return")
    detail = apfs_roles.mount_bindings(fixture, ring.decode("utf-8", "replace"), md.regs["x0"])
    mount = root.integer(symbols["_mountlist"], 8, "init._mountlist")
    check(mount % 8 == 0 and 0xffffff8000000000 <= mount <= (1 << 64)-4096, "mount-list head")
    store = flags.hmp_store(root.text, root.regs, symbols, mount)
    check(after.regs["x0"] == 0 and after.regs["x20"] == mount, "VFS_ROOT return")
    vnode = after.integer(root.regs["x1"], 8, "init.root_out")
    check(vnode == done.integer(symbols["_rootvnode"], 8, "init._rootvnode") != 0, "installed root vnode")
    if rows is not None:
        check(rows[RETURN]["md"]["w0"] == rows["init_root_ret"]["init"]["w0"] == 0 and
              rows["init_root"]["init"]["mount"] == hex(mount) and
              rows["init_root_set"]["init"]["rootvnode"] == hex(vnode), "root summary")
    return dict(device="md0", log_volume=fixture["volume"]["name"], apfs_device="md0s1",
                apfs_uuid=fixture["volume"]["uuid"], mount_return=md.regs["x0"],
                last_mnt_flag_store=store, direct_mnt_flag=None, later_read_only=None,
                vfs_root_return=after.regs["x0"], root_vnode_installed=True, **detail)


def replay(folder, pin, fixture, image, syms):
    report, raw, win = archive(folder, pin)
    rows = report["root_follow"]["samples"] if pin else None
    stops = {s: Stop(raw, win, image, syms, s) for s in STAGES}
    return dict(capture=folder.name, complete_report_sha256=pin, prefix_sha256=prefix_digest(raw),
                control_only=pin is None, timebase=report["timebase"], kernel_stops=len(stops),
                translated_chunks=sum(s.chunks for s in stops.values()),
                registration=registration(stops, image, syms, rows),
                root=mounted(stops, raw, syms, image, fixture, rows))


def review(media, captures, candidate=storage.NEW, control=False):
    image, syms = kernel(candidate)
    fixture = json.loads(pinned(media/"apfs-roles.json", flags.REGISTRY))["fixtures"]["restore"]
    check(fixture["sha256"] == volume.SHA and fixture["release_type"] == "Restore", "recovery receipt")
    result = {name: replay(captures/name, pin, fixture, image, syms) for name, pin in COMPLETE.items()}
    check(result and all(not item["control_only"] for item in result.values()), "missing complete capture")
    extra = replay(captures/PARTIAL, None, fixture, image, syms) if control else None
    return dict(kernel_sha256=storage.CURRENT, ram_sha256=volume.SHA, complete=result,
                partial_control=extra, observed_through="init_root_set", el0_assessed=False,
                pid1_success_assessed=False, guest_started_by_replay=False, physical_handoff="HOLD")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--captures", type=Path, default=p.ROOT/"chain")
    parser.add_argument("--candidate", type=Path, default=storage.NEW)
    parser.add_argument("--media", type=Path, required=True)
    parser.add_argument("--control", action="store_true", help="also check the incomplete prefix separately")
    print(json.dumps(review(**vars(parser.parse_args())), indent=2, sort_keys=True))
