"""First root lookup on the pinned ArmVirt DEVELOPMENT filesets, LP64 only."""
import re
import struct
from entry import check

MINIMAL = "b39c768e3f0b8ceb76217f20a0820198826b93f4c16253545a8c2a5646982497"
STORAGE = "78d1b44e5ee750c3842ca9808468bf0f6ed487576a33b324f19b1c339f656c29"
COMPRESSION = "8b7da3bcbc524d070564c74a03084d75c1ad35ff51c1ea22d12a01f783a60ab8"
# Both specimens also require chain.run and adt.fileset verification.
MEASURED = "413d4610e93230d8d84853f4080f8498171bc68b013d1796f60d8adad45217af"
DELAYED = "0ab113383b32baa458a4d354d8d8b78f0da33b8449c51ab63daec4f1938447fc"
STRICT = (MEASURED, DELAYED)
COMPRESSED = (COMPRESSION, *STRICT)
MOUNTABLE = (STORAGE, *COMPRESSED)
REVIEWED = (MINIMAL,*MOUNTABLE)
PROBE = "_native_apfs_probe_checkpoint"
COUNTERS = ("_vfsconf", "_numused_vfsslots", "_numregistered_fses")
APFS = ("_native_apfs_load_status", "_native_apfs_registered", "_native_apfs_vfsops")
# bsd/sys/{mount_internal.h:307,mount.h:569} and bsd/vfs/kpi_vfs.c.
SLOT = struct.Struct("<Q15sxiii4xQQiiI4xQI4xQ")
ENTRY = struct.Struct("<Qi4xQi15sxIQQ")


def command_requested(report):
    row = report.get("root_follow", {})
    mode = row.get("apfs_probe", False)
    check(type(mode) is bool and (mode or "apfs_probe" not in row), "APFS command tag")
    if mode:
        check(report.get("kernel_sha256",report.get("sha256")) in MOUNTABLE and
              row.get("vfs_trace") is True, "probe on different fileset")
    return mode


def name(raw):
    s = raw.partition(b"\0")[0].decode("ascii")
    check(re.fullmatch(r"[A-Za-z0-9_.+-]{1,15}",s), "unexpected VFS name")
    return s


def node(raw):
    ops, text, typ, refs, _, root, nxt, _, _, flags, *_ = SLOT.unpack(raw)
    check(ops and refs >= 0, "empty VFS list node")
    return dict(name=name(text), ops=hex(ops), type=typ, refs=refs,
                mountroot=bool(root), flags=hex(flags), can_mount_root=bool(root or flags & 0x20)), nxt


def registration(stage, mem, regs):
    """These are request arguments. A return or a later table read is still needed."""
    addr = regs["x0"]
    if stage == "_vfs_fsadd":
        ops, count, _, typ, text, flags, *_ = ENTRY.unpack(mem.read(addr,ENTRY.size,"root.fsentry"))
        return dict(name=name(text), ops=hex(ops), type=typ, descriptors=count,
                    flags=hex(flags), requests_root=bool(flags & 0x20000))
    return node(mem.read(addr, SLOT.size, "root.newnode"))[0]


def table(mem, symbols):
    """Follow the live list including nodes allocated beyond the six static slots."""
    def read(key, size):
        return int.from_bytes(mem.read(symbols[key], size, "root."+key), "little")
    head = read("_vfsconf",8)
    used = read("_numused_vfsslots",4)
    count = read("_numregistered_fses",4)
    check(head == symbols["_vfstbllist"] and 1 <= used <= 6 and used <= count <= 64,
          "VFS head or counters")
    addr, seen, entries = head, set(), []
    for i in range(count):
        check(addr >= 0xffffff8000000000 and not addr % 8 and addr not in seen, "invalid VFS link")
        seen.add(addr)
        row, nxt = node(mem.read(addr,SLOT.size,"root.list."+str(i)))
        if i < used:
            check(addr == head + i*SLOT.size, "unexpected static VFS slot")
        else:
            check(not head <= addr < head+6*SLOT.size, "extra static VFS slot")
        entries.append(row)
        addr = nxt
    check(addr == 0 and len({v["name"] for v in entries}) == count, "VFS chain length or aliases")
    return dict(static=used, registered=count, entries=entries)


def probe(mem, symbols, live):
    status, registered, ops = (
        int.from_bytes(mem.read(symbols[k],n,"root."+k), "little") for k,n in zip(APFS,(4,4,8)))
    matches = [v for v in live["entries"] if v["name"] == "apfs"]
    check(registered == len(matches) and (matches[0]["ops"] == hex(ops) if matches else ops == 0),
          "APFS checkpoint and live VFS disagree")
    return dict(load_status=hex(status), registered=bool(registered), ops=hex(ops))


def lookup_abi(hmp, regs, symbols, mem=None):
    values = {}
    for reg in ("x0","x1","x2","x3","sp","x30"):
        key = f"X{int(reg[1:]):02d}" if reg.startswith("x") else "SP"
        val, = re.findall(r"\b"+key+r"=([0-9a-fA-F]+)",hmp)
        values[reg] = int(val,16)
        if reg in regs or mem is not None:
            check(regs[reg] == values[reg], "lookup QMP disagreement "+reg)
    check((values["x0"], values["x1"], values["x2"], values["x3"]) ==
          (symbols["_rootdevice"], 32, symbols["_rootdev"], values["sp"]+16), "root lookup ABI")
    if mem is not None:
        import advance
        ret = values["x30"]
        call = mem.read(ret-4,4,"root.lookup_call")
        check(advance.decode_bl(ret,call) == symbols["_IOFindBSDRoot"], "root lookup call target")
        return dict(device=hex(values["x0"]), capacity=32, dev=hex(values["x2"]),
                    flags=hex(values["x3"]), caller=hex(ret-4))


def verify_lookup(records, start, apfs, detailed):
    initial = [("devfs","0x104"),("nullfs","0x100"),("bindfs","0x100"),("routefs","0x104")]
    keys = ("apb","bus_to_dec_den","cpu","dec","reported_hz","scale")
    previous = start
    for stage, record in records.items():
        state = record["timer"]
        check(all(state[k] == start[k] for k in keys) and
              previous["timer_irqs"] <= state["timer_irqs"] == state["core0_irqs"], "root clock evidence")
        previous = state
        if "vfstable" in record and stage in ("_vfsinit","_IOKitBSDInit","_IOFindBSDRoot"):
            slots = record["vfstable"]
            check(record["rootdev"] == "0x0" and len(slots)==6 and
                  [(v["name"],v["flags"]) for v in slots[:4]] == initial and
                  all(v["present"] and not v["mountroot"] for v in slots[:4]) and
                  all(v==dict(name="<unassigned>",present=False,mountroot=False,flags="0x0")
                      for v in slots[4:]), "static VFS evidence")
    if detailed:
        live = records["_IOFindBSDRoot"]["live"]
        check(live["static"] == live["registered"] == 4 and
              [(v["name"],v["flags"]) for v in live["entries"]] == initial and
              not any(v["can_mount_root"] for v in live["entries"]) and
              records["_IOKitBSDInit"]["live"] == live, "unreviewed VFS at root lookup")
        if apfs:
            check(records[PROBE]["live"]==live and records[PROBE]["probe"]==
                  dict(load_status="0x0",registered=False,ops="0x0"), "unreviewed APFS registration state")


FSRET = "apfs_fsadd_ret"


class Register:
    """Capture the typed VFS handle supplied to the actual APFS caller."""
    def __init__(self, data):
        from offline.check_security_kc import Mach
        top = Mach(data,0,12)
        self.member = Mach(data,top.files["com.apple.filesystems.apfs"][1],11)
        self.pending = None
        self.after_wake = None

    def inside(self, address, size, segment):
        va, length, *_ = self.member.segments[segment]
        return va <= address <= va + length - size

    def observe(self, stage, row, regs, hmp, mem, symbols, watch):
        if stage == "_vfs_fsadd":
            ret, out = regs["x30"], regs["x1"]
            check(self.inside(ret,4,"__TEXT_EXEC") and self.inside(out,8,"__DATA")
                  and self.inside(int(row["request"]["ops"],16),8,"__DATA_CONST")
                  and int(re.search(r"\bX01=([0-9a-fA-F]+)",hmp)[1],16)==out
                  and not ret % 4 and ret not in watch, "APFS caller or output slot")
            self.pending = (regs["sp"],out,ret)
            watch[ret] = FSRET
        if stage not in (FSRET,"_IORecursiveLockWakeup","_timer_intr","_vfs_mountroot"):
            return
        check(self.pending is not None,"missing APFS request")
        sp, out, ret = self.pending
        if stage == FSRET:
            check(regs["sp"]==sp and regs["pc"]==ret and (regs["x0"] & 0xffffffff)==0,
                  "APFS registration return")
            row["w0"] = 0
        live = row["live"] = table(mem,symbols)
        handle = int.from_bytes(mem.read(out,8,"root.handle"),"little")
        check(live["static"]==5 and handle == symbols["_vfstbllist"]+4*SLOT.size and
              live["entries"][4]["name"] == "apfs", "APFS handle did not resolve to the live node")
        row["handle"] = hex(handle)
        # Compare the opaque slot as stored. Only the guest invokes it.
        raw = mem.reads if hasattr(mem,"reads") else mem.items
        slot = bytes.fromhex(raw["root.list.4"]["raw"])[40:48]
        if stage == FSRET:
            check(not any(slot),"early APFS callback")
        elif stage=="_IORecursiveLockWakeup":
            check(any(slot),"no APFS callback at IOBSD wake")
            self.after_wake = slot
        else:
            check(slot == self.after_wake,"APFS callback not retained")
