"""Observe the BSD continuation of an already stopped ArmVirt guest.

The independent BSD checkpoint stays intact. The observer only installs code
breakpoints and reads kernel RAM. Optional root input is transient guest RAM.
"""
from copy import deepcopy
from hashlib import sha256
import json
import re
from entry import check, emit
from chain import timebase
from platform_lab import vfs, irq
from offline.cpu_contract.trace import START, ENABLE, PREPARE

END = "_IOFindBSDRoot"
CALLS = ("_vfsinit", "_bsd_autoconf", "_IOKitBSDInit", END, "_mdevadd",
         "_vfs_mountroot", "_vfs_fsadd", "_vfstable_add", "_IOKitInitializeTime")
OPTIONAL = ("_sdt_init", "_systrace_init", "_fbt_init", "_dtrace_init", "_kminit")
DATA = ("_vfstbllist", "_maxvfsslots", "_rootdev", "_rootdevice")
EXIT = "driver_start_exit"
SLOT = vfs.SLOT


def slots(raw):
    result = []
    for ops, name, _, _, _, root, _, _, _, flags, *_ in SLOT.iter_unpack(raw):
        result.append(dict(name=name.rstrip(b"\0").decode("ascii"), present=bool(ops),
                           mountroot=bool(root), flags=hex(flags)))
    return result


class Tail:
    def __init__(self, data, meta, monitor_cpu, previous, timers, folder, providers=False, detailed=False, apfs=False, irq_trace=False, registration=False, md_trace=False,
                 origin=None, init_trace=False, trust_trace=False):
        import advance
        self.cpu = deepcopy(monitor_cpu, {id(monitor_cpu.fields): monitor_cpu.fields})
        self.folder = folder
        self.previous = previous
        self.timers = timers
        self.providers = providers
        self.detailed = detailed
        self.apfs = apfs
        self.irq = irq_trace
        check(not registration or irq_trace and apfs, 'APFS return scope')
        self.registration = vfs.Register(data) if registration else None
        self.lookup = False
        check(not irq_trace or detailed, "IRQ requires VFS records")
        check(not detailed or providers and meta["sha256"] in vfs.REVIEWED, "unreviewed VFS image")
        check(not apfs or detailed and meta["sha256"] in vfs.MOUNTABLE, "APFS inputs")
        names = (*DATA, *CALLS, *advance.PANICS, *OPTIONAL,*vfs.COUNTERS,*vfs.APFS,vfs.PROBE,*irq.STAGES,*irq.FLAGS)
        self.compression = meta["sha256"] in vfs.COMPRESSED
        if self.compression:
            names += ("_decompressors",)
        self.trust = None
        if trust_trace:
            from platform_lab import trust_trace as tc
            check(self.compression and init_trace and origin == "restore", "trust trace scope")
            names += tc.NAMES
            if "strict_measurement" in meta:
                from .policy_sample import FLAGS
                from . import loader_trace
                names += (*FLAGS,*loader_trace.NAMES)
        self.symbols = advance._load_symbols(data, header=meta["kernel_header_offset"], extra=names)
        check(all(n in self.symbols for n in (*CALLS, *DATA, "_panic")), "root trace symbols")
        if trust_trace:
            self.trust = tc.Probe(data,meta,self.symbols)
        self.watch = {self.symbols[k]: k for k in (*CALLS, *advance.PANICS) if k in self.symbols}
        if detailed:
            check(all(k in self.symbols for k in (*vfs.COUNTERS,*vfs.APFS,vfs.PROBE)), "VFS symbols")
            self.watch[self.symbols[vfs.PROBE]] = vfs.PROBE
        if providers:
            for k in OPTIONAL:
                if k in self.symbols:
                    check(self.symbols[k] not in self.watch, "optional device watch collision")
                    self.watch[self.symbols[k]] = k
        for k in (ENABLE, PREPARE):
            if k not in previous:
                self.watch[timers[k]] = k
        for name, addr in self.cpu.sites.items():
            if name not in previous:
                check(addr not in self.watch, "conflicting CPU watch")
                self.watch[addr] = name
        # In this exact driver build a shared virtual call return can also come
        # from a different IOService. Observe the final instruction of start
        # directly on its entry stack, after the normal caller state is restored.
        self.driver = timers[START] + 0x7b8
        index = self.driver - int(meta["image_base"],16)
        check(data[index-4:index+4].hex()=="ffc30491ff0f5fd6" and self.driver not in self.watch,
              "changed ArmCpu::start endpoint")
        self.watch[self.driver] = EXIT
        self.records = {}
        self.platform_io = None
        self.md = None
        self.init = None
        check(not init_trace or (md_trace and origin in ("macos","resolute","restore")),
              "init requires a reviewed, mountable volume")
        if md_trace:
            from platform_lab import ram
            from offline.root_contract.md_runtime import MdTrace
            check(registration and irq_trace, "md trace needs live VFS and clock evidence")
            self.md = MdTrace(data,meta,ram.RD_PA,ram.size_for(origin),ram.BOOT_PA,int(meta["image_base"],16))
        if init_trace:
            from offline.root_contract.init_runtime import InitTrace
            self.init = InitTrace(data,meta)

    def inspect(self, stage, mem, regs):
        hmp = (self.folder/(stage+".txt")).read_text()
        check(self.watch.pop(regs["pc"], None) == stage and stage not in self.records,
              "unarmed root checkpoint")
        pstate = re.search(r"\bPSTATE=([0-9a-fA-F]+)", hmp)
        check(pstate and int(pstate[1],16)==regs["cpsr"], "root PSTATE")
        row = self.records[stage] = {"timer": timebase.sample(mem,self.timers,regs["cpsr"])}
        if self.compression and stage in ("_vfsinit", END, irq.TIMER, "md_mount_ret",
                                          "init_fallback", "init_fallback_ret"):
            # XNU bsd/kern/decmpfs.c holds an array of registration pointers.
            # Record occupied indices only. Never follow a callback pointer.
            opaque = mem.read(self.symbols["_decompressors"],13*8,"root.decompressors")
            row["decmpfs"] = [n for n in range(13) if any(opaque[8*n:8*n+8])]
        if self.irq and (self.lookup or stage == END):
            row["cpu_state"] = irq.sample(stage,regs,mem,self.symbols,hmp)
            if stage == END:
                irq.arm(self.watch,self.symbols)
                self.lookup = True
        if self.md:
            if stage == END:
                for name, addr in self.md.sites.items():
                    check(addr not in self.watch, "md breakpoint collision")
                    self.watch[addr] = name
            if stage in ("_mdevadd","md_bdevvp"):
                for n in range(4 if stage=="_mdevadd" else 2):
                    value, = re.findall(r"\bX0"+str(n)+r"=([0-9a-fA-F]+)",hmp)
                    check(regs["x"+str(n)] == int(value,16), "md QMP arguments")
            md = self.md.observe(stage,mem,regs,self.watch)
            if md:
                row["md"] = md
                if self.init and stage=="md_mount_ret" and md["w0"]==0:
                    for name, addr in self.init.sites.items():
                        check(addr not in self.watch, "init watch collision")
                        self.watch[addr] = name
        if self.init and stage.startswith("init_"):
            for n in range(4):
                value, = re.findall(r"\bX0"+str(n)+r"=([0-9a-fA-F]+)",hmp)
                check(regs["x"+str(n)] == int(value,16), "init QMP arguments")
            row["init"] = self.init.observe(stage,mem,regs,self.watch)
        if self.trust:
            trust = self.trust.observe(stage,mem,regs,hmp,self.watch,self.init.path_sp)
            if trust:
                row["trust"] = trust
        if stage == EXIT:
            x20, = re.findall(r"\bX20=([0-9a-fA-F]+)",hmp)
            check(regs["x20"] == int(x20,16), "ArmCpu QMP context")
            before = json.loads((self.folder/(START+".json")).read_text())
            check(regs["sp"] == int(before["sp"],16) and regs["x20"] == int(before["x0"],16),
                  "ArmCpu return context")
            row["w0"] = regs["x0"] & 0xffffffff
            check(row["w0"] in (0,1), "ArmCpu return ABI")
        self.cpu.check_stop(stage,regs,hmp,mem)
        self.cpu.add_return(stage,self.watch)
        if stage in ("_vfsinit", "_IOKitBSDInit", END):
            def read(name, n):
                return mem.read(self.symbols[name], n, "root."+name)
            count = int.from_bytes(read("_maxvfsslots",4), "little")
            check(count == 6, "different initial VFS slots")
            row["vfstable"] = slots(read("_vfstbllist",count*SLOT.size))
            row["rootdev"] = hex(int.from_bytes(read("_rootdev",4), "little"))
            if stage == END:
                args = vfs.lookup_abi(hmp,regs,self.symbols,mem if self.detailed else None)
                if self.detailed:
                    row["arguments"] = args
        if self.detailed:
            if stage in ("_IOKitBSDInit", END, vfs.PROBE):
                row["live"] = vfs.table(mem,self.symbols)
            if stage == vfs.PROBE:
                check(self.apfs, "unrequested APFS probe")
                row["probe"] = vfs.probe(mem,self.symbols,row["live"])
            if stage in ("_vfs_fsadd","_vfstable_add"):
                row["request"] = vfs.registration(stage,mem,regs)
            if self.registration:
                self.registration.observe(stage,row,regs,hmp,mem,self.symbols,self.watch)

    def report(self, stages):
        check(stages and list(self.records) == stages, "root evidence order")
        options = {"providers": sorted(k for k in OPTIONAL if k in self.symbols)} if self.providers else {}
        if self.detailed:
            options["vfs_trace"] = True
        if self.md:
            options["md_trace"] = True
        if self.init:
            options["init_trace"] = True
        if self.trust:
            options["trust_trace"] = self.trust.report()
        if self.registration:
            options["registration"] = True
        if self.irq:
            options["irq_trace"] = True
        if self.apfs:
            options["apfs_probe"] = True
        return dict(scope="diskless ArmVirt only", stages=stages, samples=self.records, **options,
                    service=self.cpu.result([*self.previous,*stages]), stop=stages[-1],
                    root_mounted=self.records.get("md_mount_ret",{}).get("md",{}).get("w0")==0,
                    physical_handoff="HOLD", boot_demonstrated=False)


def run(g,q,out,data,meta,monitor,prior,symbols,base,buf,*,apfs=False,irq_trace=False,md_trace=False,origin=None,init_trace=False,trust_trace=False):
    import advance
    detailed = meta["sha256"] in vfs.REVIEWED
    observer = Tail(data,meta,monitor.cpu,prior,monitor.timers,out,True,detailed,apfs,irq_trace,apfs and irq_trace,md_trace,origin,init_trace,trust_trace)
    late = {"stages":[]}
    while observer.watch:
        stage = advance.runner.first_of(g,observer.watch)
        advance.observe(g,q,out,symbols,buf,base,stage,late,observer)
        emit(out/"root-stages.json",late)
        if stage in advance.PANICS or (stage == END and not irq_trace):
            break
        if not md_trace and stage in (irq.TIMER,"_vfs_mountroot"):
            break
        if stage=="md_mount_ret" and (not init_trace or observer.records[stage]["md"]["w0"] != 0):
            break
        if init_trace and stage.startswith("init_") and observer.init.expected is None:
            break
    return observer.report(late["stages"])


def verify(folder, report, read, snapshot, data, meta, cpu, timers, symbols, buf, base):
    import advance
    from verify_advance import Saved, check_logs, negative_controls
    follow = report["root_follow"]
    stages = follow["stages"]
    prior = report["advance"]["stages"]
    detail = read("root-stages")
    check(detail["stages"] == stages and not set(stages).intersection(prior) and
          len(stages) == len(set(stages)), "root stage list")
    providers = "providers" in follow
    detailed = "vfs_trace" in follow
    apfs = vfs.command_requested(report)
    from platform_lab import ram
    md_trace = "md_trace" in follow
    check(not md_trace or ram.enabled(report), "md trace without fixture")
    tail = Tail(data,meta,cpu,prior,timers,folder,providers,detailed,apfs,"irq_trace" in follow,
                "registration" in follow,md_trace,ram.origin_for(report) if md_trace else None,
                "init_trace" in follow, "trust_trace" in follow)
    for stage in stages:
        regs = snapshot(stage)
        evidence = read(stage+"-translations")
        mem = Saved(evidence,regs)
        pc = regs["pc"]
        check(tail.watch.get(pc)==stage and 0 <= pc-base <= len(buf)-4 and
              mem.read(pc,4,"pc")==buf[pc-base:pc-base+4], "unexpected root checkpoint")
        check(int.from_bytes(mem.read(symbols["_cpu_ttep"],8,"_cpu_ttep"),"little")==mem.root,
              "root walk table")
        logs = read(stage+"-ramlog")
        check(int(logs["pc"],16)==pc, "root log PC")
        check_logs(folder,stage,logs,mem,symbols)
        tail.inspect(stage,mem,regs)
        if stage == vfs.PROBE:
            check("apfs_module_start:3369: load: com.apple.filesystems.apfs, v3288.60.7," in logs["msgbuf_tail"],
                  "missing APFS module evidence")
        if stage == END:
            check("bsd_autoconf: calling kminit" in logs["msgbuf_tail"] and
                  "Reinit'd ND information for interface lo0" in logs["msgbuf_tail"], "BSD boot messages")
            caller = regs["x30"]-4
            check(0 <= caller-base <= len(buf)-4, "root lookup site outside image")
            raw = buf[caller-base:caller-base+4]
            check(advance.decode_bl(caller+4,raw)==pc and
                  (not detailed or mem.read(caller,4,"root.lookup_call")==raw), "root lookup caller")
        if stage == "_panic":
            negative_controls(evidence,regs, "format" if tail.compression else "varargs")
            p = advance.panic_args(regs,mem)
            caller = regs["x30"]-4
            call = mem.read(caller,4,"caller")
            check(call==buf[caller-base:caller-base+4] and advance.decode_bl(caller+4,call)==pc and
                  dict(p,caller=hex(caller),direct_bl=True)==detail["panic"], "root panic caller")
            if tail.compression:
                check(tail.init and stage==stages[-1] and ram.origin_for(report)=="restore" and
                      tail.init.expected=="init_fallback_ret" and tail.init.pending is not None and
                      regs["sp"] < tail.init.path_sp and regs["sp"]//16384==tail.init.path_sp//16384,
                      "unexpected init panic context")
                ram.verify_init_panic(detail,p,caller,regs,mem,symbols,buf,base,report)
                continue
            text = "machine_routines.c:3685 Assertion failed: _unsafe_kernel_text_initialized"
            site = int(p["pc"],16)
            check(p["text"]==text and site==regs["x1"]==0xfffffff00c243c80 and
                  p["esr"]==hex(regs["ESR_EL1"])=="0xf200bffc" and
                  mem.read(site,4,"abort_site")==buf[site-base:site-base+4]==bytes.fromhex("80ff37d4")
                  and detail["abort_instruction"]=="80ff37d4", "unexpected post-BSD assertion")
            check(mem.read(0xfffffff00c8c4328,256,"kind")==text.encode().ljust(256,b"\0") and
                  "bsd_autoconf: calling kminit" in logs["msgbuf_tail"], "BSD diagnostic records")
            for key in ("format","invalid"):
                field = mem.items[key]
                offset = int(field["pages"][0]["va"],16)-base
                raw = bytes.fromhex(field["raw"])
                check(0<=offset<=len(buf)-len(raw) and buf[offset:offset+len(raw)]==raw,
                      "incorrect BSD format")
            for key in ("_img4if","_amfi"):
                v = hex(int.from_bytes(mem.read(symbols[key],8,key),"little"))
                check(v==detail["interfaces"]["_panic"][key]==report["advance"]["interfaces"]["_bsd_init"][key],
                      "interface changed at root probe")
    expected = ["_IOKitInitializeTime","_vfsinit"]
    check(tail.report(stages) == follow, "root observation drift")
    if meta["sha256"] in vfs.REVIEWED:
        # The first saved two-root run predates the linked-list capture.
        check(detailed or sha256((folder/"result.json").read_bytes()).hexdigest() ==
              "f5fc8be72d1e5be3e72d9e01a17ae582cc1c774b49b89112a1f590caec050a83",
              "unreviewed root trace without live VFS evidence")
        check(providers and set(follow["providers"]) == set(OPTIONAL), "missing BSD module watches")
        if apfs:
            expected.append(vfs.PROBE)
        expected.extend(["_kminit","_dtrace_init","_IOKitBSDInit",END])
        keys = {"stages"}
        if tail.compression and "_panic" in stages:
            keys |= {"interfaces","panic"}
        check(stages[:len(expected)] == expected and set(detail)==keys, "unexpected provider order")
        if tail.irq:
            stop = stages.index(irq.TIMER) + 1
            irq.verify(follow,stages[len(expected):stop])
            if md_trace:
                end = stages.index("md_mount_ret")+1
                ram.verify_mount(report,stages[stop:end],read("md_mount_ret-ramlog")["msgbuf_tail"])
                if tail.init:
                    # Compare the opaque device vnode, including every stored bit.
                    # No pointer is followed or reconstructed from the samples.
                    def opaque(stage,name):
                        return read(stage+"-translations")["reads"][name]["raw"]
                    check(opaque("md_bdevvp_ret","md._rootvp")==opaque("md_mount_ret","md._rootvp")
                          ==opaque("init_root_set","init._rootvp"), "init root device vnode drift")
                    init_stages = stages[end:]
                    if tail.trust:
                        init_stages = [name for name in init_stages if not name.startswith("tc_")]
                    ram.verify_init(report,init_stages,read(stages[-1]+"-ramlog")["msgbuf_tail"])
                else:
                    check(end==len(stages), "unexpected continuation after VFS mount")
            else:
                check(stop==len(stages),"unexpected continuation after IRQ")
        else:
            check(stages==expected, "unexpected stages after root checkpoint")
        vfs.verify_lookup(tail.records,report["timer_samples"]["_bsd_init"],apfs,detailed)
        print("QEMU BSD root discovery, HOLD",stages[-1])
    else:
        if providers:
            expected.extend(["_kminit","_dtrace_init","_sdt_init"])
        check(stages==expected+["_panic"], "unreviewed root selection path")
        print("QEMU post-BSD HOLD",stages[-2],detail["panic"]["text"])
