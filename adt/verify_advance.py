"""Replay a recorded QEMU Image4 stop. This verifies evidence, never a boot."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import re
import struct
import subprocess

import advance as probe
from advance import adt, ramlog, check, digest, runner, PAGE, PA_MASK


class Saved:
    """Verify the captured descriptor chain on each page of each read."""
    def cstr(self,va,name):
        # Older witnesses sampled at most 256 bytes even for a format.
        item=self.items[name]
        count=len(bytes.fromhex(item["raw"]))
        if name=="format" and count==min(256,PAGE-va%PAGE):
            data=self.read(va,count,name)
            if bytes(1) not in data and count<256:
                data+=self.read(va+count,256-count,name+"_tail")
            check(bytes(1) in data,"truncated format")
            return data.partition(bytes(1))[0].decode("utf-8","replace")
        return probe.Walk.cstr(self,va,name)

    def __init__(self, records, regs):
        self.items = records["reads"]
        root = self.root = regs["TTBR1_EL1"] & PA_MASK & -PAGE
        tcr = regs["TCR_EL1"]
        check(root == int(records["root"], 16) and
              (tcr >> 30 & 3, tcr >> 16 & 63, tcr >> 59 & 1) == (2, 25, 0), "TTBR1 format")
        descriptors = {}
        physical = {}
        for key, item in self.items.items():
            data = bytes.fromhex(item["raw"])
            check(0 < len(data) <= 16384 and digest(data) == item["sha256"], "read drift "+key)
            va = int(item["pages"][0]["va"], 16)
            left = len(data)
            for part in item["pages"]:
                path = iter(part["path"])
                def fetch(addr):
                    pair = next(path, None)
                    check(pair, "incomplete descriptor path")
                    saved, desc = (int(s, 16) for s in pair)
                    check(saved == addr and descriptors.setdefault(addr, desc) == desc, "descriptor drift")
                    return desc
                count = min(left, PAGE - va % PAGE)
                pa = probe.translate(root, va, fetch)
                check(next(path, None) is None and va == int(part["va"], 16) and
                      pa == int(part["pa"], 16) and count == part["size"] > 0, "page drift "+key)
                # Compare overlapping bytes even across distinct virtual aliases.
                lo = pa % PAGE
                raw = data[len(data)-left:len(data)-left+count]
                ranges = physical.setdefault(pa-lo, [])
                for at, saved in ranges:
                    a, b = max(at,lo), min(at+len(saved),lo+count)
                    check(a >= b or raw[a-lo:b-lo] == saved[a-at:b-at], "inconsistent physical reads")
                ranges.append((lo,raw))
                left -= count
                va += count
            check(not left, "short record")

    def read(self, va, n, name):
        item = self.items[name]
        data = bytes.fromhex(item["raw"])
        check(int(item["pages"][0]["va"], 16) == va and len(data) == n, "wrong VA or size "+name)
        return data


def check_logs(folder, stage, logs, memory, symbols):
    check(logs["stage"] == stage and logs["physical_handoff"] == "HOLD" and
          not logs["boot_demonstrated"], "invalid log scope")
    raw = {}
    for name, field in logs["reads"].items():
        va = int(field["va"], 16)
        data = raw[name] = memory.read(va, field["size"], "log."+name)
        check(digest(data) == field["sha256"], "RAM log mismatch")
        if name in logs["state"]:
            check(va == symbols[name] and int.from_bytes(data, "little") == logs["state"][name], "scalar")
    if logs["kdebug"] == "EARLY_RECORDS":
        buf = raw["kd_early_buffer"]
        check(buf == (folder/(stage+"-kdebug.bin")).read_bytes() and
              logs["events"] == ramlog.decode_kd(buf, logs["state"]["_kd_early_index"]), "early records")
    if "msgbuf_tail" in logs:
        chunks = raw["ring1"] + raw.get("ring2", b"")
        magic,size,w,r,ptr=struct.unpack("<iiiiQ",raw["msgbuf"])
        check(magic==0x063061 and ptr==symbols["_smsg_bufc"] and
              int(logs["reads"]["msgbuf"]["va"],16)==symbols["_msgbuf"] and
              0<=r<size<=1<<20 and 0<=w<size and
              (size,w,r)==(logs["msgbuf_size"],logs["write_cursor"],logs["read_cursor"]),
              "message ring header")
        # Older standalone captures used a 4 KiB tail.
        n=len(chunks)
        off=(w-n)%size
        check(n in (min((w-r)%size,cap) for cap in (4096,16384)) and
              len(raw["ring1"])==min(n,size-off) and
              int(logs["reads"]["ring1"]["va"],16)==ptr+off and
              ("ring2" not in raw or int(logs["reads"]["ring2"]["va"],16)==ptr),
              "message ring span")
        check(chunks == (folder/(stage+"-msgbuf.bin")).read_bytes() and
              logs["msgbuf_tail"] == chunks.decode("utf-8", "replace"), "message ring")


def negative_controls(records, regs, key="varargs"):
    """Two in-memory mutations must fail even if the outer file hash were updated."""
    for category in ("page", "address"):
        copy = deepcopy(records)
        page = copy["reads"][key]["pages"][0]
        if category == "page":
            page["pa"] = hex(int(page["pa"], 16) ^ PAGE)
        else:
            page["path"][0][0] = hex(int(page["path"][0][0], 16) ^ 8)
        try:
            Saved(copy, regs)
        except ValueError as exc:
            check(str(exc) == ("page drift "+key if category == "page" else "descriptor drift"),
                  "unexpected rejection: "+str(exc))
        else:
            raise ValueError("false panic stack translation accepted")


def verify(folder, kernel, expected, *, firmware_verified=False):
    def read(key):
        return json.loads((folder/(key+".json")).read_text())

    def snapshot(label):
        regs = {k: int(v, 16) for k, v in read(label).items()}
        hmp = (folder/(label+".txt")).read_text()
        extra = (("x1","X01"),("x2","X02"),("x3","X03")) if label.startswith("init_") else ()
        for reg, src in (("pc", "PC"), ("x30", "X30"), ("sp", "SP"), ("x0", "X00"), *extra):
            check(regs[reg] == int(re.search(r"\b"+src+r"=([0-9a-fA-F]+)", hmp)[1], 16), "HMP "+reg)
        check(regs["SCTLR"] & 0x1005 == 0x1005, "MMU state")
        return regs

    report, late, meta = read("result"), read("advance"), read("audit")
    from platform_lab import replay, vfs, ram
    with_ram = ram.enabled(report)
    origin = ram.origin_for(report) if with_ram else "noble"
    method, plain, terminal, outcome = replay.profiles(report)
    check(report["uefi_used"] is firmware_verified and report["status"]==outcome,
          "wrong replay route or top-level status")
    check(report["advance"] == late and not report["boot_demonstrated"] and
          report["physical_handoff"] == "HOLD" and not report["synthetic_fixture"], "wrong scope")
    check(late["status"] == outcome and late["stop"] == terminal and "error" not in late and
          late["physical_handoff"] == "HOLD" and not late["boot_demonstrated"], "incomplete stop capture")
    names = {p.name for p in folder.iterdir() if p.is_file() and p.name != "result.json"}
    check(set(report["files"]) == names, "incomplete evidence list")
    for name in names:
        check(digest((folder/name).read_bytes()) == report["files"][name], "evidence drift "+name)
    data = kernel.read_bytes()
    check(digest(data)==expected==meta["sha256"]==report.get("kernel_sha256",report.get("sha256")),
          "kernel drift")
    fileset=report.get("fileset",False)
    if fileset:
        from fileset import audit_collection
        measured = "strict_measurement" in report
        check(not measured or firmware_verified and report["strict_measurement"] == meta.get("strict_measurement"),
              "measured profile requires complete firmware provenance")
        actual,symbols=audit_collection(kernel,data,measured=measured)
        check(actual==meta,"fileset audit mismatch")
    else:
        check(runner.audit_kernel(kernel,require_standalone=True)==meta,"standalone audit mismatch")
        symbols=probe.load_symbols(data)
    check(read("symbols") == {k: hex(v) for k, v in symbols.items()}, "symbol drift")
    platform, layout = read("platform"), read("layout")
    opts = platform["options"]
    check(opts == probe.options(opts) and platform["machine"] == adt.MACHINE and
          digest((folder/"virt.dtb").read_bytes()) == platform["fdt_sha256"], "platform drift")
    if not report["uefi_used"]:
        check(report["status"] == "HOLD" and opts == probe.options(adt.OPTIONS) and
              read("command")[:len(opts)+3] == ["qemu-system-aarch64", "-machine", adt.MACHINE, *opts],
              "direct VM configuration")
    # Firmware-specific EBS and EFI evidence is checked separately by chain/verify_saved.py.
    dram=report.get("guest_ram_bytes",adt.LOW_DRAM)
    check(platform["ram"]==[0x40000000,dram] and
          (firmware_verified or dram==adt.LOW_DRAM),"guest DRAM mismatch")
    probe.configure_ram(dram)
    pa, args, buf = adt.load_image(data, meta, None, False, False,dram_size=dram)
    base = int(meta["image_base"], 16)
    blob, tree = (folder/"boot_args.bin").read_bytes(), (folder/"qemu.adt").read_bytes()
    display=report.get("scanout",False)
    profile=report.get("timebase")
    check(not profile or (display and firmware_verified),"unsupported timing profile")
    if display:
        check(firmware_verified,"display requires firmware evidence")
        from chain import scanout, timebase
        command=timebase.command(scanout.COMMAND,profile,plain,apfs=vfs.command_requested(report),ram=with_ram)
        fb=scanout.verify_input(folder,blob,layout,(folder/"serial.log").read_text(errors="replace"),command)
        if profile:
            watching="driver-watch.json" in names
            timers=timebase.addresses(data,meta,watch=watching)
            samples={}
        vc=scanout.symbols_for(data,meta)
    else:
        check(not any(blob[0x28:0x58]),"unexpected video")
        command=probe.CMDLINE
    check(len(blob) == 0x480 and blob[0x6c:0x46c] == command.ljust(1024,bytes(1)) and
          struct.unpack_from("<QI", blob, 0x60) == (base+args+PAGE-pa, len(tree)), "boot arguments")
    check(digest(tree) == layout["adt_sha256"] == report["adt_va_sha256"] and
          digest(blob) == layout["boot_args_sha256"], "ADT or argument drift")
    host = subprocess.check_output(adt.host_command(folder,layout["cntfrq"],dram,
                                                    ram=with_ram,origin=origin), text=True)
    check(host == (folder/"host-check.txt").read_text(), "SecureDT")
    if with_ram:
        ram.restore(buf,blob,tree,args,report,layout)
    buf[args-pa:args-pa+len(blob)] = blob
    buf[args+PAGE-pa:args+PAGE-pa+len(tree)] = tree
    check(digest(buf) == report.get("payload_sha256", report.get("loaded_sha256")), "guest payload")
    if not report["uefi_used"]:
        b = {k: int(v, 16) for k, v in read("before_tcr").items()}
        tables = runner.validate_tables((folder/"bootstrap.bin").read_bytes(), b["x25"],
                                        pa+adt.LINK-base, b["x24"])
        check(all(report[k] == v for k, v in tables.items()), "bootstrap mapping")
        r = snapshot("c_target")
        check(r["pc"] == symbols["_arm_init"] and r["x0"] == base+args-pa and
              r["TCR_EL1"] == int(meta["boot_tcr"], 16), "arm_init")
        check(report["secure_dt_input_match"] and report["platform_args_match"] and
              report["c_stages"][-1] == "_arm_vm_init" and not report.get("log_errors"), "early C scope")
        for name in report["c_stages"]:
            check(snapshot(name.lstrip("_"))["pc"] == symbols[name], "C stop "+name)
        first = read("arm_vm_init-ramlog")
        kd = ramlog.decode_kd((folder/"arm_vm_init-kdebug.bin").read_bytes(), first["state"]["_kd_early_index"])
        check(kd == first["events"] and kd[0]["text"] == "kernel_startup_bootstrap", "early Kdebug")
    start = snapshot("arm_vm_init")
    ret = start["x30"]
    check(start["pc"] == symbols["_arm_vm_init"] and late["vm_return_verified"] and
          int(late["vm_init_return_pc"], 16) == ret and
          int(late["prior_ttbr1"], 16) == start["TTBR1_EL1"], "arm_vm_init call")
    stages = late["stages"]
    check(len(stages)==len(set(stages)) and stages[0]=="vm_return" and
          stages[-1] == terminal and ("_panic" in stages) == (not plain) and
          ("_bsd_init" in stages) == plain and ("_amfi_interface_register" in stages) == method,
          "stage sequence")
    stops=dict(symbols,vm_return=ret)
    volatile = 'volatile_platform' in report
    check(not volatile or 'platform_io' in report, 'missing platform observations')
    cpu=None
    if "cpu_trace" in report:
        from offline.cpu_contract.trace import CpuTrace
        check(plain,"unexpected ArmCpu trace")
        cpu=CpuTrace(data,meta)
        stops.update(cpu.sites)
    platform_io=None
    startup = "startup_trace" in report
    check(not startup or (plain and volatile and "platform_io" in report and
          "trust_trace" in report.get("root_follow", {})), "incomplete startup trace scope")
    if "platform_io" in report:
        from platform_lab.runtime import Observation
        check(profile and fileset and firmware_verified, "unexpected IOKit observation")
        platform_io=Observation(data,meta,volatile,plain if "page_trace" in report else None, startup=startup)
        stops.update(platform_io.sites)
    if display:
        stops.update({k:vc[k] for k in scanout.VISIT})
    if profile:
        labels=timebase.coverage(terminal)
        check(tuple(k for k in stages if k in labels)==labels, "clock stage order")
        matched={}
        if watching:
            timebase.validate_watch(timers,stages,read("driver-watch"))
            stops.update({k:timers[k] for k in timebase.WATCH})
    if fileset:
        if method:
            check(watching, "missing driver watch")
            replay.sequence(report,stages,late,plain)
        else:
            check(stages[-2:]==["_img4_interface_register","_panic"] and
                  "_trust_cache_runtime_init" not in stages,"unexpected KC stop")
        check(("sync_sp0" in stages)==("after_store" in stages)==("fault" in late)==
              ("store_resumed" in late),"incomplete fault evidence")
        if "sync_sp0" in stages:
            check(late.get("store_resumed") and stages[stages.index("sync_sp0")+1]=="after_store",
                  "did not return from the translation fault")
            stops["sync_sp0"]=start["VBAR"]
            stops["after_store"]=int(late["fault"]["ELR_EL1"],16)+4
    else:
        check(stages[-2:]==["_trust_cache_runtime_init","_panic"] and
              "_img4_interface_register" not in stages, "unexpected standalone stop")
    required = ("_kernel_bootstrap", "_vm_mem_bootstrap", "_kernel_bootstrap_thread", "_sched_startup",
                "_PE_init_iokit", "_InitIOKit", "_ConfigureIOKit")
    check([n for n in stages if n in required] == list(required), "incomplete startup path")
    for stage in stages:
        regs = snapshot(stage)
        memory = Saved(read(stage+"-translations"), regs)
        if plain and stage in timebase.WATCH:
            pstate=re.search(r"\bPSTATE=([0-9a-fA-F]+)",(folder/(stage+".txt")).read_text())
            check(pstate and regs["cpsr"]==int(pstate[1],16),"driver QMP PSTATE")
            matched[stage]=timebase.sample(memory,timers,regs["cpsr"])
        if profile and stage in labels:
            # Early clock-only captures predate the additional ArmCpu reads.
            present=["timer."+k in memory.items for k in timebase.DRIVER]
            detail=any(present)
            check(not (watching or detail) or all(present), "partial driver evidence at "+stage)
            if detail:
                pstate=re.search(r"\bPSTATE=([0-9a-fA-F]+)",(folder/(stage+".txt")).read_text())
                check(pstate and regs["cpsr"]==int(pstate[1],16),"QMP PSTATE at "+stage)
            samples[stage]=timebase.sample(memory,timers,regs["cpsr"] if detail else None)
        if cpu:
            cpu.check_stop(stage,regs,(folder/(stage+".txt")).read_text(),memory)
            stops.update(cpu.sites)
        if platform_io:
            platform_io.check_stop(stage,regs,(folder/(stage+".txt")).read_text(),memory)
            stops.update(platform_io.sites)
        pc = regs["pc"]
        check(pc == stops[stage] and
              memory.read(pc, 4, "pc") == buf[pc-base:pc-base+4], "PC "+stage)
        check(int.from_bytes(memory.read(symbols["_cpu_ttep"], 8, "_cpu_ttep"), "little") ==
              regs["TTBR1_EL1"] & PA_MASK & -PAGE, "cpu_ttep")
        logs = read(stage+"-ramlog")
        check(int(logs["pc"], 16) == pc, "wrong log PC")
        check_logs(folder, stage, logs, memory, symbols)
        if stage in ("vm_return", "_panic", "_bsd_init"):
            lr = ret if stage == "vm_return" else regs["x30"]
            raw = memory.read(lr-4, 4, "caller")
            dst = probe.decode_bl(lr, raw)
            check(raw == buf[lr-4-base:lr-base], "BL bytes changed")
            if stage == "_panic" and volatile and not method:
                # The immediate call is not a direct BL to _panic. Do not infer
                # intervening control flow from the return address.
                check((lr-4, dst) == (0xfffffff0095a48d0, 0xfffffff0095a864c) and
                      dst != pc and base <= dst < base+len(buf), "unexpected panic caller")
            else:
                check(dst == symbols["_arm_vm_init" if stage == "vm_return" else stage], "BL mismatch")
        if stage == "vm_return":
            check(start["TTBR1_EL1"] != regs["TTBR1_EL1"] and logs["kdebug"] == "EARLY_RECORDS", "VM transition")
        if stage=="sync_sp0":
            fault=late["fault"]
            elr=int(fault["ELR_EL1"],16)
            resumed=snapshot("after_store")
            check(fault["ESR_EL1"]==hex(regs["ESR_EL1"])=="0x96000047" and
                  int(fault["FAR_EL1"],16)==regs["x0"] and fault["instruction"]=="0c3400a9" and
                  all(regs[k]==resumed[k] for k in ("x0","x30")) and
                  bytes.fromhex(fault["instruction"])==memory.read(elr,4,"fault")==buf[elr-base:elr-base+4],
                  "fault mismatch")
        if stage in ("_trust_cache_runtime_init", "_panic", "_bsd_init"):
            for key in ("_img4if", "_amfi"):
                value=int.from_bytes(memory.read(symbols[key],8,key),"little")
                check(hex(value)==late["interfaces"][stage][key],"interface read")
                if fileset and key=="_img4if":
                    check(value==snapshot("_img4_interface_register")["x0"] and base<=value<base+len(buf),
                          "registered table mismatch")
                elif method and key=="_amfi":
                    replay.registered(snapshot,value,late,base,base+len(buf))
                else:
                    check(value==0,"unexpected registration")
        if method and stage == "_trust_cache_runtime_init":
            replay.log_lines(logs,True)
        if plain and stage in ("_trust_cache_runtime_init", "_bsd_init"):
            scanout.verify_display(folder,fb,memory,vc,buf,base,stages,logs,fileset,checkpoint=stage!=terminal)
            if stage==terminal:
                replay.log_lines(logs,True)
        if stage == "_panic":
            if display:
                scanout.verify_display(folder,fb,memory,vc,buf,base,stages,logs,fileset)
            negative_controls(read(stage+"-translations"), regs)
            panic = probe.panic_args(regs, memory)
            strings = ("format",) if volatile and not method else (("format","kind") if fileset else ("format","file"))
            for label in strings:
                item = memory.items[label]
                offset = int(item["pages"][0]["va"], 16)-base
                raw = bytes.fromhex(item["raw"])
                if method and label == "kind":
                    # osfmk/kern/debug.c formats the runtime assertion in a
                    # zero-initialized buffer. The format itself remains static.
                    check(base+offset == 0xfffffff00c8c4328 and
                          buf[offset:offset+256] == bytes(256) and
                          raw == replay.ASSERTION.encode().ljust(256,b"\0"), "runtime assertion buffer")
                else:
                    check(0 <= offset <= len(buf)-len(raw) and buf[offset:offset+len(raw)] == raw, "string drift")
            if method:
                replay.log_lines(logs,True)
                replay.assertion(panic,late,memory,regs,buf,base)
            elif volatile:
                check(panic == {"format": "%s", "message_ptr": hex(regs["sp"]+8),
                                "text": "panic: non-sensical crypto hash method: "} and
                      "abort_instruction" not in late, "unexpected volatile panic")
                replay.log_lines(logs,False)
            elif fileset:
                check(panic["text"]=="Kernel data abort." and panic["esr"]==hex(regs["ESR_EL1"])=="0x96000004" and
                      panic["far"]=="0x0" and panic["x"][0]=="0x0","different data abort")
                # Attribute the observed PC by the actual inner component VA.
                pc_fault=int(panic["pc"],16)
                opcode=memory.read(pc_fault,4,"abort_site")
                check(opcode==buf[pc_fault-base:pc_fault-base+4] and
                      opcode.hex()==late["abort_instruction"]=="100040f9",
                      "expected the observed LDR X16, [X0]")
                text=logs["msgbuf_tail"]
                check("Darwin Image4 Extension Version 7.0.0" in text and
                      "Security policy loaded: AppleImage4 hooks (AppleImage4)" in text,
                      "missing Image4 log records")
                p=32
                owners=[]
                for _ in range(struct.unpack_from("<I",data,16)[0]):
                    cmd,size=struct.unpack_from("<II",data,p)
                    if cmd==0x80000035:
                        _,off,idx=struct.unpack_from("<QQI",data,p+8)
                        ident=data[p+idx:p+size].partition(bytes(1))[0].decode()
                        t=off+32
                        for _ in range(struct.unpack_from("<I",data,off+16)[0]):
                            c,z=struct.unpack_from("<II",data,t)
                            if c==25:
                                name,va,extent=struct.unpack_from("<16s2Q",data,t+8)
                                if name.rstrip(bytes(1))==b"__TEXT_EXEC" and va<=pc_fault<va+extent:
                                    owners.append(ident)
                            t+=z
                    p+=size
                check(owners==["com.apple.security.AppleImage4"],"unexpected PC owner")
            else:
                check(panic["format"]=="image4 interface not available @%s:%d" and
                      panic["file"]=="kern_trustcache.c","different standalone panic")
            link = dict(caller=hex(lr-4),direct_bl=not volatile or method)
            if volatile and not method:
                link["branch_destination"] = hex(dst)
            check(late["panic"]==dict(panic,**link) and
                  late["reason"]==panic["text"],"panic stack disagrees")
    if cpu:
        check(report["cpu_trace"]==cpu.result(stages),"ArmCpu trace drift")
    if "root_follow" in report:
        from platform_lab import root_follow
        root_follow.verify(folder,report,read,snapshot,data,meta,cpu,timers,symbols,buf,base)
    if platform_io:
        check(report["platform_io"]==platform_io.result(stages),"platform runtime drift")
        if startup:
            check(report["startup_trace"] == platform_io.startup.report(stages), "startup replay drift")
    if profile:
        if platform_io and platform_io.mapping:
            check(report["page_trace"]==platform_io.mapping.report(), "page trace drift")
        if plain:
            check(matched==report["driver_samples"],"sampled driver state drift")
        effective=timebase.validate(profile,samples,terminal)
        check(report["timer_samples"]==samples,"counter samples mismatch")
        print("QEMU clock",profile,"CNTFRQ",layout["cntfrq"],"PE",effective,"timer irqs at",terminal,samples[terminal]["timer_irqs"])
    print(folder.name, "QEMU evidence verified", outcome, late.get("reason",terminal))
    return late


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("--kernel", type=Path, required=True)
    cli.add_argument("--sha256", required=True)
    args = cli.parse_args()
    verify(args.folder, args.kernel, args.sha256)
