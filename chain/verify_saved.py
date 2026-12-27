"""Recheck a saved UEFI to XNU observation against the exact kernel without starting QEMU."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from chain.run import (check, sha, digest, validate_ebs, audit_kernel, validate_tables, load_image,
                 ROOT, firmware_options, MACHINE, FW, FW_SHA256, LINK, PAGE, WINDOW, ADDR_MASK,
                 LOW_DRAM, reservation, records, timebase, BOOTSTRAP_PAGES)


def verify(folder, kernel, expected, *, require_defaults=False, require_cold_stacks=False):
    def read(label):
        return json.loads((folder/(label+".json")).read_text())

    def snapshot(label):
        values={k:int(v,16) for k,v in read(label).items()}
        console=(folder/(label+".txt")).read_text()
        for name in ("PC","SP","X00","X01","X20","X22","X23","X24","X25","X30"):
            reg="x"+str(int(name[1:])) if name.startswith("X") else name.lower()
            check(int(re.search(r"\b"+name+"=([0-9a-fA-F]+)",console)[1],16)==values[reg],"QMP "+reg)
        return values

    report=read("result")
    cold = require_cold_stacks or "cold_switch" in report or (folder/"cold-switch.json").exists()
    if cold:
        check("cold_switch" in report and (folder/"cold-switch.json").is_file()
              and "early_enforcement" in report and "advance" not in report and not report.get("fileset"),
              "missing or incompatible cold stack observation")
        require_defaults = True
    defaults = require_defaults or "early_enforcement" in report or any(
        p.name.startswith("enforcement-") for p in folder.iterdir())
    if defaults:
        from chain import boot_defaults
        boot_defaults.check_scope(folder, report, required=require_defaults)
    from platform_lab import replay
    from platform_lab import vfs, ram
    with_ram = ram.enabled(report)
    origin = ram.origin_for(report) if with_ram else "noble"
    window = ram.window_for(origin) if with_ram else WINDOW
    _, plain, terminal, outcome = replay.profiles(report)
    early=report["adt_supplied"]
    check(not report["synthetic_fixture"] and not report["boot_demonstrated"] and
          report["physical_handoff"]=="HOLD" and report["c_instruction_executed"]==early,"scope")
    check(report["uefi_used"] is True and
          ("entry_status" in report)==("advance" in report) and
          (not report.get("fileset") or "advance" in report),"firmware continuation scope")
    if "advance" in report:
        check(early is True and report["status"]==report["advance"]["status"]==outcome,
              "continuation result drift")
    check(report.get("entry_status",report["status"])==("QEMU_EBS_XNU_ARM_VM_INIT_ENTRY" if early else "QEMU_EBS_XNU_ARM_INIT_ENTRY"),
          "unqualified capture")
    names={p.name for p in folder.iterdir() if p.is_file() and p.name!="result.json"}
    check(set(report["files"])==names,"missing or extra evidence")
    check(("root_follow" in report)==("root-stages.json" in names) and
          ("root_follow" not in report or (plain and "cpu_trace" in report)),
          "undeclared root continuation")
    for name in names:
        check(sha(folder/name)==report["files"][name],"evidence drift "+name)
    check("strict_measurement" not in report or report.get("fileset") is True, "standalone measurement")
    if report.get("fileset"):
        sys.path.insert(0,str(ROOT/"adt"))
        from fileset import audit_collection
        measured = "strict_measurement" in report
        meta,all_symbols=audit_collection(kernel,kernel.read_bytes(),measured=measured)
        if measured:
            check(report["strict_measurement"] == meta["strict_measurement"] and
                  report.get("timebase") == "native19" and "cpu_trace" in report and
                  (not with_ram and "root_follow" not in report or
                   with_ram and origin == "restore" and "startup_trace" in report),
                  "strict measurement scope")
    else:
        meta=audit_kernel(kernel,require_standalone=early)
    check(meta==read("audit") and sha(kernel)==meta["sha256"]==expected==report["kernel_sha256"],"wrong kernel")
    check(sha(FW)==report["firmware_sha256"]==FW_SHA256,"firmware drift")
    image=Path(report["efi_image"]).resolve()
    check(image.is_relative_to((ROOT/"handoff").resolve()) and image.name=="BOOTAA64.EFI" and
          sha(image)==report["efi_sha256"],"EFI drift")
    cmd=read("args")
    dram=report.get("guest_ram_bytes",LOW_DRAM)
    profile=report.get("timebase")
    hz=timebase.rate(profile)
    options=firmware_options(dram,profile)
    check(profile is None or report.get("scanout"), "timebase without scanout")
    volatile = "volatile_platform" in report
    check(volatile==("volatile.json" in names) and
          (not volatile or (profile and report.get("fileset") and "platform_io" in report)), "volatile input scope")
    display=report.get("scanout",False)
    check(type(display) is bool and (not display or "advance" in report) and
          (dram==LOW_DRAM or display), "unexpected scanout profile")
    check(cmd[:len(options)+3]==["qemu-system-aarch64","-machine",MACHINE,*options] and
          cmd.count("-drive")==1 and cmd[cmd.index("-drive")+1].endswith(",id=e,readonly=on"),"VM configuration")
    base=int(meta["image_base"],16)
    pa,args,buf=load_image(kernel.read_bytes(),meta,None,False,False,dram_size=dram)
    entry=pa+int(meta["entry_va"],16)-base
    check(args==int(report["args_pa"],16) and entry==int(report["entry_pa"],16),"handoff addresses")
    blob=(folder/"boot_args.bin").read_bytes()
    if with_ram:
        check(early and volatile and display and profile and "poc_entry" in report and
              base==LINK and pa==ram.BOOT_PA and args==0x1107fc000, "RAMDisk loader scope")
        extent=ram.RD_PA+ram.size_for(origin)-pa
        defines=dict(PA=pa,VA=base,WINDOW=window,ARGS=args,ENTRY=entry,BYTES=extent,SCANOUT=1,TIMING=1,POC=1)
        check((folder/"Payload.h").read_text()=="".join(
              f"#define K_{key} {value:#x}ULL\n" for key,value in defines.items()),"RAMDisk loader geometry")
        ram.restore(buf,blob,(folder/"qemu.adt").read_bytes(),args,report,read("layout"))
        check(len(buf)==extent, "RAMDisk extent")
    check(len(blob)==0x480 and struct.unpack_from("<4Q",blob,8)==(base,pa,window,pa+len(buf)),"boot arguments")
    if early:
        sys.path.insert(0,str(ROOT/"adt"))
        import ramlog
        from adt import host_command
        tree=(folder/"qemu.adt").read_bytes()
        check(struct.unpack_from("<QI",blob,0x60)==(base+args+PAGE-pa,len(tree)) and
              digest(tree)==report["adt_va_sha256"]==read("layout")["adt_sha256"],"virtual ADT")
        platform=read("platform")
        # Initial C-entry captures predate the separate CNTFRQ_EL0 field.
        legacy=(profile is None and "advance" not in report and "guest_ram_bytes" not in report)
        check(read("layout")["cntfrq"]==hz and report.get("cntfrq_hz",hz if legacy else None)==hz,
              "counter input mismatch")
        check(platform["ram"]==[0x40000000,dram],"guest memory mismatch")
        if "advance" in report:
            import advance
            options=advance.options(options)
            if display:
                from chain import scanout
                scanout.verify_input(folder,blob,read("layout"),(folder/"serial.log").read_text(errors="replace"),
                                     timebase.command(scanout.COMMAND,profile,plain,apfs=vfs.command_requested(report),ram=with_ram))
            else:
                check(blob[0x6c:0x46c]==advance.CMDLINE.ljust(1024,bytes(1)), "headless boot arguments")
        check(cmd[3:3+len(options)]==options,"clock options mismatch")
        check(platform["machine"]==MACHINE and platform["options"]==options and
              sha(folder/"virt.dtb")==platform["fdt_sha256"],"FDT")
        host=subprocess.check_output(host_command(folder,hz,dram,ram=with_ram,origin=origin),text=True)
        check(host==(folder/"host-check.txt").read_text(),"XNU SecureDT test")
        if volatile:
            from platform_lab.volatile import verify_adt
            method = "algorithm_source" in report["volatile_platform"]
            check(not method or ("poc_entry" in report and dram != LOW_DRAM), "algorithm input scope")
            checked_tree = ram.original(tree,origin) if with_ram else tree
            check(verify_adt(checked_tree,method=method)==read("volatile")==report["volatile_platform"], "volatile input drift")
        else:
            check(b"nvram-proxy-data".ljust(32,b"\0") not in tree, "undeclared volatile input")
        buf[args-pa:args-pa+len(blob)]=blob
        buf[args+PAGE-pa:args+PAGE-pa+len(tree)]=tree
    tail=cmd[3+len(options):]
    check(("esp" in report)==(origin=="restore"), "unreviewed ESP evidence")
    drive = r"if=none,format=raw,file=fat:/[^,]+/esp,id=e,readonly=on"
    if origin=="restore":
        from chain import esp
        off = args-pa
        initial = (folder/"boot_args.input").read_bytes()
        check(len(initial)==len(blob), "recovery boot argument extent")
        buf[off:off+len(blob)] = initial
        ram.verify_recovery(report,folder,tail,esp.manifest(image.read_bytes(),buf))
        buf[off:off+len(blob)] = blob
        drive = re.escape(tail[1])
    check(len(tail)==8 and tail[::2]==["-drive","-device","-qmp","-gdb"] and
          tail[3]=="virtio-blk-device,drive=e" and
          re.fullmatch(drive,tail[1]) and
          all(re.fullmatch(r"unix:/[^,]+/"+s+",server=on,wait=off",opt) for s,opt in zip("qg",tail[5::2])),
          "unexpected virtual I/O")
    check(digest(buf)==report["payload_sha256"] and buf[args-pa:args-pa+0x480]==blob,"payload")
    s=snapshot("entry")
    before=(folder/"before.bin").read_bytes()
    after=(folder/"after.bin").read_bytes()
    nonce=int((image.parents[3]/"nonce").read_text())
    serial=(folder/"serial.log").read_text(errors="replace")
    values=(before,after,int(report["marker_pa"],16),nonce,entry,serial,s)
    if any(records(after)[14:16]) or "reservation" in report or "guest_ram_bytes" in report:
        check(report.get("reservation")==reservation(after,pa,len(buf),window=window) and
              report.get("guest_ram_bytes")==dram,"initial reservation drift")
    else:
        check(dram==LOW_DRAM, "legacy allocation cannot use high memory")
    if profile:
        check(report["counter"]==timebase.firmware(records(after),serial), "counter record mismatch")
    else:
        check("timer_samples" not in report and "counter" not in report and not any(records(after)[16:]),
              "unexpected counter record")
    flag = "#define K_POC 0x1ULL" in (folder/"Payload.h").read_text().splitlines()
    check(flag==("poc_entry" in report) and
          {n for n in names if n.startswith("poc-")}==({"poc-stops.json","poc-code.bin"} if flag else set()),
          "entry trace scope")
    if flag:
        from chain import entry_poc
        check(report["poc_entry"]==entry_poc.validate(folder,image,records(before),args,entry,pa,len(buf),s),
              "entry trace summary drift")
    proof=validate_ebs(*values)
    check(all(report[k]==v for k,v in proof.items()),"EBS evidence")
    bad=bytearray(after)
    struct.pack_into("<Q",bad,0x480+7*8,0x8000000000000002)
    try:
        validate_ebs(before,bad,*values[2:])
    except ValueError:
        pass
    else:
        raise ValueError("failed EBS accepted")
    check(s["pc"]==entry and s["x0"]==args and s["x1"]==entry and s["cpsr"]&0x3cc==0x3c4,"entry ABI")
    first=snapshot("first_cpu")
    b,c,d=(snapshot(k) for k in ("before_tcr","after_tcr","arm_init_target"))
    check(first["pc"]==pa+int(meta["first_cpu_va"],16)-base and first["x0"]==args,"first CPU")
    check(b["pc"]==pa+int(meta["tcr_write_va"],16)-base and b["x1"]==int(meta["boot_tcr"],16)
          and b["x20"]==args and b["x22"]==LINK and b["x23"]==pa+LINK-base and b["x24"]==window-(LINK-base)
          and c["pc"]==b["pc"]+4 and c["TCR_EL1"]==b["x1"]!=b["TCR_EL1"]==s["TCR_EL1"],"TCR")
    check(not b["x25"]%PAGE and pa<=b["x25"]<=args-BOOTSTRAP_PAGES*PAGE, "table range")
    tables=validate_tables((folder/"bootstrap.bin").read_bytes(),b["x25"],b["x23"],b["x24"],window=window)
    check(all(report[k]==v for k,v in tables.items()),"bootstrap tables")
    check(d["pc"]==b["x30"]==int(meta["arm_init_va"],16) and d["x0"]==args+base-pa and
          d["TTBR0_EL1"]&ADDR_MASK==b["x25"] and d["TTBR1_EL1"]&ADDR_MASK==b["x25"]+PAGE and
          d["SCTLR"]&0x1005==0x1005 and d["TCR_EL1"]==c["TCR_EL1"],"MMU or C target")
    if early:
        stages=report["c_stages"]
        check(report["secure_dt_input_match"] and report["platform_args_match"] and
              stages[-1]=="_arm_vm_init" and "_kernel_startup_bootstrap" in stages,"platform startup")
        syms={}
        if report.get("fileset"):
            syms={n:all_symbols[n] for n in stages}
        else:
            listing=subprocess.check_output(["llvm-nm-22","-m",kernel],text=True)
            for line in listing.splitlines():
                fields=line.split()
                if len(fields)>=4 and fields[1]=="(__TEXT_EXEC,__text)" and fields[-1] in stages:
                    check(fields[-1] not in syms, "duplicate C symbol "+fields[-1])
                    syms[fields[-1]]=int(fields[0],16)
        check(set(stages)==set(syms),"missing C symbol")
        for name in stages:
            check(snapshot(name.lstrip("_"))["pc"]==syms[name],"unexpected C target "+name)
        trace=read("arm_vm_init-ramlog")
        raw=(folder/"arm_vm_init-kdebug.bin").read_bytes()
        events=ramlog.decode_kd(raw,trace["state"]["_kd_early_index"])
        check(events==trace["events"]==report["trace_events"] and
              events[0]["text"]=="kernel_startup_bootstrap","Kdebug")
    if cold:
        from chain import stack_switch
        stack_switch.verify(folder, report, kernel, meta, pa, args, dict(first=first, tcr=b, arm_init=d))
    if defaults:
        boot_defaults.verify(folder,report,kernel,expected,base,pa,buf,required=require_defaults)
    if "advance" in report:
        # The continuation independently reloads and validates its own payload.
        # Drop this verified reference before the second RAMDisk reconstruction.
        del buf
        import verify_advance
        verify_advance.verify(folder,kernel,expected,firmware_verified=True)
    print(report["status"],folder.name,"replayed, failed-EBS control rejected")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder",type=Path)
    p.add_argument("--kernel",type=Path,required=True)
    p.add_argument("--sha256",required=True)
    p.add_argument("--require-enforced-defaults",action="store_true")
    p.add_argument("--require-cold-stacks",action="store_true")
    args=p.parse_args()
    verify(args.folder,args.kernel,args.sha256,require_defaults=args.require_enforced_defaults,
           require_cold_stacks=args.require_cold_stacks)
