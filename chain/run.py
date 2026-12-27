"""Read-only QEMU ESP to ExitBootServices, DarwinEnter and cold XNU entry."""
import argparse
from hashlib import file_digest
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT/"entry"))
from entry import (LOW_DRAM, HIGH_DRAM, SPARSE_DRAM, RSP, check, digest, emit, snapshot, fixture_info, audit_kernel, load_image,
                   validate_tables, BLOCK, PAGE, LINK, WINDOW, BOOTSTRAP_PAGES, ADDR_MASK)
sys.path.insert(0,str(ROOT))
from chain import timebase
from observe import FW, FW_SHA256, MASK, QMP, records


MACHINE="virt,accel=tcg,secure=off,virtualization=off,gic-version=3"
FIRMWARE=["-cpu","max,lpa2=off","-m","1024","-smp","1","-display","none","-monitor","none",
          "-serial","stdio","-nic","none","-no-reboot","-device","ramfb","-bios",str(FW)]


READBACK_CHUNK = 1 << 20


def sha(path):
    """Hash the entire file without materializing a second kernel or payload."""
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def payload_matches(stream, expected):
    """Compare the entire QMP dump, including a short final block and exact EOF."""
    with memoryview(expected) as reference:
        block = bytearray(min(READBACK_CHUNK, len(reference)))
        offset = 0
        while offset < len(reference):
            count = stream.readinto(block)
            if not count or count > len(reference) - offset:
                return False
            incoming = block if count == len(block) else memoryview(block)[:count]
            if incoming != reference[offset:offset+count]:
                return False
            offset += count
        return stream.read(1) == b""


def firmware_options(size,profile=None):
    check(size in (LOW_DRAM,HIGH_DRAM,SPARSE_DRAM),"invalid virtual bank")
    opts=FIRMWARE.copy()
    if profile is not None:
        opts[opts.index("-cpu")+1]+=",cntfrq="+str(timebase.rate(profile))
    opts[opts.index("-m")+1]=str(size>>20)
    if size==SPARSE_DRAM:
        opts.extend(["-object","memory-backend-ram,id=dram,size=34G,reserve=off,prealloc=off",
                     "-machine","memory-backend=dram"])
    return opts


def prepare(out, values):
    header = out/"Payload.h"
    header.write_text("".join(f"#define K_{key} {value:#x}ULL\n" for key, value in values.items()))
    lines = subprocess.check_output(["bash",ROOT/"handoff/build.sh",header], text=True).splitlines()
    work = Path(lines[0])/"0"
    image = work/"esp/EFI/BOOT/BOOTAA64.EFI"
    check(work.parent.parent == ROOT/"handoff" and sha(image)==lines[-1].split()[0], "wrong witness")
    check("QEMU_GUEST_IMAGE_ONLY".encode("utf-16le") in image.read_bytes(),"wrong mode")
    return work, image


def validate_ebs(pre, post, marker, nonce, entry, serial, s):
    a,b = records(pre),records(post)
    check(a[0]==1 and a[1]==nonce and a[5]==entry and a[6]==0 and a[7]==MASK and not any(a[10:]),
          "unexpected pre-EBS state")
    check(pre[:0x480]==post[:0x480] and a[1:7]==b[1:7] and a[8:10]==b[8:10], "witness identity")
    check(marker==a[2]+39*PAGE and 0x40000000<=a[2]<=0x80000000-48*PAGE, "marker outside guest")
    gate, = re.findall(r"^B28 GATE FF [0-9A-F]{4} ([0-9A-F]{16})$",serial,re.M)
    sp, = re.findall(r"^B28 FINAL ([0-9A-F]{16}) [0-9A-F]{16}$",serial,re.M)
    check(serial.count("B28 EBS_ATTEMPT_ONCE")==1 and b[0]==4 and b[7]==0 and b[11]==b[12] and
          b[10]==int(gate,16)!=0 and b[13]==int(sp,16) and 40*PAGE<=b[13]<48*PAGE,"EBS evidence")
    check(a[8]&0x1005==0x1005 and s["SCTLR"]==a[8]&~0x1005 and s["TCR_EL1"]==a[9],"EL1 transition")
    return dict(ebs_status=hex(b[7]),nonce=hex(nonce),map_hash=hex(b[10]),sctlr_before=hex(b[8]),
                sctlr_entry=hex(s["SCTLR"]), tcr_entry=hex(s["TCR_EL1"]))


def reservation(after,pa,n,*,window=WINDOW):
    start,size=records(after)[14:16]
    block_start=pa & -BLOCK
    check(window==WINDOW or (pa==0x108004000 and (window,n) in
          ((512<<20,0x107fc000),(768<<20,0x1f7fc000))),
          "unreviewed guest aperture")
    check(start==block_start and size==window+pa-start and
          pa+n<=block_start+window and not size%PAGE, "reservation misses bootstrap bytes")
    return dict(start=hex(start),size=size,initially_mapped=window,prefix=pa-start)


def test(opt):
    from platform_lab import ram
    if opt.measured_collection:
        from policy_restore.measured import select
        select(opt.sha256)
        check(opt.fileset and not opt.fixture and opt.cpu_trace and
              opt.timebase == "native19" and not opt.historic_pa and
              (not opt.ram_fixture and not opt.root_trace or
               opt.ram_fixture and opt.ram_origin == "restore" and opt.startup_trace),
              "strict collection requires the reviewed diskless or original recovery ArmVirt diagnostic")
    origin = opt.ram_origin or "noble"
    window = ram.window_for(origin) if opt.ram_fixture else WINDOW
    check(origin!="restore" or opt.md_trace, "restore requires --md-trace")
    check(not opt.ram_origin or opt.ram_fixture,"selecting a fixture requires --ram-fixture")
    check(not opt.md_trace or opt.ram_fixture, "md observation requires the locked RAM fixture")
    if opt.ram_fixture:
        check(opt.apfs_probe and opt.irq_trace and opt.high and not opt.historic_pa,
              "RAMDisk requires APFS and interrupt observation on the 4 GiB guest")
    check(not opt.init_trace or (opt.md_trace and opt.ram_origin in ("resolute","macos","restore")),
          "init observation requires --md-trace with a reviewed mountable input")
    check(not opt.startup_trace or opt.trust_trace, 'startup trace requires trust trace')
    if opt.trust_trace:
        from platform_lab import vfs
        check(opt.init_trace and origin=="restore" and opt.sha256 in vfs.COMPRESSED,
              "trust observation requires the reviewed compressed recovery init trace")
    if opt.irq_trace:
        from platform_lab import vfs
        check(opt.root_trace and opt.sha256 in vfs.REVIEWED, "IRQ follow requires a reviewed root lookup")
    if opt.apfs_probe:
        from platform_lab import vfs
        check(opt.root_trace and opt.sha256 in vfs.MOUNTABLE, "APFS probe requires pinned storage fileset")
    check(not opt.root_trace or opt.cpu_trace, "diskless follow requires CPU trace")
    check(not opt.cpu_trace or opt.no_contiguous_hint, "CPU trace requires the BSD profile")
    check(not opt.page_trace or opt.method_source is not None, "page probe requires matched method")
    check(not opt.no_contiguous_hint or opt.page_trace, "page profile requires recording")
    check(opt.method_source is None or (opt.volatile_platform and opt.poc_entry and opt.high),
          "a matched property requires high ArmVirt with volatile platform and PoC entry")
    check(not (opt.volatile_platform or opt.platform_trace) or (opt.fileset and opt.timebase and opt.scanout),
          "platform tracing requires a fileset timing run with scanout")
    if opt.fileset or opt.scanout:
        opt.advance=True
    if opt.advance:
        opt.early_log=True
    if opt.cold_stacks:
        check(opt.enforced_defaults and not (opt.high or opt.historic_pa), "cold stack observation needs early defaults")
    if opt.enforced_defaults:
        check(opt.early_log and not (opt.fixture or opt.advance or opt.fileset or opt.scanout),
              "early enforcement observation requires a standalone --early-log run")
    check(sha(FW)==FW_SHA256,"ArmVirt firmware drift")
    kernel = ROOT/"entry/slice/startup.macho" if opt.fixture else opt.kernel
    raw = kernel.read_bytes()
    kernel_digest = digest(raw)  # immutable bytes, shared by all later observations
    if not opt.fixture:
        check(opt.sha256==kernel_digest,"kernel digest mismatch")
    check(not (opt.fixture and opt.early_log),"C probe requires the audited standalone kernel")
    if opt.fileset:
        sys.path.insert(0,str(ROOT/"adt"))
        from fileset import audit_collection
        meta,symbols=audit_collection(kernel,raw,measured=opt.measured_collection)
    else:
        meta = fixture_info(kernel) if opt.fixture else audit_kernel(kernel,require_standalone=opt.early_log)
    check(opt.fixture or meta["sha256"]==opt.sha256,"image changed")
    if opt.enforced_defaults:
        from chain import boot_defaults
        boot_defaults.review(kernel, kernel_digest)
    if opt.cold_stacks:
        from chain import stack_switch
        stack_switch.linked.audit(raw)
    out = Path(tempfile.mkdtemp(prefix="test-", dir=HERE))
    print(out,flush=True)
    emit(out/"audit.json",meta)
    dram_size=SPARSE_DRAM if opt.historic_pa else HIGH_DRAM if opt.high else LOW_DRAM
    if dram_size!=LOW_DRAM:
        check(opt.scanout,"high RAM lab requires --scanout")
    if dram_size==SPARSE_DRAM:
        group=Path("/proc/self/cgroup").read_text().strip().split("::",1)[1]
        cap=(Path("/sys/fs/cgroup")/group.lstrip("/")/"memory.max").read_text().strip()
        check(cap.isdecimal() and int(cap)<=2<<30,"sparse guest requires a 2 GiB host cgroup cap")
    profile=opt.timebase
    check(profile is None or opt.scanout,"clock observations require --scanout")
    hz=timebase.rate(profile)
    options=firmware_options(dram_size,profile)
    if opt.early_log:
        sys.path.insert(0,str(ROOT/"adt"))
        import adt
        from run import follow_c, load_symbols, read_memory
        # The early-only run uses nominal CPU frequency. Late diagnostics
        # model one instruction per virtual ns. Both verify CNTFRQ_EL0.
        if opt.advance:
            import advance
            options=advance.options(options)
            advance.configure_ram(dram_size)
            load_symbols=advance.load_symbols
            bind=advance.bind
        else:
            bind=adt.bind
        check(adt.MACHINE==MACHINE,"mismatched machine")
        info=adt.platform(out,options)
        if not opt.fileset:
            symbols=load_symbols(raw)
        check(symbols.get("_arm_init")==int(meta["arm_init_va"],16),"C entry symbol")
        emit(out/"symbols.json",{k:hex(v) for k,v in symbols.items()})
        if opt.scanout:
            import scanout
            command=timebase.command(scanout.COMMAND,profile,opt.no_contiguous_hint,apfs=opt.apfs_probe,ram=opt.ram_fixture)
            pa,args,buf,tree=bind(raw,meta,False,out,info,hz,command=command,volatile=opt.volatile_platform,
                                       method_source=opt.method_source)
            if opt.ram_fixture:
                tree,ram_meta=ram.attach(buf,tree,pa,args,out,origin)
                check(ram_meta["window"]==window and ram_meta["size"]==ram.size_for(origin)
                      and pa+len(buf)==ram.RD_PA+ram.size_for(origin), "RAMDisk payload geometry")
        else:
            pa,args,buf,tree=bind(raw,meta,False,out,info,hz)
    else:
        pa,args,buf = load_image(raw,meta,out,opt.fixture,False)
    base = int(meta["image_base"],16)
    entry,first,msr = (int(meta[k],16)-base+pa for k in ("entry_va","first_cpu_va","tcr_write_va"))
    target = int(meta["arm_init_va"],16)
    if opt.enforced_defaults:
        policy_words = boot_defaults.inputs(raw, kernel_digest, base, pa, buf)
    if opt.cold_stacks:
        switch = stack_switch.inputs(raw, meta, pa, args)
        switch_rows = {}
    work,image = prepare(out,dict(PA=pa,VA=base,WINDOW=window,ARGS=args,ENTRY=entry,BYTES=len(buf),SCANOUT=int(opt.scanout),TIMING=int(profile is not None),POC=int(opt.poc_entry)))
    nonce = int((work/"nonce").read_text())
    serial = out/"serial.log"
    with tempfile.TemporaryDirectory(dir=out) as temp:
        temp = Path(temp)
        if origin=="restore":
            from chain import esp
            # QEMU's directory-backed FAT cannot fit this single payload.
            # Keep exactly one private, read-only ESP, never a physical drive.
            medium = str(esp.build(temp,image.read_bytes(),buf))
            esp_proof = esp.verify(temp,image.read_bytes(),buf)
        else:
            esp_dir = temp/"esp"
            shutil.copytree(work/"esp",esp_dir)
            (esp_dir/"IMAGE.BIN").write_bytes(buf)
            medium = "fat:"+str(esp_dir)
        gs,qs = temp/"g",temp/"q"
        cmd=["qemu-system-aarch64","-machine",MACHINE,*options,
             "-drive",f"if=none,format=raw,file={medium},id=e,readonly=on","-device","virtio-blk-device,drive=e",
             "-qmp",f"unix:{qs},server=on,wait=off","-gdb",f"unix:{gs},server=on,wait=off"]
        emit(out/"args.json",cmd)
        with serial.open("xb") as f:
            proc = subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT)
        try:
            limit = time.monotonic()+180
            while True:
                check(proc.poll() is None and time.monotonic()<limit and serial.stat().st_size<1<<24,"VM timeout/exit")
                log = serial.read_text(errors="replace")
                check("\nB28 HOLD " not in log and "start failed: Unsupported" not in log, "EFI refused")
                if "\nB28 DWELL_BEGIN\n" in log: break
                time.sleep(.03)
            with socket.socket(socket.AF_UNIX) as qc, socket.socket(socket.AF_UNIX) as gc:
                qc.settimeout(45 if origin=="restore" else 16)
                qc.connect(str(qs))
                q = QMP(qc)
                q.freeze()
                gc.connect(str(gs))
                g = RSP(gc)
                gc.settimeout(75 if opt.early_log else 25)
                (address,token), = re.findall(r"^B28 RAM_ARMED ([0-9A-F]{16}) ([0-9A-F]{16})$",log,re.M)
                marker = int(address,16)
                check(int(token,16)==nonce and "EBS_ATTEMPT_ONCE" not in log, "stale run")
                before = q.dump(marker,out/"before.bin")
                if opt.scanout:
                    fb=scanout.expected(out,log,buf,args-pa,command)
                    adt.verify(out,hz,ram=opt.ram_fixture,origin=origin)
                loaded = temp/"loaded"
                for stamp in ("pre-EBS","entry"):
                    if stamp=="entry":
                        if opt.poc_entry:
                            from chain import entry_poc
                            entry_poc.capture(g,q,out,image,records(before))
                        g.until(entry)
                    q.call("pmemsave",val=pa,size=len(buf),filename=str(loaded))
                    with loaded.open("rb") as stream:
                        check(payload_matches(stream,buf),"guest payload mismatch at "+stamp)
                    # The next stop must produce a fresh dump. Only this private
                    # scratch file is discarded, never the saved observations.
                    loaded.unlink()
                    if opt.scanout:
                        scanout.capture(q,out,fb,stamp)
                s = snapshot(g,q,out,"entry")
                after = q.dump(marker,out/"after.bin")
                log = serial.read_text(errors="replace")
                proof = validate_ebs(before,after,marker,nonce,entry,log,s)
                if origin=="restore":
                    proof["esp"]=esp_proof
                if opt.poc_entry:
                    proof["poc_entry"]=entry_poc.validate(out,image,records(before),args,entry,pa,len(buf),s)
                if opt.volatile_platform:
                    from platform_lab.volatile import verify_adt
                    platform_tree = ram.original(tree,origin) if opt.ram_fixture else tree
                    proof["volatile_platform"]=verify_adt(platform_tree,method=opt.method_source is not None)
                    if opt.ram_fixture:
                        proof["ram_fixture"]=ram_meta
                if profile:
                    proof["timebase"]=profile
                    proof["counter"]=timebase.firmware(records(after),log)
                check(s["x0"]==args and s["x1"]==entry and s["cpsr"]&0x3cc==0x3c4, "DarwinEnter ABI")
                g.until(first)
                a = snapshot(g,q,out,"first_cpu")
                check(a["x0"]==args and a["TCR_EL1"]==s["TCR_EL1"], "cold path")
                if opt.cold_stacks:
                    stack_switch.sample(g, q, switch_rows, switch[2], "first")
                    stack_switch.advance(g, q, switch_rows, switch, "tcr", buf)
                    stack_switch.sample(g, q, switch_rows, switch[2], "tcr")
                else:
                    g.until(msr)
                b = snapshot(g,q,out,"before_tcr")
                check(b["x1"]==int(meta["boot_tcr"],16) and b["x20"]==args and b["x21"]==b["x26"]==0 and
                      b["x22"]==LINK and b["x23"]==pa+LINK-base and b["x24"]==window-(LINK-base) and
                      b["x30"]==target and b["TCR_EL1"]==s["TCR_EL1"],"unexpected bootstrap")
                g.step()
                c = snapshot(g,q,out,"after_tcr")
                check(c["pc"]==msr+4 and c["TCR_EL1"]==b["x1"]!=b["TCR_EL1"] and
                      not c["SCTLR"]&0x1005,"no bootstrap TCR write")
                root=b["x25"]
                size=PAGE*BOOTSTRAP_PAGES
                check(root%PAGE==0 and pa<=root<=args-size,"table range")
                q.call("pmemsave",val=root,size=size,filename=str(out/"bootstrap.bin"))
                proof.update(validate_tables((out/"bootstrap.bin").read_bytes(),root,b["x23"],b["x24"],window=window))
                if opt.cold_stacks:
                    stack_switch.advance(g, q, switch_rows, switch, "arm_init", buf)
                else:
                    g.until(target)
                d = snapshot(g,q,out,"arm_init_target")
                if opt.cold_stacks:
                    proof["cold_switch"] = stack_switch.finish(g, q, switch_rows, switch, buf, out,
                                                              dict(first=a, tcr=b, arm_init=d))
                kva=args+base-pa
                check(d["x0"]==kva and d["SCTLR"]&0x1005==0x1005 and d["TCR_EL1"]==c["TCR_EL1"] and
                      d["TTBR0_EL1"]&ADDR_MASK==root and d["TTBR1_EL1"]&ADDR_MASK==root+PAGE and
                      d["ESR_EL1"]==s["ESR_EL1"] and g.memory(kva,0x480)==buf[args-pa:args-pa+0x480] and
                      g.memory(target,16)==buf[target-base:target-base+16],"invalid MMU transition")
                if opt.early_log:
                    check(g.read("CNTFRQ_EL0")==hz and read_memory(g,kva+PAGE,len(tree))==tree,
                          "clock or virtual ADT drift")
                    proof.update(adt_va_sha256=digest(tree),uefi_used=True,boot_demonstrated=False,
                                 physical_handoff="HOLD",kernel_sha256=kernel_digest)
                    try:
                        if opt.enforced_defaults:
                            boot_defaults.capture(out, "arm_init_target", policy_words, g, q)
                        follow_c(g,q,out,proof,symbols,pa,base,args,buf,tree,dram_size=dram_size)
                        if opt.enforced_defaults:
                            boot_defaults.capture(out, "arm_vm_init", policy_words, g, q)
                            proof["early_enforcement"] = boot_defaults.observation(out, policy_words)
                            proof["early_enforcement"]["translation"] = boot_defaults.sequence(out, proof["c_stages"])
                        check(proof["status"]=="QEMU_XNU_ARM_VM_INIT_ENTRY_PASS","incomplete C evidence")
                        import json
                        trace=json.loads((out/"arm_vm_init-ramlog.json").read_text())
                        events=trace["events"]
                        check(events and events[0]["text"]=="kernel_startup_bootstrap" and
                              not any(e["possibly_truncated"] for e in events),"incomplete kdebug log")
                        proof["trace_events"]=events
                        proof["cntfrq_hz"]=g.read("CNTFRQ_EL0")
                        if opt.advance:
                            if opt.scanout:
                                scanout.capture(q,out,fb,"arm_vm_init")
                            io=None
                            if opt.volatile_platform or opt.platform_trace:
                                from platform_lab.runtime import Observation
                                io=Observation(raw,meta,opt.volatile_platform,
                                               opt.no_contiguous_hint if opt.page_trace else None,
                                               startup=opt.startup_trace)
                            monitor=scanout.Monitor(raw,meta,fb,profile,io) if opt.scanout else None
                            if opt.cpu_trace:
                                from offline.cpu_contract.trace import CpuTrace
                                monitor.cpu=CpuTrace(raw,meta)
                                monitor.stops.update({v:k for k,v in monitor.cpu.sites.items()})
                            late=advance.advance(g,q,out,proof,symbols,pa,base,args,buf,tree,
                                                 command=command if opt.scanout else advance.CMDLINE,
                                                 monitor=monitor)
                            if opt.cpu_trace:
                                proof["cpu_trace"]=monitor.cpu.result(late["stages"])
                            if io:
                                proof["platform_io"]=io.result(late["stages"])
                                if io.startup:
                                    proof["startup_trace"]=io.startup.report(late["stages"])
                                if io.mapping:
                                    proof["page_trace"]=io.mapping.report()
                            if profile:
                                if monitor.bsd:
                                    proof["driver_samples"]=monitor.matched
                                timebase.validate(profile,monitor.samples,late["stop"])
                                proof["timer_samples"]=monitor.samples
                                timebase.validate_watch(monitor.timers,late["stages"],monitor.watch_events)
                                emit(out/"driver-watch.json",monitor.watch_events)
                            if opt.scanout:
                                scanout.capture(q,out,fb,"stop")
                                proof["scanout"]=True
                            check(late==proof["advance"],"missing continuation report")
                            if opt.root_trace:
                                from platform_lab import root_follow
                                check(late["stop"]=="_bsd_init", "expected BSD checkpoint")
                                proof["root_follow"]=root_follow.run(g,q,out,raw,meta,monitor,
                                                                      late["stages"],symbols,base,buf,
                                                                      apfs=opt.apfs_probe,irq_trace=opt.irq_trace,
                                                                      md_trace=opt.md_trace,origin=opt.ram_origin or "noble",
                                                                      init_trace=opt.init_trace, trust_trace=opt.trust_trace)
                    except Exception as exc:
                        proof.update(status="HOLD",reason=str(exc))
                        emit(out/"failure.json",proof)
                        if q.call("query-status")["running"]: q.freeze()
                        (out/"last-regs.txt").write_text(q.call("human-monitor-command",**{"command-line":"info registers"}))
                        raise
                q.call("quit")
                check(proc.wait(timeout=8)==0, "guest exit")
            # The late CPU and root observers still need the full reference.
            # Seal the post-GOP bytes after their last use, before hashing evidence.
            payload_size, payload_digest = len(buf), digest(buf)
            del buf, raw
            proof.update(status=("QEMU_EBS_XNU_ARM_VM_INIT_ENTRY" if opt.early_log else
                                 "QEMU_EBS_FIXTURE_TARGET" if opt.fixture else "QEMU_EBS_XNU_ARM_INIT_ENTRY"),
                         synthetic_fixture=opt.fixture,efi_sha256=sha(image),efi_image=str(image),firmware_sha256=sha(FW),
                         kernel_sha256=kernel_digest,payload_sha256=payload_digest,entry_pa=hex(entry),args_pa=hex(args),
                         marker_pa=hex(marker),virtual_pc=hex(target),virtual_x0=hex(kva),tcr_el1=hex(c["TCR_EL1"]),
                         physical_handoff="HOLD",boot_demonstrated=False,c_instruction_executed=opt.early_log,adt_supplied=opt.early_log,uefi_used=True)
            if opt.advance:
                proof["entry_status"]=proof["status"]
                proof["status"]=late["status"]
            if opt.measured_collection:
                proof["strict_measurement"] = meta["strict_measurement"]
            proof["fileset"]=opt.fileset
            proof["guest_ram_bytes"]=dram_size
            proof["reservation"]=reservation(after,pa,payload_size,window=window)
            proof["files"]={p.name:sha(p) for p in sorted(out.iterdir()) if p.is_file()}
            emit(out/"result.json",proof)
            print(proof.get("entry_status",proof["status"]),flush=True)
            if opt.advance:
                print("CONTINUATION",late["status"],late.get("stop"),flush=True)
                if opt.root_trace:
                    print("ROOT DISCOVERY HOLD",proof["root_follow"]["stop"],flush=True)
                    raise SystemExit(2)
                if late["status"]=="HOLD":
                    raise SystemExit(2)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    mode=cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--kernel",type=Path)
    mode.add_argument("--fixture",action="store_true")
    cli.add_argument("--sha256")
    bank=cli.add_mutually_exclusive_group()
    bank.add_argument("--historic-pa",action="store_true",help="replay one historical address in capped sparse QEMU RAM")
    bank.add_argument("--high",action="store_true",help="place the XNU payload above 4 GiB on ArmVirt")
    cli.add_argument("--scanout",action="store_true",help="hand the virtual GOP to the XNU text console")
    cli.add_argument("--early-log",action="store_true",help="bind the QEMU ADT and follow standalone XNU to arm_vm_init")
    cli.add_argument("--advance",action="store_true",help="trace the headless guest past VM startup and return 2 on HOLD")
    cli.add_argument("--fileset",action="store_true",help="validate the paired KC and include --advance")
    cli.add_argument("--measured-collection", action="store_true",
                     help="require both strict layouts and all static holds for the selected ArmVirt image")
    cli.add_argument("--platform-trace", action="store_true", help="trace early IOKit options service on a control run")
    cli.add_argument("--volatile-platform", action="store_true", help="ArmVirt CHRP bank in RAM and explicit two-cell bus ranges")
    cli.add_argument("--startup-trace", action="store_true", help="observe original Kdebug and DT lookup calls during recovery startup")
    cli.add_argument("--trust-trace", action="store_true", help="record XNU cache counts and PID 1 signature calls in ArmVirt")
    cli.add_argument("--init-trace", action="store_true", help="follow the kernel through its initial launchd lookup")
    cli.add_argument("--md-trace", action="store_true", help="observe the actual md0 selection and first mount return")
    cli.add_argument("--ram-origin",choices=("noble","resolute","macos","restore"),
                     help="choose a pinned volume, restore requires --md-trace")
    cli.add_argument("--ram-fixture", action="store_true", help="copy the pinned APFS input into private ArmVirt RAM")
    cli.add_argument("--irq-trace", action="store_true", help="follow the diskless lookup to the first XNU clock event")
    cli.add_argument("--apfs-probe", action="store_true", help="request the existing DEVELOPMENT APFS registration probe")
    cli.add_argument("--root-trace", action="store_true", help="follow the diskless guest to root lookup")
    cli.add_argument("--cpu-trace", action="store_true", help="record ArmCpu service calls and first returns")
    cli.add_argument("--cold-stacks", action="store_true", help="observe the reviewed delayed SP and VBAR path")
    cli.add_argument("--enforced-defaults", action="store_true",
                     help="read the three strict initializers at two early standalone C stops")
    cli.add_argument("--page-trace", action="store_true", help="sample XNU TEXT protections at VM finalization")
    cli.add_argument("--no-contiguous-hint", action="store_true",
                     help="use the XNU boot setting for individual page translations")
    cli.add_argument("--method-source", type=Path,
                     help="read only the hash algorithm name from the pinned matching uncompressed ADT")
    cli.add_argument("--poc-entry", action="store_true", help="test the pinned DarwinBoot entry with code cache maintenance")
    cli.add_argument("--timebase", choices=timebase.PROFILES, help="ArmVirt at the photographed 19.2 MHz, with optional XNU 5/4 scaling")
    test(cli.parse_args())
