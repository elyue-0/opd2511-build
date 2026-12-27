"""QEMU-only XNU bootstrap observer with an Apple-format, virtual-only DT."""
import argparse
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time

from adt import ENTRY, OUT, MACHINE, OPTIONS, platform, bind, check, digest, emit, fixture_info, PAGE, LINK, WINDOW
from entry import snapshot, audit_kernel, validate_tables, ADDR_MASK, BOOTSTRAP_PAGES, RSP, QMP
import ramlog

STOPS=("_cpu_data_init","_PE_init_platform","_SecureDTInit","_pe_identify_machine",
       "_ml_parse_cpu_topology","_kernel_startup_bootstrap","_arm_vm_init",
       "_panic","_panic_trap_to_debugger","_panic_spin_forever")


def load_symbols(data,header=0,extra=()):
    wanted={n.encode() for n in (*ramlog.SYMBOLS,*STOPS,*extra,"_BootArgs","_const_boot_args","_PE_state",
                                "_gDramBase","_gDramSize","_arm_init")}
    positions={}
    pos=header+32
    for _ in range(struct.unpack_from("<I",data,header+16)[0]):
        cmd,size=struct.unpack_from("<II",data,pos)
        if cmd==2:
            syms,num,strings,length=struct.unpack_from("<4I",data,pos+8)
            for i in range(num):
                idx,typ,_,_,val=struct.unpack_from("<IBBHQ",data,syms+16*i)
                if typ & 0xE0 or typ & 0x0E != 0x0E:
                    continue
                end=data.find(b"\0",strings+idx,strings+length)
                key=data[strings+idx:end]
                if key in wanted:
                    positions.setdefault(key.decode(),set()).add(val)
        pos+=size
    return {k:next(iter(v)) for k,v in positions.items() if len(v)==1}


def first_of(g, addresses):
    # QEMU hardware breakpoints do not overwrite guest instructions.
    check(addresses, "no checkpoints")
    for pc in addresses:
        check(g.request(f"Z1,{pc:x},4")=="OK","cannot set breakpoint")
    status=g.request("c")
    check(status[:3] in ("T05","S05"),"unexpected GDB stop "+status)
    pc=g.read("pc")
    for old in addresses:
        check(g.request(f"z1,{old:x},4")=="OK","cannot clear breakpoint")
    check(pc in addresses, "unexpected breakpoint")
    return addresses[pc]


def read_memory(g, addr, count):
    return b"".join(g.memory(addr+i,min(count-i,512)) for i in range(0,count,512))


def follow_c(g,q,out,report,symbols,pa,base,args,buf,tree,*,dram_size=0x40000000):
    addresses={symbols[name]:name for name in STOPS if name in symbols}
    stages=report["c_stages"]=[]
    check("_arm_vm_init" in symbols,"required symbol _arm_vm_init absent")
    while addresses:
        name=first_of(g,addresses)
        del addresses[symbols[name]]
        stages.append(name)
        stage=name.lstrip("_")
        r=snapshot(g,q,out,stage)
        check(r["pc"]==symbols[name] and r["SCTLR"]&0x1005==0x1005,"unexpected C PC or SCTLR")
        report["c_instruction_executed"]=True
        emit(out/"partial.json",report)
        if name=="_SecureDTInit":
            check(r["x0"]==base+args+PAGE-pa and r["x1"]==len(tree), "wrong ADT address or size")
            check(read_memory(g,r["x0"],len(tree))==tree,"SecureDT receives different tree")
            report["secure_dt_input_match"]=True
        if name=="_PE_init_platform":
            check(r["x0"]==0, "late PE_init_platform instead of early call")
            check(read_memory(g,r["x1"],0x480)==buf[args-pa:args-pa+0x480], "copied args drift")
            report["platform_args_match"]=True
        if name in ("_kernel_startup_bootstrap","_arm_vm_init","_panic","_panic_trap_to_debugger"):
            try:
                record=ramlog.capture(g,q,out,symbols,stage,pa=pa,base=base)
                report.setdefault("log_captures",{})[name]=record.get("kdebug")
            except Exception as exc:
                report.setdefault("log_errors",{})[name]=str(exc)
        if name.startswith("_panic"):
            if name in ("_panic","_panic_trap_to_debugger") and "_panic_trap_to_debugger" in symbols:
                try:
                    report["panic"]=ramlog.early_panic(g,q,out,symbols,stage,pa=pa,base=base)
                except Exception as exc:
                    report["panic_error"]=str(exc)
            raise ValueError("kernel panic at "+name)
        if name=="_arm_vm_init":
            check(report.get("secure_dt_input_match") and report.get("platform_args_match") and
                  "_kernel_startup_bootstrap" in stages and "_ml_parse_cpu_topology" in stages,
                  "incomplete early C evidence")
            for key, expected in (("_gDramBase",0x40000000),("_gDramSize",dram_size)):
                if key in symbols:
                    actual=int.from_bytes(g.memory(symbols[key],8),"little")
                    check(actual==expected,"DRAM result mismatch")
                    report[key]=hex(actual)
            report["status"]="QEMU_XNU_ARM_VM_INIT_ENTRY_PASS"
            return
    raise ValueError("no final C stop")


def test_log_path(g,q,out,report,kernel,pa,base):
    names={name:int(x,16) for x,kind,name in (s.split() for s in subprocess.check_output(
                ["llvm-nm-22","-n",kernel],text=True).splitlines())}
    symbols={s:v-names["__mh_execute_header"]+base for s,v in names.items()}
    symbols.update(_PE_kputc=symbols["_fixture_kputc"],_panic_trap_to_debugger=symbols["_fixture_trap"],
                   _paniclog_append_noflush=symbols["_fixture_log"])
    points={symbols[n]:n for n in ("_fixture_checkpoint","_fixture_trap")}
    check(first_of(g,points)=="_fixture_checkpoint","unexpected fixture state")
    snapshot(g,q,out,"fixture_checkpoint")
    events=ramlog.capture(g,q,out,symbols,"fixture_early",pa=pa,base=base)
    a,b=events["events"]
    check(a["text"]=="fixture early record" and b["possibly_truncated"],"fixture events")
    try:
        ramlog.capture(g,q,out,symbols,"badpa",pa=pa+PAGE,base=base)
    except ValueError as err:
        check("VA/PA mismatch" in str(err),"wrong RAM rejection")
        report["negative_control"]=str(err)
    else:
        raise ValueError("RAM logger accepted an incorrect physical address")
    g.until(symbols["_fixture_trap"])
    panic=ramlog.early_panic(g,q,out,symbols,"fixture_trap",pa=pa,base=base)
    check(panic["text"]=="fixture stack text","synthetic panic mismatch")
    report.update(status="FIXTURE_ADT_RAMLOG_PASS",synthetic_log=True,
                  c_instruction_executed=True,fixture_events=len(events["events"]))


def run(kernel,expected,fixture,stop_at_arm_init,log_fixture=False,*,fileset=False):
    out=Path(tempfile.mkdtemp(dir=OUT,prefix="synthetic-" if fixture else "xnu-"))
    print("evidence",out,flush=True)
    data=kernel.read_bytes()
    if fileset:
        check(not fixture and not log_fixture and digest(data)==expected,"wrong fileset mode or digest")
        from fileset import audit_collection
        meta,symbols=audit_collection(kernel,data)
    elif fixture:
        meta=fixture_info(kernel)
        check(stop_at_arm_init,"synthetic target is a trap sentinel")
    else:
        check(digest(data)==expected,"wrong kernel SHA-256")
        meta=audit_kernel(kernel,require_standalone=not stop_at_arm_init)
        check(meta["sha256"]==expected,"audit source drift")
    emit(out/"audit.json",meta)
    if not fileset:
        symbols=load_symbols(data)
    emit(out/"symbols.json",{k:hex(v) for k,v in symbols.items()})
    info=platform(out)
    base=int(meta["image_base"],16)
    cntfrq=62500000
    pa,args,buf,tree=bind(data,meta,fixture,out,info,cntfrq)
    arm_init=int(meta["arm_init_va"],16)
    if not fixture:
        check(symbols.get("_arm_init")==arm_init,"symbol mismatch")
    entry,first,msr=[int(meta[k],16)-base+pa for k in ("entry_va","first_cpu_va","tcr_write_va")]
    report=dict(status="HOLD",synthetic_fixture=fixture,sha256=digest(data),loaded_sha256=digest(buf),
                physical_handoff="HOLD",uefi_used=False,boot_demonstrated=False,c_instruction_executed=False)
    with tempfile.TemporaryDirectory(dir=OUT,prefix=".q-") as tmp:
        tmp=Path(tmp)
        gdb,qmp,mapped=tmp/"g",tmp/"q",tmp/"segments"
        mapped.write_bytes(buf)
        cmd=["qemu-system-aarch64","-machine",MACHINE,*OPTIONS,"-S",
             "-gdb",f"unix:{gdb},server=on,wait=off","-qmp",f"unix:{qmp},server=on,wait=off",
             "-device",f"loader,file={mapped},addr={pa:#x},force-raw=on,cpu-num=0"]
        emit(out/"command.json",cmd)
        with (out/"qemu.log").open("wb") as f:
            proc=subprocess.Popen(cmd,stdout=f,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL)
        try:
            deadline=time.monotonic()+15
            while not (gdb.exists() and qmp.exists()):
                check(time.monotonic()<deadline and proc.poll() is None,"VM failed to start")
                time.sleep(.02)
            with socket.socket(socket.AF_UNIX) as gs,socket.socket(socket.AF_UNIX) as qs:
                gs.connect(str(gdb))
                qs.settimeout(12)
                qs.connect(str(qmp))
                q=QMP(qs)
                g=RSP(gs)
                gs.settimeout(12)
                try:
                    report["cntfrq_hz"]=g.read("CNTFRQ_EL0")
                    check(report["cntfrq_hz"]==cntfrq,"counter frequency mismatch")
                    g.write64("x0",args)
                    g.write64("pc",entry)
                    q.call("pmemsave",val=pa,size=len(buf),filename=str(tmp/"load"))
                    check((tmp/"load").read_bytes()==buf,"loaded RAM differs")
                    a=snapshot(g,q,out,"entry")
                    check(a["pc"]==entry and a["x0"]==args and not a["SCTLR"]&0x1005 and
                          a["cpsr"]&0x3cc==0x3c4,"expected EL1, masked, MMU off")
                    check(first_of(g,{first:"first_cpu",msr:"tcr"})=="first_cpu","skipped entry")
                    f=snapshot(g,q,out,"first_cpu")
                    check(f["x0"]==args,"argument register changed")
                    g.until(msr)
                    b=snapshot(g,q,out,"before_tcr")
                    check(b["x20"]==args and b["x21"]==0 and b["x22"]==LINK and b["x23"]==pa+LINK-base and
                          b["x24"]==WINDOW-(LINK-base) and b["x30"]==arm_init and b["TCR_EL1"]==0 and
                          b["x1"]==int(meta["boot_tcr"],16) and g.memory(msr,4)==bytes.fromhex("412018d5"),
                          "invalid cold start")
                    g.step()
                    c=snapshot(g,q,out,"after_tcr")
                    check(c["pc"]==msr+4 and c["TCR_EL1"]==b["x1"] and c["ESR_EL1"]==0,"TCR")
                    root=b["x25"]
                    check(root%PAGE==0 and pa<=root and root+PAGE*BOOTSTRAP_PAGES<=args,"table range")
                    tb=out/"bootstrap.bin"
                    q.call("pmemsave",val=root,size=PAGE*BOOTSTRAP_PAGES,filename=str(tb))
                    report.update(validate_tables(tb.read_bytes(),root,b["x23"],b["x24"]))
                    g.until(arm_init)
                    d=snapshot(g,q,out,"c_target")
                    args_kva=base+args-pa
                    tree_kva=args_kva+PAGE
                    check(d["pc"]==arm_init and d["x0"]==args_kva and d["SCTLR"]&0x1005==0x1005 and
                          d["TCR_EL1"]==c["TCR_EL1"] and d["ESR_EL1"]==0 and d["TTBR0_EL1"]&ADDR_MASK==root and
                          d["TTBR1_EL1"]&ADDR_MASK==root+PAGE,"MMU transition")
                    check(read_memory(g,args_kva,0x480)==buf[args-pa:args-pa+0x480] and
                          read_memory(g,tree_kva,len(tree))==tree,"virtual boot_args or tree mismatch")
                    check(g.memory(arm_init,16)==buf[arm_init-base:arm_init-base+16],"branch bytes mismatch")
                    report.update(adt_va_sha256=digest(tree),argument_va=hex(args_kva),target_pc=hex(arm_init))
                    if log_fixture:
                        test_log_path(g,q,out,report,kernel,pa,base)
                    elif stop_at_arm_init:
                        report["status"]="FIXTURE_ADT_MMU_PASS" if fixture else "QEMU_XNU_ADT_ARM_INIT_ENTRY_PASS"
                    else:
                        follow_c(g,q,out,report,symbols,pa,base,args,buf,tree)
                except Exception as exc:
                    report["reason"]=str(exc)
                    if q.call("query-status")["running"]: q.freeze()
                    (out/"last-regs.txt").write_text(q.call("human-monitor-command",**{"command-line":"info registers"}))
                    raise
                finally:
                    q.call("quit")
                    check(proc.wait(timeout=8)==0,"QMP quit failure")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=8)
            report["files"]={p.name:digest(p.read_bytes()) for p in sorted(out.iterdir()) if p.is_file()}
            emit(out/"result.json",report)
            print(report["status"],flush=True)
    return out


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    mode=cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fixture",action="store_true")
    mode.add_argument("--log-fixture",action="store_true")
    mode.add_argument("--kernel",type=Path)
    cli.add_argument("--sha256")
    cli.add_argument("--stop-at-arm-init",action="store_true")
    opt=cli.parse_args()
    if opt.kernel and not opt.sha256:
        cli.error("--kernel requires the recorded plaintext --sha256")
    if opt.log_fixture:
        run(OUT/"slice/log-lab.macho",None,True,True,True)
    else:
        run(ENTRY/"slice/startup.macho" if opt.fixture else opt.kernel,
            opt.sha256,opt.fixture,opt.stop_at_arm_init or opt.fixture)
