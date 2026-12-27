"""Diskless QEMU TCG entry probe. No firmware, ADT, drivers, or physical device."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

from rsp import RSP, check
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "m1"))
sys.path.insert(0, str(HERE.parent / "handoff"))
from kernel_audit import audit_kernel, LINK, BLOCK, WINDOW
from observe import QMP

BASE_PA = 0x48000000
HIGH_PA = 0x108000000
LOW_DRAM, HIGH_DRAM, SPARSE_DRAM = 1 << 30, 4 << 30, 34 << 30
# Test one historical address in a synthetic contiguous ArmVirt bank only.
# This does not describe the tablet's memory topology or establish ownership.
SPARSE_PA = 0x886000000
WINDOWS = {LOW_DRAM: BASE_PA, HIGH_DRAM: HIGH_PA, SPARSE_DRAM: SPARSE_PA}


def window_for(size):
    check(size in WINDOWS,"unexpected virtual RAM size")
    return WINDOWS[size]
PAGE = 4096
MASK = BLOCK - 1
ADDR_MASK = 0x0000fffffffff000
BOOTSTRAP_PAGES = 34
START_HASH = "5cb1e85de4a7eede67a95141fff018917522b389ef223e5cee8b1084ec757032"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def emit(path, data):
    path.write_text(json.dumps(data, sort_keys=True, indent=2)+"\n")


def fixture_info(kernel):
    # The slice is a synthetic dynamically linked Mach-O, never accepted by audit_kernel.
    lines = subprocess.check_output(["llvm-nm-22","-n",kernel], text=True).splitlines()
    symbols = {name:int(v,16) for v,_,name in (s.split() for s in lines)}
    def value(name):
        return hex(symbols[name] - symbols["__mh_execute_header"] + LINK)
    return dict(image_base=hex(LINK),entry_va=value("__start"),first_cpu_va=value("_start_first_cpu"),
                tcr_write_va=hex(int(value("_after_tcr"),16)-4),arm_init_va=value("_slice_arm_init"),
                boot_tcr="0x80022a5192519",source_start_sha256=START_HASH,
                status="EXTRACTED_STARTUP_FIXTURE_ONLY")


def load_image(data, meta, out, synthetic, negative, *, dram_size=LOW_DRAM):
    base=int(meta["image_base"],16)
    pa=window_for(dram_size) + (base & MASK)
    segments=[]
    p=32
    for _ in range(struct.unpack_from("<I",data,16)[0]):
        cmd,size=struct.unpack_from("<II",data,p)
        if cmd==0x19:
            name,va,vs,fo,fs=struct.unpack_from("<16s4Q",data,p+8)
            name=name.partition(b"\0")[0].decode("ascii")
            if vs and not (synthetic and name=="__PAGEZERO"):
                segments.append((name,va,vs,fo,fs))
        p+=size
    bias=LINK-next(va for name,va,_,_,_ in segments if name=="__TEXT")
    check(synthetic or bias == 0, "no virtual slide permitted")
    span=max(va+bias+vs for _,va,vs,_,_ in segments)-base
    args_off=(pa+span+16383 & ~16383)-pa
    args_pa=pa+args_off
    used=(args_pa+0x480+16383 & ~16383)-pa
    check(used <= WINDOW-BLOCK, "window overflow")
    buf=bytearray(used)
    for name,va,vs,fo,fs in segments:
        off=va+bias-base
        check(0<=off and off+vs<=span and fs<=vs and fo+fs<=len(data),"segment "+name)
        buf[off:off+fs]=data[fo:fo+fs]
    # Synthetic args cover only the fields read before the first bootstrap TCR write.
    # A mismatched physical base is isolated to the fixture refusal test.
    struct.pack_into("<HHI4Q",buf,args_off,2,2,0,base,pa+(PAGE if negative else 0),WINDOW,pa+used)
    struct.pack_into("<Q",buf,args_off+0x478,WINDOW)
    if out is not None:
        (out/"boot_args.bin").write_bytes(buf[args_off:args_off+0x480])
    return pa,args_pa,buf


def snapshot(g,q,out,label):
    check(q.call("query-status")["running"] is False, "VM not stopped")
    hmp=q.call("human-monitor-command",**{"command-line":"info registers"})
    (out/(label+".txt")).write_text(hmp)
    names=("pc","x0","x1","x20","x21","x22","x23","x24","x25","x26","x30","sp","cpsr",
           "SCTLR","VBAR","TCR_EL1","TTBR0_EL1","TTBR1_EL1","ESR_EL1")
    detail = (label.startswith("init_") or label in ("_IOFindBSDRoot","_IORecursiveLockSleepDeadline","_IORecursiveLockWakeup",
                         "_mdevadd","wait_matching_service","tc_signal"))
    extra = ("x2","x3") if detail else ()
    registers={k:g.read(k) for k in (*names,*extra)}
    for reg in ("PC","SP","X00","X01","X20","X22","X23","X24","X25","X30",
                *(("X02","X03") if extra else ())):
        v=int(re.search(r"\b"+reg+r"=([0-9a-fA-F]+)",hmp)[1],16)
        key="x"+str(int(reg[1:])) if reg.startswith("X") else reg.lower()
        check(registers[key]==v, "QMP mismatch on "+reg)
    emit(out/(label+".json"),{k:hex(v) for k,v in registers.items()})
    print(label,"PC",hex(registers["pc"]),"TCR",hex(registers["TCR_EL1"]),"PSTATE",hex(registers["cpsr"]),flush=True)
    return registers


def validate_tables(blob, root, text_pa, length, *, window=WINDOW):
    check(len(blob)==PAGE*BOOTSTRAP_PAGES,"short table dump")
    def fetch(table, index):
        offset=table-root+8*index
        check(0<=offset<=len(blob)-8,"bootstrap table address")
        return struct.unpack_from("<Q",blob,offset)[0]
    def translate(va, table):
        l1=fetch(table,(va>>30)&511)
        check((l1&3)==3, "bootstrap missing L1 table")
        child=l1&ADDR_MASK
        check(root+2*PAGE<=child<root+len(blob),"bad L2 table")
        l2=fetch(child,(va>>21)&511)
        check((l2&3)==1 and (l2 & 0x400), "bootstrap L2 block or AF")
        return ((l2&ADDR_MASK)&~MASK) | (va&MASK)
    blocks=length//BLOCK
    check((window==WINDOW and 0<blocks<=128) or
          (window in (512<<20,768<<20) and length==window and blocks==window//BLOCK and
           text_pa==0x108004000),
          "unexpected mapping extent")
    for i in range(blocks):
        p=text_pa+i*BLOCK
        check(translate(p,root)==p,"bad identity mapping")
        check(translate(LINK+i*BLOCK,root+PAGE)==p,"bad KVA mapping")
    return dict(l2_blocks_each=blocks,table_sha256=digest(blob),root_pa=hex(root))


def observe(kernel, synthetic, negative, expected_hash, follow_c=False):
    data=kernel.read_bytes()
    if not synthetic:
        check(not negative and expected_hash and digest(data)==expected_hash, "kernel digest or run mode")
    meta=fixture_info(kernel) if synthetic else audit_kernel(kernel)
    if not synthetic:
        check(meta["sha256"]==digest(data),"audit digest drift")
    out=Path(tempfile.mkdtemp(prefix="fixture-" if synthetic else "kernel-",dir=HERE))
    print("evidence",out,flush=True)
    emit(out/"audit.json",meta)
    pa,args,buf=load_image(data,meta,out,synthetic,negative)
    base=int(meta["image_base"],16)
    entry,first,msr=[int(meta[k],16)-base+pa for k in ("entry_va","first_cpu_va","tcr_write_va")]
    text_pa=LINK-base+pa
    check(buf[msr-pa:msr-pa+4]==bytes.fromhex("412018d5"),"not MSR TCR_EL1, X1")
    report=dict(evidence_scope=meta["status"], sha256=digest(data),loaded_sha256=digest(buf),
                attempted_pa=hex(entry),args_pa=hex(args),synthetic_fixture=synthetic,
                negative_control=negative,physical_handoff="HOLD",boot_demonstrated=False,
                uefi_used=False,adt_supplied=False,mmu_enabled_at_stop=False)
    with tempfile.TemporaryDirectory(dir=HERE,prefix=".vm-") as scratch:
        scratch=Path(scratch)
        gdb=scratch/"g"
        qmp=scratch/"q"
        mapped=scratch/"segments"
        mapped.write_bytes(buf)
        cmd=["qemu-system-aarch64","-machine","virt,accel=tcg,secure=off,virtualization=off","-cpu","max",
             "-m","1024","-smp","1","-nodefaults","-display","none","-monitor","none","-serial","none",
             "-nic","none","-no-reboot","-S","-gdb",f"unix:{gdb},server=on,wait=off",
             "-qmp",f"unix:{qmp},server=on,wait=off",
             "-device",f"loader,file={mapped},addr={pa:#x},force-raw=on,cpu-num=0"]
        emit(out/"command.json",cmd)
        report["qemu"]=subprocess.check_output([cmd[0],"-version"],text=True).splitlines()[0]
        with (out/"qemu.log").open("wb") as log:
            proc=subprocess.Popen(cmd,stdout=log,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL)
        try:
            deadline=time.monotonic()+10
            while True:
                check(time.monotonic()<deadline and proc.poll() is None, "VM launch failed")
                if gdb.exists() and qmp.exists(): break
                time.sleep(.02)
            with socket.socket(socket.AF_UNIX) as gs, socket.socket(socket.AF_UNIX) as qs:
                gs.connect(str(gdb))
                qs.settimeout(12)
                qs.connect(str(qmp))
                q=QMP(qs)
                g=RSP(gs)
                # Only the initial boot registers are set. No code or register writes after entry.
                g.write64("x0",args)
                g.write64("pc",entry)
                before=scratch/"loaded"
                q.call("pmemsave",val=pa,size=len(buf),filename=str(before))
                check(before.read_bytes()==buf,"load did not preserve all bytes")
                s=snapshot(g,q,out,"entry")
                check(s["pc"]==entry and s["x0"]==args and s["cpsr"]&0x3cc==0x3c4 and
                      not s["SCTLR"]&0x1005,"unexpected EL or MMU state")
                g.until(first)
                a=snapshot(g,q,out,"first_cpu")
                check(a["x0"]==args and a["TCR_EL1"]==s["TCR_EL1"],"cold entry mismatch")
                try:
                    g.until(msr)
                except Exception:
                    q.freeze()
                    (out/"stop.txt").write_text(q.call("human-monitor-command",**{"command-line":"info registers"}))
                    raise
                b=snapshot(g,q,out,"before_tcr")
                check(b["x1"]==int(meta["boot_tcr"],16) and b["TCR_EL1"]==0 and
                      b["x20"]==args and b["x21"]==0 and b["x26"]==0 and b["ESR_EL1"]==0,
                      "entry state mismatch")
                check(g.memory(msr,4)==bytes.fromhex("412018d5"),"MSR instruction changed")
                g.step()
                c=snapshot(g,q,out,"after_tcr")
                check(c["pc"]==msr+4 and c["ESR_EL1"]==0 and not c["SCTLR"]&0x1005 and
                      c["TCR_EL1"]==b["x1"] and c["TCR_EL1"]!=b["TCR_EL1"] and
                      ((c["TCR_EL1"]>>14)&3,(c["TCR_EL1"]>>30)&3)==(0,2),"TCR write not observed")
                root=b["x25"]
                check(root%PAGE==0 and pa<=root and root+PAGE*BOOTSTRAP_PAGES<=args,"bad table root")
                tables=out/"bootstrap.bin"
                q.call("pmemsave",val=root,size=PAGE*BOOTSTRAP_PAGES,filename=str(tables))
                if follow_c:
                    check(not negative, "negative fixture stops at first TCR")
                    arm_init=int(meta["arm_init_va"],16)
                    check(b["x30"]==arm_init and b["x22"]==LINK and b["x23"]==text_pa,
                          "refuse mismatched cold return")
                    validate_tables(tables.read_bytes(),root,text_pa,b["x24"])
                    try:
                        g.until(arm_init)
                    except Exception:
                        q.freeze()
                        (out/"mmu_stop.txt").write_text(q.call("human-monitor-command",**{"command-line":"info registers"}))
                        raise
                    d=snapshot(g,q,out,"arm_init_target")
                    boot_kva=args+base-pa
                    check(d["pc"]==arm_init and d["x0"]==boot_kva and d["SCTLR"]&0x1005==0x1005 and
                          d["TCR_EL1"]==c["TCR_EL1"] and d["ESR_EL1"]==0, "MMU transition")
                    check(d["TTBR0_EL1"]&ADDR_MASK==root and d["TTBR1_EL1"]&ADDR_MASK==root+PAGE,
                          "TTBRs do not use observed page tables")
                    check(g.memory(boot_kva,0x480)==buf[args-pa:args-pa+0x480], "boot_args VA mismatch")
                    check(g.memory(arm_init,16)==buf[arm_init-base:arm_init-base+16],"C target VA mismatch")
                    report.update(mmu_enabled_at_stop=True,virtual_pc=hex(d["pc"]),arg_kva=hex(d["x0"]),
                                  ttbr0=hex(d["TTBR0_EL1"]),ttbr1=hex(d["TTBR1_EL1"]),
                                  c_instruction_executed=False,virtual_sctlr=hex(d["SCTLR"]))
                q.call("quit")
                check(proc.wait(timeout=8)==0,"VM exit")
            report.update(tcr_el1=hex(c["TCR_EL1"]),msr_pa=hex(msr),pc_after=hex(c["pc"]),
                          x20=hex(c["x20"]),lr=hex(b["x30"]),sp=hex(b["sp"]),vbar=hex(b["VBAR"]))
            valid=(b["x22"]==LINK and b["x23"]==text_pa and b["x24"]==WINDOW-(LINK-base)
                   and b["x30"]==int(meta["arm_init_va"],16))
            if negative:
                check(not valid and b["x30"]+PAGE==int(meta["arm_init_va"],16),"bad pointer was accepted")
                report["status"]="FIXTURE_PHYS_BASE_MISMATCH_REFUSED"
            else:
                check(valid,"boot args or arm_init target disagrees with link")
                report.update(validate_tables(tables.read_bytes(),root,text_pa,b["x24"]))
                report["status"]="FIXTURE_TCR_PASS" if synthetic else "QEMU_XNU_TCR_PASS"
                if follow_c:
                    report["status"]="FIXTURE_MMU_TARGET_PASS" if synthetic else "QEMU_XNU_ARM_INIT_ENTRY_PASS"
            report["files"]={p.name:digest(p.read_bytes()) for p in sorted(out.iterdir()) if p.is_file()}
            emit(out/"result.json",report)
            print(report["status"],flush=True)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    launch=cli.add_mutually_exclusive_group(required=True)
    launch.add_argument("--fixture",action="store_true")
    launch.add_argument("--kernel",type=Path)
    cli.add_argument("--sha256")
    cli.add_argument("--negative",action="store_true")
    cli.add_argument("--arm-init",action="store_true",help="continue to the first C address, stop before executing it")
    opt=cli.parse_args()
    observe(HERE/"slice/startup.macho" if opt.fixture else opt.kernel,opt.fixture,opt.negative,opt.sha256,opt.arm_init)
