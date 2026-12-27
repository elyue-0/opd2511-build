"""Read-only QEMU ESP to ExitBootServices, DarwinEnter and cold XNU entry."""
import argparse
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
from entry import (RSP, check, digest, emit, snapshot, fixture_info, audit_kernel, load_image,
                   validate_tables, BLOCK, PAGE, LINK, WINDOW, BOOTSTRAP_PAGES, ADDR_MASK)
from observe import FW, FW_SHA256, MASK, QMP, records, sha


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


def test(opt):
    check(sha(FW)==FW_SHA256,"ArmVirt firmware drift")
    kernel = ROOT/"entry/slice/startup.macho" if opt.fixture else opt.kernel
    raw = kernel.read_bytes()
    if not opt.fixture:
        check(opt.sha256==digest(raw),"kernel digest mismatch")
    meta = fixture_info(kernel) if opt.fixture else audit_kernel(kernel)
    check(opt.fixture or meta["sha256"]==opt.sha256,"image changed")
    out = Path(tempfile.mkdtemp(prefix="test-", dir=HERE))
    print(out,flush=True)
    emit(out/"audit.json",meta)
    pa,args,buf = load_image(raw,meta,out,opt.fixture,False)
    base = int(meta["image_base"],16)
    entry,first,msr = (int(meta[k],16)-base+pa for k in ("entry_va","first_cpu_va","tcr_write_va"))
    target = int(meta["arm_init_va"],16)
    work,image = prepare(out,dict(PA=pa,VA=base,WINDOW=WINDOW,ARGS=args,ENTRY=entry,BYTES=len(buf)))
    nonce = int((work/"nonce").read_text())
    serial = out/"serial.log"
    with tempfile.TemporaryDirectory(dir=out) as temp:
        temp = Path(temp)
        esp = temp/"esp"
        shutil.copytree(work/"esp",esp)
        (esp/"IMAGE.BIN").write_bytes(buf)
        gs,qs = temp/"g",temp/"q"
        cmd=["qemu-system-aarch64","-machine","virt,accel=tcg,secure=off,virtualization=off,gic-version=3",
             "-cpu","max,lpa2=off","-m","1024","-smp","1","-display","none","-monitor","none","-serial","stdio",
             "-nic","none","-no-reboot","-device","ramfb","-bios",str(FW),
             "-drive",f"if=none,format=raw,file=fat:{esp},id=e,readonly=on","-device","virtio-blk-device,drive=e",
             "-qmp",f"unix:{qs},server=on,wait=off","-gdb",f"unix:{gs},server=on,wait=off"]
        emit(out/"args.json",cmd)
        with serial.open("xb") as f:
            proc = subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT)
        try:
            limit = time.monotonic()+90
            while True:
                check(proc.poll() is None and time.monotonic()<limit and serial.stat().st_size<1<<24,"VM timeout/exit")
                log = serial.read_text(errors="replace")
                check("\nB28 HOLD " not in log and "start failed: Unsupported" not in log, "EFI refused")
                if "\nB28 DWELL_BEGIN\n" in log: break
                time.sleep(.03)
            with socket.socket(socket.AF_UNIX) as qc, socket.socket(socket.AF_UNIX) as gc:
                qc.settimeout(16)
                qc.connect(str(qs))
                q = QMP(qc)
                q.freeze()
                gc.connect(str(gs))
                g = RSP(gc)
                gc.settimeout(25)
                (address,token), = re.findall(r"^B28 RAM_ARMED ([0-9A-F]{16}) ([0-9A-F]{16})$",log,re.M)
                marker = int(address,16)
                check(int(token,16)==nonce and "EBS_ATTEMPT_ONCE" not in log, "stale run")
                before = q.dump(marker,out/"before.bin")
                loaded = temp/"loaded"
                for stamp in ("pre-EBS","entry"):
                    if stamp=="entry": g.until(entry)
                    q.call("pmemsave",val=pa,size=len(buf),filename=str(loaded))
                    check(loaded.read_bytes()==buf,"guest payload mismatch at "+stamp)
                s = snapshot(g,q,out,"entry")
                after = q.dump(marker,out/"after.bin")
                log = serial.read_text(errors="replace")
                proof = validate_ebs(before,after,marker,nonce,entry,log,s)
                check(s["x0"]==args and s["x1"]==entry and s["cpsr"]&0x3cc==0x3c4, "DarwinEnter ABI")
                g.until(first)
                a = snapshot(g,q,out,"first_cpu")
                check(a["x0"]==args and a["TCR_EL1"]==s["TCR_EL1"], "cold path")
                g.until(msr)
                b = snapshot(g,q,out,"before_tcr")
                check(b["x1"]==int(meta["boot_tcr"],16) and b["x20"]==args and b["x21"]==b["x26"]==0 and
                      b["x22"]==LINK and b["x23"]==pa+LINK-base and b["x24"]==WINDOW-(LINK-base) and
                      b["x30"]==target and b["TCR_EL1"]==s["TCR_EL1"],"unexpected bootstrap")
                g.step()
                c = snapshot(g,q,out,"after_tcr")
                check(c["pc"]==msr+4 and c["TCR_EL1"]==b["x1"]!=b["TCR_EL1"] and
                      not c["SCTLR"]&0x1005,"no bootstrap TCR write")
                root=b["x25"]
                size=PAGE*BOOTSTRAP_PAGES
                check(root%PAGE==0 and pa<=root<=args-size,"table range")
                q.call("pmemsave",val=root,size=size,filename=str(out/"bootstrap.bin"))
                proof.update(validate_tables((out/"bootstrap.bin").read_bytes(),root,b["x23"],b["x24"]))
                g.until(target)
                d = snapshot(g,q,out,"arm_init_target")
                kva=args+base-pa
                check(d["x0"]==kva and d["SCTLR"]&0x1005==0x1005 and d["TCR_EL1"]==c["TCR_EL1"] and
                      d["TTBR0_EL1"]&ADDR_MASK==root and d["TTBR1_EL1"]&ADDR_MASK==root+PAGE and
                      d["ESR_EL1"]==s["ESR_EL1"] and g.memory(kva,0x480)==buf[args-pa:args-pa+0x480] and
                      g.memory(target,16)==buf[target-base:target-base+16],"invalid MMU transition")
                q.call("quit")
                check(proc.wait(timeout=8)==0, "guest exit")
            proof.update(status="QEMU_EBS_FIXTURE_TARGET" if opt.fixture else "QEMU_EBS_XNU_ARM_INIT_ENTRY",
                         synthetic_fixture=opt.fixture,efi_sha256=sha(image),efi_image=str(image),firmware_sha256=sha(FW),
                         kernel_sha256=digest(raw),payload_sha256=digest(buf),entry_pa=hex(entry),args_pa=hex(args),
                         marker_pa=hex(marker),virtual_pc=hex(target),virtual_x0=hex(kva),tcr_el1=hex(c["TCR_EL1"]),
                         physical_handoff="HOLD",boot_demonstrated=False,c_instruction_executed=False,adt_supplied=False)
            proof["files"]={p.name:sha(p) for p in sorted(out.iterdir()) if p.is_file()}
            emit(out/"result.json",proof)
            print(proof["status"],flush=True)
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
    test(cli.parse_args())
