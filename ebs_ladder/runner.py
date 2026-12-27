"""Run only newly built ArmVirt observation binaries on diskless TCG."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import socket
import subprocess
import time

from prepare import HERE, OUT, CASES
from checkpoints import executable
from run import capture
from trace import core
from verify import FW, FW_SHA256, QMP, RSP, check, command, record, sha


def check_dispatch(ins, getmap, capture, exit_site):
    """Check this linked code shape for any other firmware dispatch.

    Follow both edges of conditional branches and direct calls. A return from
    the worker stops this analysis. Its caller may restore on a pre-exit abort.
    """
    todo = [getmap+4,capture+4,exit_site+4]
    seen = set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        if pc == exit_site:
            continue
        line = ins[pc]
        op = line.split()[0]
        check(op not in ("br","blr"), "unexpected indirect dispatch at "+hex(pc))
        if op in ("ret","brk"):
            continue
        if op in ("b","bl","cbz","cbnz","tbz","tbnz") or op.startswith("b."):
            todo.append(int(re.search(r"0x([a-f0-9]+) <",line)[1],16))
        if op != "b":
            todo.append(pc+4)
    check(exit_site in seen, "exit site unreachable")


def plan(folder):
    # Discover sites from the current linked code rather than assuming RVAs.
    sym = {k:int(v,16) for v,k in re.findall(r"^([0-9a-f]+) +\w+ +0 +(\w+)$",
                                             (folder/"link.map").read_text(),re.M)}
    asm = subprocess.check_output(["llvm-objdump-22","-d","--no-show-raw-insn",folder/"QemuObservation.efi"],text=True)
    ins = {int(addr,16):" ".join(op.split()).split(" //")[0]
           for addr,op in re.findall(r"^ +([0-9a-f]+):\s+(.+)$",asm,re.M)}

    def find(lo,hi,op):
        return [pc for pc,s in ins.items() if sym[lo] <= pc < sym[hi] and s == op]

    def call(fn):
        op, = {s for s in ins.values() if s.startswith(f"bl {sym[fn]:#x} ")}
        return find("Worker","ScreenImage",op)

    enter, = call("Capture")
    first,second = call("LadderMark")
    exit_site, = find("Worker","Post","blr x8")
    check(ins[exit_site-8] == "ldr x8, [x8, #0xe8]" and
          ins[exit_site+4] == "str x0, [x20, #0xe0]", "EFI call")
    getmap, = find("Capture","Object","blr x9")
    check(ins[getmap-32] == "ldr x9, [x0, #0x38]", "memory map call")
    check_dispatch(ins,getmap,enter,exit_site)
    yield "capture",enter
    yield "map",getmap
    yield "mapped",getmap+4
    yield "captured",enter+4
    yield "violet.begin",first
    yield "violet.end",first+4
    if folder.parent.name == "partial-violet":
        yield "restored",sym["Stop"]
        return
    yield "exit",exit_site
    yield "returned",exit_site+4
    if folder.name == "1":
        stop, = find("Worker","Post","wfe")
        yield "rejected",stop
        return
    snapshot = call("SnapshotReady")
    check(len(snapshot)==4,"post gates")
    yield "retention",snapshot[0]+4
    yield "cyan.begin",second
    yield "cyan.end",second+4
    if folder.parent.name == "partial-cyan":
        yield "parked",sym["Stop"]
        return
    dwell, = [pc for pc,op in ins.items() if second < pc < snapshot[1] and
              re.fullmatch(r"mrs x[0-9]+, CNTFRQ_EL0",op)]
    yield "retained",dwell
    yield "rechecked",snapshot[1]+4
    yield "rewrite",snapshot[2]+4
    yield "rewritten",snapshot[3]+4
    stop, = find("Post","ScreenImage","wfe")
    yield "post",stop


def observe(folder):
    image = (folder/"QemuObservation.efi").read_bytes()
    check(sha(FW) == FW_SHA256 and "QEMU_LADDER_ONLY".encode("utf-16le") in image and
          "QEMU_OBSERVATION_ONLY".encode("utf-16le") in image, "unexpected executable")
    va, code = executable(image)
    points = list(plan(folder))
    cmd = command(folder,debug=True)
    serial = folder/"serial.log"
    (folder/"args.json").write_text(json.dumps(cmd))
    with serial.open("xb") as log:
        proc = subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic()+80
        while "\nB28 DWELL_BEGIN\n" not in serial.read_text(errors="replace"):
            check(proc.poll() is None and time.monotonic() < deadline and serial.stat().st_size < 1<<24,
                  "pre-frame not reached")
            time.sleep(.025)
        pa = int(re.search(r"^B28 OBS ([0-9A-F]{16}) ",serial.read_text(errors="replace"),re.M)[1],16)
        with socket.socket(socket.AF_UNIX) as qsock, socket.socket(socket.AF_UNIX) as gsock:
            qsock.settimeout(10)
            qsock.connect(str(folder/"q"))
            q = QMP(qsock)
            blocks = q.call("query-block")
            check(blocks == [], "unexpected storage")
            (folder/"block.json").write_text(json.dumps(blocks))
            capture(q,folder,"pre",pa)
            a = record(folder,"pre")
            check(pa==a.alloc+39*4096 and 0x40000000<=a.alloc<=0x80000000-48*4096 and
                  0x40000000<=a.fb<=0x80000000-1920000 and 0x40000000<=a.image<=0x80000000-a.size
                  and va+len(code)<=a.size, "QEMU range")
            def dump(name,addr,length):
                q.call("pmemsave",val=addr,size=length,filename=str(folder/name))
            dump("loaded.text",a.image+va,len(code))
            check((folder/"loaded.text").read_bytes() == code, "loaded code")
            # B28_CONTEXT.Original follows the raw 16KiB descriptors at 0x2948.
            # Compare this independent backup to the pre-exit restoration later.
            dump("backup.bin",a.alloc+0x6948,96*96*4)
            gsock.connect(str(folder/"g"))
            g = RSP(gsock)
            gsock.settimeout(14)
            with (folder/"steps.jsonl").open("x") as steps:
                for site,rva in points:
                    g.until(a.image+rva)
                    row = dict(site=site,gdb=g.request("g"),hmp=q.call(
                        "human-monitor-command", **{"command-line":"info registers"}).split("FPCR=")[0])
                    regs = core(row)
                    if site=="map":
                        desc_pa, map_pa = regs[1:3]
                        check(a.alloc <= map_pa and map_pa+0x2820 == desc_pa,"map header range")
                        check(a.alloc <= desc_pa <= a.alloc+39*4096-16384,"map range")
                    if site=="mapped":
                        dump("mapped.bin",desc_pa,16384)
                    if site=="captured":
                        dump("map-head.bin",map_pa,32)
                    if site in ("exit","cyan.begin"):
                        dump(site+".bin",pa,280)
                    if site.endswith(".begin"):
                        count_addr = regs[2]
                        check(a.alloc+40*4096 <= count_addr <= a.alloc+48*4096-8, "count not on owned stack")
                    if site.endswith(".end"):
                        dump(site+".count",count_addr,8)
                    steps.write(json.dumps(row)+"\n")
                    steps.flush()
                    if site in ("retained","post","rejected"):
                        capture(q,folder,site,pa,stopped=True)
                    elif site in ("violet.end","exit","returned","cyan.end","restored","parked"):
                        dump(site+".bgrx",a.fb,1920000)
                        q.call("screendump",filename=str(folder/(site+".ppm")))
            q.call("quit")
            check(proc.wait(timeout=10)==0, "QEMU exit")
        check(image == (folder/"QemuObservation.efi").read_bytes(),"file drift")
        print(folder.parent.name,folder.name,len(points),"stops captured",flush=True)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)


def launch(root):
    check(root.parent==OUT and root.name.startswith("run-"),"expected private ArmVirt build")
    dirs=[root/name for name in CASES]
    check(all(d.resolve()==d and not (d/"serial.log").exists() for d in dirs),"expected fresh run")
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(observe,dirs))


if __name__=="__main__":
    root=Path(subprocess.check_output(["bash",HERE/"build.sh"],text=True).strip())
    print(root,flush=True)
    launch(root)
    from replay import verify_all
    verify_all(root,save=True)
