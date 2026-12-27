"""Read-only QEMU checkpoints for the existing diskless observation pair.

    python3 -B observation/trace.py ../m1-work/observation/run-XXXXXXXX
    python3 -B observation/trace.py --replay ../m1-work/observation/trace-XXXXXXXX
    python3 -B observation/trace.py --locate ../m1-work/observation/trace-XXXXXXXX/0 --through EBS.call

The last command reads a prefix, not a simulated failure. Use --locate alone on
an interrupted capture. Missing return data cannot establish EBS success or failure.

Only TCG hardware breakpoints on a local guest. No writes to guest RAM or registers.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import sys
import tempfile

from checkpoints import executable, sites
from run import capture, run
from stage import OUT
from verify import RSP, check, check_frame, record, replay, sha, verify

# Include the first RGB change as well as a full green screen on both sides
# of the real EBS call. QMP framebuffer reads are independent of screendump.
FRAMES = {"EBS.call":"exit-in", "EBS.return":"exit-out", "store.0":"green",
          "readback.6":"changing", "after-write.SnapshotReady.call":"written"}


def core(row):
    raw = bytes.fromhex(row["gdb"])
    regs = struct.unpack("<33QI", raw)
    hmp = dict(re.findall(r"\b(PC|X\d\d|SP|PSTATE)=([a-fA-F0-9]+)",row["hmp"]))
    names = ["X%02d"%i for i in range(31)] + ["SP","PC","PSTATE"]
    check(tuple(int(hmp[k],16) for k in names) == regs, row["site"]+" CPU mismatch")
    return regs


def validate_site(a,row,name,pc,rule,exited,post_mask,final_hash,b=None,after=None):
    regs = core(row)
    x0,x1 = regs[:2]
    sp,actual,pstate = regs[31:]
    daif = pstate & 0x3c0
    if not exited or a.negative:
        check(daif == a.pre_daif,name+" pre DAIF")
    else:
        check(daif & 0xc0 == 0xc0 and daif == post_mask,name+" post DAIF")
    check(row["site"] == name and actual == a.image+pc, name+" PC")
    check(a.alloc+40*4096 <= sp < a.alloc+48*4096 and not sp%16 and
          pstate & 0x3cf == daif | 5, name+" EL, DAIF or stack")
    if rule == "ctx":
        check(x0 == a.alloc,name+" context")
    elif rule == "bool":
        check(x0 & 255 == 1,name+" refused")
    elif rule == "map":
        check(regs[8] == 16384 and 0x40000000 <= regs[9] < 0x80000000 and
              a.alloc <= x1 <= a.alloc+39*4096-16384 and (b is None or b.final == x1),
              name+" descriptor buffer")
    elif rule == "map_status":
        check(x0 == 0, name+" EFI_STATUS")
    elif rule == "hash":
        check(x0 != 0 and x0 == final_hash,name+" descriptor hash")
    elif rule == "mask":
        check(regs[8]&0xc0 == 0 and daif&0xc0 == 0xc0,name+" IRQ or FIQ")
    elif rule == "sp":
        check(regs[20] == sp,name+" SP sample")
    elif rule == "key":
        check((b is None or x1 == b.used) and regs[20] == a.alloc+39*4096 and
              0x40000000 <= regs[8] < 0x80000000,name+" map key")
    elif rule == "status":
        check(x0 == (0x8000000000000002 if a.negative else 0) and (b is None or x0 == b.status),name+" EFI_STATUS")
    elif rule in ("pixel","readback"):
        off = 4*int(name.split(".")[1])
        dest = 4*(252*800+352)+off
        check(regs[23]+regs[25] == a.fb+dest and
              (after is None or regs[8] == int.from_bytes(after[dest:dest+4],"little")), name+" pixel store")
        if rule == "readback":
            check(regs[9] == regs[8], name+" pixel mismatch")
    return regs


def locate(folder, through=None):
    """Only report a verified prefix. A next unobserved site is not evidence of failure."""
    a = record(folder,"pre")
    _,text = executable((folder/"QemuObservation.efi").read_bytes())
    check((folder/"before.text").read_bytes() == text, "text drift")
    plan = list(sites(folder))
    rows = [json.loads(line) for line in (folder/"steps.jsonl").read_text().splitlines()]
    if through:
        end = [name for name,_,_ in plan].index(through)+1
        check(end <= len(rows), "requested checkpoint not present")
        rows = rows[:end]
    check(len(rows) <= len(plan), "extra checkpoints")
    status, mask, fingerprint, last = None, None, None, "pre"
    for row, (name,pc,rule) in zip(rows, plan):
        regs = core(row)
        if name == "final.OpdMapHash.return":
            fingerprint = regs[0]
        if name == "EBS.return":
            status,mask = regs[0],regs[33]&0x3c0
        validate_site(a,row,name,pc,rule,status is not None,mask,fingerprint)
        last = name
    return dict(last=last,next=plan[len(rows)][0] if len(rows)<len(plan) else None,
                ebs_return=None if status is None else hex(status),physical_handoff="HOLD")


def trace(q, folder, pa):
    a = record(folder, "pre")
    va, text = executable((folder/"QemuObservation.efi").read_bytes())
    check(0x40000000 <= a.image < a.image+a.size <= 0x80000000 and
          va+len(text) <= a.size and 0x40000000 <= a.fb <= 0x80000000-1920000, "guest ranges")

    def dump(addr, size, name):
        q.call("pmemsave",val=addr,size=size,filename=str(folder/name))

    with socket.socket(socket.AF_UNIX) as sock, (folder/"steps.jsonl").open("x") as out:
        sock.connect(str(folder/"g"))
        g = RSP(sock)
        sock.settimeout(16)
        dump(a.image+va,len(text),"before.text")
        check((folder/"before.text").read_bytes() == text, "guest .text differs")
        for site, rva, rule in sites(folder):
            try:
                g.until(a.image+rva)
                row = dict(site=site,gdb=g.request("g"),hmp=q.call(
                    "human-monitor-command", **{"command-line":"info registers"}).split("FPCR=")[0])
                out.write(json.dumps(row)+"\n")
                out.flush()
                regs = core(row)
                if site == "GetMemoryMap.call":
                    map_pa = regs[1]
                    check(a.alloc <= map_pa <= a.alloc+39*4096-16384, "map not owned")
                if site == "GetMemoryMap.return":
                    dump(map_pa,16384,"returned.map")
                if site in FRAMES:
                    name = FRAMES[site]
                    dump(a.fb,1920000,name+".bgrx")
                    q.call("screendump",filename=str(folder/(name+".ppm")))
                if site in ("post","rejected","retained"):
                    capture(q,folder,site,pa,stopped=True)
            except Exception as exc:
                raise ValueError("checkpoint "+site+": "+str(exc)) from exc
        dump(a.image+va,len(text),"after.text")


def assess(folder):
    check(verify(folder,debug=True) == json.loads((folder/"result.json").read_bytes()), "observation drift")
    a = record(folder,"pre")
    negative = folder.name == "1"
    b = record(folder,"rejected" if negative else "post")
    _, text = executable((folder/"QemuObservation.efi").read_bytes())
    check(text == (folder/"before.text").read_bytes() == (folder/"after.text").read_bytes(), "text drift")
    rows = [json.loads(line) for line in (folder/"steps.jsonl").read_text().splitlines()]
    plan = list(sites(folder))
    check(len(rows) == len(plan), "partial trace")
    before = (folder/"pre.bgrx").read_bytes()
    after = (folder/("rejected.bgrx" if negative else "post.bgrx")).read_bytes()
    raw = (folder/"returned.map").read_bytes()
    terminal = "rejected" if negative else "post"
    check(len(raw)==16384 and raw[:b.n*b.step]==(folder/(terminal+".map")).read_bytes(),
          "returned map drift")
    start = 4*(252*800+352)
    frames = {}
    exited = False
    for row, (name,pc,rule) in zip(rows,plan):
        if name == "EBS.return":
            exited = True
        regs = validate_site(a,row,name,pc,rule,exited,b.post_daif,b.final_hash,b,after)
        daif = regs[33]&0x3c0
        if name in FRAMES:
            frame = FRAMES[name]
            check_frame(folder,frame)
            data = (folder/(frame+".bgrx")).read_bytes()
            expected = before
            if frame == "changing":
                end = start+7*4
                expected = before[:start]+after[start:end]+before[end:]
                check(expected != before and expected != after, "expected partial write")
            elif frame == "written":
                expected = after
            check(data == expected, name+" display")
            frames[frame] = sha(folder/(frame+".bgrx"))
    return dict(checkpoints=len(rows),efi_sha256=sha(folder/"QemuObservation.efi"),tile_id=a.tile,
                status=hex(b.status),before_daif=hex(a.pre_daif),after_daif=hex(daif),
                frames=frames,link_map=sha(folder/"link.map"),returned_map=sha(folder/"returned.map"),
                trace=sha(folder/"steps.jsonl"),physical_handoff="HOLD")


def execute(src, dst):
    dst.mkdir()
    header = Path("Opd2511B22Pkg/Application/Mode.h")
    (dst/header).parent.mkdir(parents=True)
    for name in (header,Path("QemuObservation.efi")):
        shutil.copyfile(src/name,dst/name)
    source = json.loads((src/"result.json").read_text())
    check(sha(dst/"QemuObservation.efi") == source["files"]["QemuObservation.efi"], "copy drift")
    linker, = src.glob("workspace/Build/**/OUTPUT/QemuObservation.map")
    shutil.copyfile(linker,dst/"link.map")
    plan = list(sites(dst))
    check(plan[0][0] == "worker" and plan[-1][0] == ("post" if dst.name == "0" else "rejected"),
          "missing trace sites")
    run(dst,tracer=trace)
    result = assess(dst)
    (dst/"trace.json").write_text(json.dumps(result,indent=2)+"\n")
    print(dst.name,result["checkpoints"],"checkpoints",result["status"],flush=True)


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder",type=Path)
    group=cli.add_mutually_exclusive_group()
    group.add_argument("--replay", action="store_true")
    group.add_argument("--locate", action="store_true")
    cli.add_argument("--through", help="inspect only this recorded prefix with --locate")
    arg=cli.parse_args()
    src=arg.folder.resolve()
    if arg.locate:
        check(src.parent.parent == OUT and src.name in ("0","1"), "expected a trace mode directory")
        print(json.dumps(locate(src, arg.through),indent=2))
        sys.exit(0)
    check(not arg.through, "--through requires --locate")
    check(src.parent == OUT,"expected local observation directory")
    if arg.replay:
        for mode in ("0","1"):
            dst = src/mode
            result = assess(dst)
            check(result == json.loads((dst/"trace.json").read_bytes()), "trace drift")
            print(mode,result["checkpoints"],"checkpoints verified",result["status"])
    else:
        check(src.name.startswith("run-"),"expected saved QEMU pair")
        replay(src)
        root = Path(tempfile.mkdtemp(dir=OUT,prefix="trace-"))
        print(root, flush=True)
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda m:execute(src/m,root/m),("0","1")))
