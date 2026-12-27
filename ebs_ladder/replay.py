"""Replay only a saved ArmVirt observation. No VM or device operation."""
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from runner import OUT, CASES, core, executable, plan
from verify import (check, sha, FW, FW_SHA256, MASK, command, record, screen, pair, check_frame,
                    frame, fnv, memory_map, terminal)

VIOLET = 0xb000ff
CYAN = 0x00ffff
PIXELS = [4*((252+y)*800+352+x) for y in range(96) for x in range(96)]
BORDER = [p for i,p in enumerate(PIXELS) if not (6 <= i//96 < 90 and 6 <= i%96 < 90)
          and not (i//96 < 6 and i%96 < 6)]


def paint(base, rgb, count=2124):
    expected = bytearray(base)
    for p in BORDER[:count]:
        expected[p:p+3] = rgb.to_bytes(3,"little")
    return expected


def tile_hash(bgrx):
    return fnv(b"".join(bgrx[i:i+3] for i in PIXELS))


def raster(folder, name, expected):
    check_frame(folder,name)
    check((folder/(name+".bgrx")).read_bytes()==expected, name+" unexpected write set")


def verify(folder):
    case = str(folder.relative_to(folder.parent.parent))
    pv, pc, bad = case=="partial-violet/0", case=="partial-cyan/0", case=="normal/1"
    check(case in CASES and sha(FW)==FW_SHA256 and
          json.loads((folder/"args.json").read_text())==command(folder,debug=True) and
          json.loads((folder/"block.json").read_text())==[], "guest profile")
    image = (folder/"QemuObservation.efi").read_bytes()
    check("QEMU_LADDER_ONLY".encode("utf-16le") in image and
          executable(image)[1]==(folder/"loaded.text").read_bytes(),"wrong executable")
    asm = subprocess.check_output(["llvm-objdump-22","-d",folder/"QemuObservation.efi"],text=True)
    check(re.findall(r"\s+(msr|at|smc|svc|hvc|dc|ic|tlbi|sys)\s+(\S+)",asm)==
          [("at","s1e1r,"),("at","s1e1w,"),("msr","PAR_EL1,")], "instruction audit")
    log = (folder/"serial.log").read_text(errors="replace")
    tags = re.findall(r"^B28 ([A-Z_]+)",log,re.M)
    exp = """BEGIN ARCH_OK COUNTER_OK IMAGE_OK ALLOC_OK GOP_OK FRAME REGION TILE BACKUP_OK
              BLT_WRITE_BEGIN BLT_WRITE_OK BLT_READ_OK RAW_OK OBS DWELL_BEGIN DWELL_OK STACK_BEGIN GATE""".split()
    if pv:
        exp += "INJECT_STOP STACK_RETURN_PRE_HOLD RESTORE_BEGIN RESTORE_OK FREE_OK HOLD".split()
    else:
        exp += "VIOLET_OK FINAL EBS_ATTEMPT_ONCE".split()
        if bad:
            exp += ["EBS_REFUSED"]
        elif pc:
            exp += "EBS_SUCCESS INJECT_STOP HOLD".split()
        else:
            exp += "EBS_SUCCESS CYAN_OK RETAINED POST_RETAIN_DWELL POST_CHANGE_BEGIN MARKER POST_MARKER_MEMORY_PASS".split()
    check(tags==exp,"phase order")
    a = record(folder,"pre")
    fb = frame(log)
    check((a.fb,a.fmt,a.pitch*4,a.width,a.height,32)==fb and
          (a.midr,a.mpidr,a.hz,a.el)==(0x411fd070,0x80000000,62500000,4) and
          a.state==1 and a.status==MASK and a.negative==int(bad) and a.tile>>28==1 and
          not any(a[22:28]) and not a.post_daif and a.sctlr&0x1005==0x1005, "pre profile")
    pa=a.alloc+39*4096
    check(f"B28 OBS {pa:016X} {a.tile:08X} {a.first_hash:016X}" in log.splitlines(),"binding")
    header = (folder/"Opd2511B22Pkg/Application/Mode.h").read_text()
    check(header==f"#define OPD_TILE_ID 0x{a.tile:08X}U\n#define BAD_KEY {int(bad)}\n", "build label")
    memory_map(folder,"pre",a)
    pre,raw = screen(folder,"pre",a,None)
    check(f"B28 RAW_OK {a.pre_rgb:016X}" in log.splitlines(),"green hash")
    backup=(folder/"backup.bin").read_bytes()
    check(len(backup)==96*96*4,"backup size")
    original=bytearray(raw)
    for i,p in enumerate(PIXELS):
        original[p:p+4]=backup[i*4:i*4+4]
    check(f"B28 BACKUP_OK {tile_hash(original):016X}" in log.splitlines(),"backup signature")
    rows=[json.loads(line) for line in (folder/"steps.jsonl").read_text().splitlines()]
    points=list(plan(folder))
    check(len(points)==len(rows),"incomplete capture")
    regs={}
    exited=False
    for row,(name,rva) in zip(rows,points):
        r=regs[name]=core(row)
        check(row["site"]==name and r[32]==a.image+rva,"wrong stop "+name)
        if name=="returned" and not bad:
            exited=True
        if name!="restored":
            check(a.alloc+40*4096 <= r[31] < a.alloc+48*4096 and not r[31]%16 and
                  r[33]&15==5, name+" stack")
            daif=r[33]&0x3c0
            check(daif&0xc0==0xc0 if exited else daif==a.pre_daif,name+" DAIF")
        if name in ("captured","retention","rechecked","rewrite","rewritten"):
            check(r[0]&255==1,name+" rejected")
        if name.endswith(".begin"):
            check(r[0]==a.alloc and r[1]==int(name.startswith("cyan")) and
                  a.alloc+40*4096<=r[2]<=a.alloc+48*4096-8,name+" parameters")
    descriptors=(folder/"mapped.bin").read_bytes()
    check(len(descriptors)==16384 and regs["mapped"][0]==0 and regs["map"][8]==16384 and
          regs["map"][1]==a.alloc+0x2948,"GetMemoryMap")
    key,n,stride,version = struct.unpack("<3QI4x",(folder/"map-head.bin").read_bytes())
    check(version==1 and 0<n<=256 and 40<=stride<=64 and not stride%8 and
          n*stride<=len(descriptors) and regs["map"][2]+0x2820==regs["map"][1],"final map layout")
    fingerprint=fnv(b"".join(descriptors[i:i+4]+descriptors[i+8:i+40] for i in range(0,n*stride,stride)))
    check(fingerprint and f"B28 GATE FF {n:04X} {fingerprint:016X}" in log.splitlines(),"final map signature")
    def border(name,base,color,partial):
        count=17 if partial else 2124
        check(regs[name+".end"][0]&255==int(not partial) and
              (folder/(name+".end.count")).read_bytes()==count.to_bytes(8,"little"),name+" readback")
        expected=paint(base,color,count)
        raster(folder,name+".end",expected)
        return expected
    violet=border("violet",raw,VIOLET,pv)
    report=dict(case=case,pre=pre,physical_handoff="HOLD",xnu_entered=False,
                violet_stores=17 if pv else 2124,cyan_stores=0,exit_result=None)
    if pv:
        raster(folder,"restored",original)
        check(f"B28 RESTORE_OK {tile_hash(original):016X}" in log.splitlines() and
              "B28 HOLD PRE_EBS_GATE" in log.splitlines(),"pre-exit restoration")
        report["outcome"]="PRE_EXIT_RESTORED"
    else:
        e=record(folder,"exit")
        check(e.state==0 and e.status==MASK and not e.post_daif and
              e.first_hash==a.first_hash and e.alloc==a.alloc and e.tile==a.tile and
              regs["exit"][1]==e.used and e.key^e.used==(MASK if bad else 0) and
              regs["returned"][0]==(0x8000000000000002 if bad else 0),"EBS ABI")
        check(e==a._replace(state=0,final=regs["map"][1],n=n,step=stride,final_hash=fingerprint,
                            key=key,used=regs["exit"][1],sp=regs["exit"][31]-a.alloc) and
              f"B28 FINAL {e.sp:016X} {tile_hash(violet):016X}" in log.splitlines(),"violet gate")
        report["exit_result"]=hex(regs["returned"][0])
        raster(folder,"exit",violet)
        raster(folder,"returned",violet)
        if bad:
            raster(folder,"rejected",violet)
            report["outcome"]="WRONG_KEY_VIOLET"
        else:
            c=record(folder,"cyan.begin")
            check(c.status==0 and c.post_daif==regs["cyan.begin"][33]&0x3c0 and
                  c.post_daif&0xc0==0xc0 and c.tick>e.tick and
                  c==e._replace(status=0,tick=c.tick,post_daif=c.post_daif),"cyan gate")
            cyan=border("cyan",violet,CYAN,pc)
            report["cyan_stores"]=17 if pc else 2124
            if pc:
                raster(folder,"parked",cyan)
                check("B28 HOLD CYAN" in log.splitlines(),"post-exit park")
                report["outcome"]="POST_EXIT_STOPPED"
            else:
                raster(folder,"retained",cyan)
                check(f"B28 RETAINED {tile_hash(cyan):016X}" in log.splitlines(),"cyan signature")
                t=record(folder,"retained")
                memory_map(folder,"retained",t)
                check(t==c._replace(state=3),"retention state")
                report["outcome"]="ORANGE_READBACK"
        if not pc:
            end="rejected" if bad else "post"
            b=record(folder,end)
            terminal(folder,end,b,pa,image)
            memory_map(folder,end,b)
            check((folder/(end+".map")).read_bytes()==descriptors[:e.n*e.step],"descriptor drift")
            if bad:
                check(b.tick>e.tick and b==e._replace(state=4,status=regs["returned"][0],tick=b.tick),
                      "failure drift")
            else:
                check(b==c._replace(state=2,tick=b.tick,stores=9216,post_rgb=b.post_rgb) and
                      b.tick-t.tick>=a.hz and f"B28 MARKER 2400 {b.post_rgb:016X}" in log.splitlines(),
                      "orange signature or dwell")
                post,_=screen(folder,"post",b,raw)
                pair(pre,post,a.tile)
                report.update(post=post,cyan_to_final_ticks=b.tick-t.tick)
    report["files"]={p.name:sha(p) for p in folder.iterdir() if p.is_file() and p.name!="result.json"}
    return report


def verify_all(root,save=False):
    check(root.parent==OUT and root.name.startswith("run-"),"wrong workspace")
    for case in CASES:
        folder=root/case
        result=verify(folder)
        if save:
            with (folder/"result.json").open("x") as out:
                json.dump(result,out,indent=2)
        else:
            check(result==json.loads((folder/"result.json").read_text()),"evidence drift")
        print(case,result["outcome"],result["exit_result"],flush=True)


if __name__=="__main__":
    verify_all(Path(sys.argv[1]).resolve())
