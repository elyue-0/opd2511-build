"""Diskless ArmVirt only. Distinguish native EBS return from OS exception masking.

python3 -B offline/return_sample/check.py
python3 -B offline/return_sample/check.py --replay <printed-run-directory>
"""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT.parent/"m1-work/return-sample"
sys.path.insert(0,str(ROOT/"ebs_ladder"))
import prepare
import runner
import replay
from verify import check, record, sha

OLD = "  R->Status=C->Bs->ExitBootServices(C->Image,R->UsedKey);"
SAMPLE = r"""  EFI_STATUS Status=C->Bs->ExitBootServices(C->Image,R->UsedKey);
  UINT64 Raw;
  REG(Raw,DAIF);
  if(Status==EFI_SUCCESS){
   __asm__ __volatile__("msr DAIFSet, #15\nisb":::"memory");
  }
  R->Status=Status;
  R->ReturnDaif=Raw;"""


def build(root):
    script=(ROOT/"ebs_ladder/build.sh").read_text()
    env=script[script.index("export EDK2="):script.index("export TMPDIR=")]
    body=script[script.index("    export WORKSPACE="):].removesuffix("done\n")
    with patch.object(prepare,"OUT",OUT):
        for key in ("0","1"):
            f=root/"normal"/key
            prepare.prepare(f)
            app=f/"Opd2511B22Pkg/Application"
            check(not list(app.glob("Board.*")),"unexpected target")
            prepare.patch(app/"Common.c",OLD,SAMPLE)
            # The original 280-byte record remains intact at its original address.
            prepare.patch(app/"Observation.h","PreDaif,PostDaif;","PreDaif,PostDaif,ReturnDaif;")
            prepare.patch(app/"Observation.h","sizeof(OBS)==35*8","sizeof(OBS)==36*8")
            subprocess.run(["bash","-euc",'ws="$1"; r="$2"; umask 077\n'+env+body,"build",ROOT.parent,f],
                           check=True,env=dict(os.environ,TMPDIR=str(root)))


def plan(f):
    """Require the actual PE return path, including the exact failure branch."""
    sym={k:int(v,16) for v,k in re.findall(r"^([0-9a-f]+) +\w+ +0 +(\w+)$",
                                            (f/"link.map").read_text(),re.M)}
    asm=subprocess.check_output(["llvm-objdump-22","-d","--no-show-raw-insn",f/"QemuObservation.efi"],text=True)
    ins={int(v,16):" ".join(s.split()).split(" //")[0]
         for v,s in re.findall(r"^ +([0-9a-f]+):\s+(.+)$",asm,re.M)}
    def find(lo,hi,op):
        return [p for p,s in ins.items() if sym[lo]<=p<sym[hi] and s==op]
    def call(name):
        op,={s for s in ins.values() if s.startswith(f"bl {sym[name]:#x} ")}
        return find("Worker","ScreenImage",op)
    enter,=call("Capture")
    first,second=call("LadderMark")
    getmap,=find("Capture","Object","blr x9")
    ebs,=find("Worker","Post","blr x8")
    check(ins[getmap-32]=="ldr x9, [x0, #0x38]" and
          [ins[ebs+i] for i in range(-8,32,4)]==[
          "ldr x8, [x8, #0xe8]","ldr x1, [x20, #0xd8]","blr x8","mrs x8, DAIF",
          ins[ebs+8],"msr DAIFSet, #0xf","isb","str x0, [x20, #0xe0]",
          "mov x0, x20","str x8, [x20, #0x118]"] and
          ins[ebs+8].startswith(f"cbnz x0, {ebs+20:#x} <"),"EBS first instruction, branch or stores")
    check([s for s in ins.values() if s.split()[0] in
           ("msr","at","smc","svc","hvc","dc","ic","tlbi","sys")]==
           ["at s1e1r, x19","at s1e1w, x19","msr PAR_EL1, x9","msr DAIFSet, #0xf"],
          "unexpected privileged instruction")
    runner.check_dispatch(ins,getmap,enter,ebs)
    reject,=find("Worker","Post","wfe")
    stop,=find("Post","ScreenImage","wfe")
    first_gate,again,rewrite,written=call("SnapshotReady")
    check(enter<first<ebs<reject<first_gate<second<again<rewrite<written<stop,"gate order")
    sites={"capture":enter,"map":getmap,"mapped":getmap+4,"captured":enter+4,
           "violet.begin":first,"violet.end":first+4,"exit":ebs,"returned":ebs+4,"raw":ebs+8}
    bad=f.name=="1"
    if not bad:
        sites.update(os_entry=ebs+12,barrier=ebs+16)
    sites.update(status=ebs+20,stored=ebs+32)
    if bad:
        sites.update(rejected=reject)
    else:
        dwell,=[p for p,s in ins.items() if second<p<again and re.fullmatch(r"mrs x[0-9]+, CNTFRQ_EL0",s)]
        sites.update({"retention":first_gate+4,"cyan.begin":second,"cyan.end":second+4,
                      "retained":dwell,"rechecked":again+4,"rewrite":rewrite+4,"rewritten":written+4,"post":stop})
    # TCG hardware breakpoints catch any wrong dispatch after EBS. An unexpected
    # stop fails RSP.until even if the code would later reach the expected PC.
    forbidden=[ebs,second,sym["Post"],ebs+12,ebs+16,sym["LadderMark"]] if bad else [ebs,reject]
    return sites,forbidden


def observe(f):
    sites,forbidden=plan(f)
    class Probe(runner.RSP):
        def until(self, pc):
            super().until(pc)
            a=record(f,"pre")
            if pc==a.image+sites["returned"]:
                commands=[]
                for offset in forbidden:
                    cmd=f"Z1,{a.image+offset:x},4"
                    check(self.request(cmd)=="OK","hardware sentinel")
                    commands.append(cmd)
                (f/"sentinels.json").write_text(json.dumps(commands))
            if pc==a.image+sites["stored"]:
                # Original witness, plus the single appended raw return sample.
                (f/"stored.bin").write_bytes(self.memory(a.alloc+39*4096,288))
    with patch.object(runner,"plan",return_value=list(sites.items())),patch.object(runner,"RSP",Probe):
        runner.observe(f)


def verify_one(f):
    sites,forbidden=plan(f)
    bad=f.name=="1"
    def read(name):
        return (f/name).read_bytes()
    image=read("QemuObservation.efi")
    check(sha(replay.FW)==replay.FW_SHA256 and json.loads(read("block.json"))==[] and
          json.loads(read("args.json"))==replay.command(f,debug=True) and
          runner.executable(image)[1]==read("loaded.text") and
          "QEMU_LADDER_ONLY".encode("utf-16le") in image,"ArmVirt profile")
    end="rejected" if bad else "post"
    a,e,b=[record(f,k) for k in ("pre","exit",end)]
    pa=a.alloc+39*4096
    log=read("serial.log").decode(errors="replace")
    tags="""BEGIN ARCH_OK COUNTER_OK IMAGE_OK ALLOC_OK GOP_OK FRAME REGION TILE BACKUP_OK
        BLT_WRITE_BEGIN BLT_WRITE_OK BLT_READ_OK RAW_OK OBS DWELL_BEGIN DWELL_OK STACK_BEGIN
        GATE VIOLET_OK FINAL EBS_ATTEMPT_ONCE""".split()
    tags+=["EBS_REFUSED"] if bad else """EBS_SUCCESS CYAN_OK RETAINED POST_RETAIN_DWELL
        POST_CHANGE_BEGIN MARKER POST_MARKER_MEMORY_PASS""".split()
    check(re.findall(r"^B28 ([A-Z_]+)",log,re.M)==tags and
          f"B28 OBS {pa:016X} {a.tile:08X} {a.first_hash:016X}" in log.splitlines(),"serial order")
    check((a.fb,a.fmt,4*a.pitch,a.width,a.height,32)==replay.frame(log) and
          (a.midr,a.mpidr,a.hz,a.el)==(0x411fd070,0x80000000,62500000,4) and
          a.state==1 and a.negative==int(bad) and a.tile>>28==1 and a.status==replay.MASK and
          not any(a[22:28]) and not (a.post_daif or a.sp or a.stores or a.post_rgb) and
          a.sctlr&0x1005==0x1005,"first sample")
    check(read("Opd2511B22Pkg/Application/Mode.h").decode()==
          f"#define OPD_TILE_ID 0x{a.tile:08X}U\n#define BAD_KEY {int(bad)}\n","build label")
    check(json.loads(read("sentinels.json"))==[f"Z1,{a.image+p:x},4" for p in forbidden],"sentinels")
    rows=[json.loads(row) for row in read("steps.jsonl").splitlines()]
    check([r["site"] for r in rows]==list(sites),"missing or reordered stops")
    regs={row["site"]:runner.core(row) for row in rows}
    raw=regs["returned"][33]&0x3c0
    status=regs["returned"][0]
    check(status==(0x8000000000000002 if bad else 0) and
          (raw==a.pre_daif if bad else raw&0xc0==0xc0),"native EBS return")
    want=a.pre_daif
    for site,pc in sites.items():
        r=regs[site]
        if site=="returned":
            want=raw
        if site=="barrier":
            want=0x3c0
        check(r[32]==a.image+pc and a.alloc+40*4096<=r[31]<a.alloc+48*4096 and
              not r[31]%16 and r[33]&0x3cf==want|5,"PC/stack/EL/DAIF "+site)
        if site in ("raw","os_entry","barrier","status"):
            check(r[0]==status and r[8]==raw,"status or raw clobbered "+site)
        if site in ("captured","retention","rechecked","rewrite","rewritten"):
            check(r[0]&255==1,site+" gate")
    desc=read("mapped.bin")
    key,n,stride,v=struct.unpack("<3QI4x",read("map-head.bin"))
    check(regs["map"][8]==16384 and len(desc)==16384 and regs["mapped"][0]==0 and
          regs["map"][1:3]==(a.alloc+0x2948,a.alloc+0x128) and v==1 and
          0<n<=256 and 40<=stride<=64 and not stride%8,"final map")
    digest=replay.fnv(b"".join(desc[i:i+4]+desc[i+8:i+40] for i in range(0,n*stride,stride)))
    check(digest and f"B28 GATE FF {n:04X} {digest:016X}" in log.splitlines() and
          e==a._replace(state=0,final=regs["map"][1],n=n,step=stride,final_hash=digest,
                        key=key,used=regs["exit"][1],sp=regs["exit"][31]-a.alloc) and
          e.used^e.key==(replay.MASK if bad else 0),"map binding")
    check(regs["stored"][0]==pa and regs["stored"][8]==raw and
          struct.unpack("<36Q",read("stored.bin"))==(*e._replace(status=status),raw),
          "RAM return record")
    replay.memory_map(f,"pre",a)
    replay.memory_map(f,end,b)
    replay.terminal(f,end,b,pa,image)
    check(read(end+".map")==desc[:n*stride] and regs[end][7]==(raw if bad else 0x3c0),
          "terminal map or DAIF")
    pre,green=replay.screen(f,"pre",a,None)
    backup=read("backup.bin")
    check(len(backup)==96*96*4,"backup size")
    original=bytearray(green)
    for i,p in enumerate(replay.PIXELS):
        original[p:p+4]=backup[i*4:i*4+4]
    check(f"B28 BACKUP_OK {replay.tile_hash(original):016X}" in log.splitlines() and
          f"B28 RAW_OK {a.pre_rgb:016X}" in log.splitlines(),"backup and green signature")

    def border(name,colour):
        x,y=regs[name+".begin"],regs[name+".end"]
        check(x[:2]==(a.alloc,int(name=="cyan")) and a.alloc+40*4096<=x[2]<=a.alloc+48*4096-8 and
              y[0]&255==1 and read(name+".end.count")==struct.pack("<Q",2124),name+" readback")
        expected=replay.paint(green,colour)
        replay.raster(f,name+".end",expected)
        return expected
    violet=border("violet",replay.VIOLET)
    for k in ("exit","returned"):
        replay.raster(f,k,violet)
    check(f"B28 FINAL {e.sp:016X} {replay.tile_hash(violet):016X}" in log.splitlines(),"violet hash")
    if bad:
        replay.raster(f,end,violet)
        check(b.tick>e.tick and b==e._replace(state=4,status=status,tick=b.tick),"refused state")
    else:
        cyan=border("cyan",replay.CYAN)
        replay.raster(f,"retained",cyan)
        c,t=record(f,"cyan.begin"),record(f,"retained")
        replay.memory_map(f,"retained",t)
        check(c.tick>e.tick and c==e._replace(status=0,tick=c.tick,post_daif=0x3c0) and
              t==c._replace(state=3) and b==c._replace(state=2,tick=b.tick,stores=9216,post_rgb=b.post_rgb)
              and b.tick-t.tick>=a.hz and f"B28 RETAINED {replay.tile_hash(cyan):016X}" in log.splitlines()
              and f"B28 MARKER 2400 {b.post_rgb:016X}" in log.splitlines(),"post checks")
        post,_=replay.screen(f,"post",b,green)
        replay.pair(pre,post,a.tile)
    return dict(stops=len(sites),before=hex(a.pre_daif),efi_status=hex(status),firmware_daif=hex(raw),
                os_masked_daif=None if bad else hex(regs["status"][33]&0x3c0),terminal=hex(regs[end][7]),
                violet=2124,cyan=0 if bad else 2124,orange=b.stores,
                outcome="WFE_REFUSED_VIOLET" if bad else "WFE_ORANGE_READBACK")


def verify(root):
    pair=[root/"normal"/k for k in ("0","1")]
    def sources(f):
        pkg=f/"Opd2511B22Pkg"
        app=pkg/"Application"
        check(not list(app.glob("Board.*")) and (app/"Common.c").read_text().count(SAMPLE)==1 and
              (app/"FrameStep.inc").read_bytes()==(ROOT/"ebs_ladder/FrameStep.inc").read_bytes(),
              "unexpected source")
        return {str(p.relative_to(pkg)):sha(p) for p in pkg.rglob("*") if p.is_file() and p.name!="Mode.h"}
    check(sources(pair[0])==sources(pair[1]),"pair differs outside label/key mode")
    cases={f.name:verify_one(f) for f in pair}
    return dict(scope="ArmVirt only, no XNU",cases=cases,
                evidence={str(p.relative_to(root)):sha(p) for f in pair
                          for p in [*f.iterdir(),*(f/"Opd2511B22Pkg").rglob("*")] if p.is_file()})


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--replay",type=Path)
    args=ap.parse_args()
    if args.replay:
        root=args.replay.resolve()
        check(root.parent==OUT and root.name.startswith("run-"),"unexpected pair directory")
        report=verify(root)
        check(report==json.loads((root/"result.json").read_text()),"record drift")
    else:
        OUT.mkdir(parents=True,exist_ok=True)
        root=Path(tempfile.mkdtemp(dir=OUT,prefix="run-"))
        print(root,flush=True)
        build(root)
        for key in ("0","1"):
            observe(root/"normal"/key)
        report=verify(root)
        with (root/"result.json").open("x") as output:
            json.dump(report,output,indent=2)
    print(json.dumps(report["cases"],indent=2))

