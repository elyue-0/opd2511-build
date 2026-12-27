"""Isolated ArmVirt SnapshotReady input fixture, no debugger writes to registers or guest RAM.

Run with python3 -B offline/daif_contract/check.py, or supply --replay RUN.
The synthetic guard argument is not a measurement or a board prediction.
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
OUT = ROOT.parent/"m1-work/daif-contract"
sys.path.insert(0, str(ROOT/"ebs_ladder"))
import prepare
import runner
import replay
from verify import check, record, sha

# Only the value consumed by SnapshotReady's predicate differs. Volatile
# forces a real load. The empty asm keeps the sampled argument observable.
HELPER = """#if B22_BOARD
#error "guard input fixture is ArmVirt-only"
#endif
STATIC UINT64 __attribute__((noinline)) TestGuardInput(UINT64 Actual){
 volatile UINT64 Sample=0x300ULL;
 __asm__ __volatile__(""::"r"(Actual));
 return Sample;
}
"""


def inject(code):
    a, b = "STATIC BOOLEAN SnapshotReady(", "(A.Daif&0xc0ULL)==0xc0ULL"
    check(code.count(a)==1 and code.count(b)==1, "SnapshotReady shape")
    return code.replace(a,HELPER+a).replace(b,b.replace("A.Daif","TestGuardInput(A.Daif)"))


def folders(root):
    return [root/k/"normal/0" for k in ("run-control", "run-guard")]


def build(root):
    # Reuse the existing QEMU-only staging and EDK2 build recipe, restricted
    # to two good-key runs and with all outputs under this fresh directory.
    prepare.OUT = root
    control, sample = folders(root)
    for f in (control, sample):
        prepare.prepare(f)
        app = f/"Opd2511B22Pkg/Application"
        check(not list(app.glob("Board.*")), "unexpected target")
    p = sample/"Opd2511B22Pkg/Application/Common.c"
    p.write_text(inject(p.read_text()))
    script = (ROOT/"ebs_ladder/build.sh").read_text()
    begin, end = script.index("export EDK2="), script.index("export TMPDIR=")
    body = script[script.index('    export WORKSPACE='):].removesuffix("done\n")
    for f in (control,sample):
        subprocess.run(["bash", "-euc", 'ws="$1"; r="$2"; umask 077\n'+script[begin:end]+body,
                        "build",ROOT.parent,f], check=True,env=dict(os.environ,TMPDIR=str(root)))


def sources(root):
    control, sample = folders(root)
    def source(f):
        d = f/"Opd2511B22Pkg"
        return {p.relative_to(d).as_posix(): p.read_text() for p in d.rglob("*") if p.is_file()}
    a, b = map(source,(control,sample))
    a["Application/Common.c"] = inject(a["Application/Common.c"])
    for src in (a,b):
        check(re.fullmatch(r"#define OPD_TILE_ID 0x1[0-9A-F]{7}U\n#define BAD_KEY 0\n",
              src.pop("Application/Mode.h")), "normal QEMU label")
    check(a==b and a["Application/FrameStep.inc"]==(ROOT/"ebs_ladder/FrameStep.inc").read_text(),
          "pair source difference")


def fresh():
    OUT.mkdir(parents=True,exist_ok=True)
    root = Path(tempfile.mkdtemp(dir=OUT,prefix="run-"))
    print(root,flush=True)
    build(root)
    sources(root)
    return root


def fixture(f):
    points = dict(runner.plan(f))
    asm = subprocess.check_output(["llvm-objdump-22", "-d", "--no-show-raw-insn", f/"QemuObservation.efi"],
                                  text=True)
    ins = {int(v,16):" ".join(op.split()).split(" //")[0]
           for v,op in re.findall(r"^ +([0-9a-f]+):\s+(.+)$",asm,re.M)}
    sym = {k:int(v,16) for v,k in re.findall(r"^([0-9a-f]+) +\w+ +0 +(\w+)$",
                                             (f/"link.map").read_text(),re.M)}
    def jump(p):
        return int(re.search(r"0x([a-f0-9]+) <",ins[p])[1],16)
    entry = sym["TestGuardInput"]
    hook, = [p for p,s in ins.items() if s.startswith("bl ") and jump(p)==entry]
    check([ins[entry+4*i] for i in range(6)] == ["sub sp, sp, #0x10","mov w8, #0x300",
          "str x8, [sp, #0x8]", "ldr x0, [sp, #0x8]", "add sp, sp, #0x10", "ret"], "fixture body")
    check([ins[hook+i] for i in (-4,4,8)]==["ldr x0, [sp, #0x48]","mvn w8, w0","tst x8, #0xc0"]
          and ins[hook+12].startswith("b.ne ") and ins[jump(hook+12)]=="mov w0, wzr",
          "fixture consumption")
    check([s.split()[0:2] for s in ins.values() if s.split()[0] in
           ("msr","at","smc","svc","hvc","dc","ic","tlbi","sys")] ==
           [["at","s1e1r,"],["at","s1e1w,"],["msr","PAR_EL1,"]], "register audit")
    stop = sym["Stop"]
    check(ins[stop]=="wfe" and jump(stop+4)==stop and ins[stop+4].startswith("b "), "terminal")
    stores = [p for p,s in ins.items() if s.startswith("str w") and ins[p+4]=="dsb sy"]
    check(len(stores)==2 and sym["Post"]<stores[0]<sym["ScreenImage"] and
          sym["LadderMark"]<stores[1]<sym["LadderSource"], "frame stores")
    armed = stores+[sym["LadderMark"],sym["RawMatches"]]
    schedule = {}
    for k,p in points.items():
        schedule[k] = p
        if k=="returned":
            break
    schedule.update(measured=entry, fixture=hook+4, rejected_if=jump(hook+12),
                    retention=points["retention"], hold=sym["PostHold"], parked=stop)
    return schedule,armed


def observe(root):
    control, f = folders(root)
    runner.observe(control)
    schedule, armed = fixture(f)
    class Probe(runner.RSP):
        def until(self, pc):
            super().until(pc)
            a = record(f,"pre")
            # Hardware breakpoints are active from the EBS return to Stop.
            # An unexpected stop at either write or function fails RSP.until.
            if pc==a.image+schedule["returned"]:
                with (f/"armed.json").open("x") as log:
                    cmds = []
                    for rva in armed:
                        cmd = f"Z1,{a.image+rva:x},4"
                        reply = self.request(cmd)
                        check(reply=="OK", "sentinel breakpoint")
                        cmds.append([cmd,reply])
                    json.dump(cmds,log)
            if pc==a.image+schedule["parked"]:
                (f/"parked.bin").write_bytes(self.memory(a.alloc+39*4096,280))
    with patch.object(runner, "plan", return_value=list(schedule.items())), patch.object(runner,"RSP",Probe):
        runner.observe(f)


def verify(root):
    sources(root)
    control, f = folders(root)
    ref = replay.verify(control)
    check(ref["outcome"]=="ORANGE_READBACK" and ref["exit_result"]=="0x0" and
          ref["violet_stores"]==ref["cyan_stores"]==2124, "normal control")
    report = {k: ref[k] for k in ("pre","post","outcome","violet_stores","cyan_stores","exit_result")}
    report.update(orange_stores=record(control,"post").stores)
    schedule, armed = fixture(f)
    def read(name):
        return (f/name).read_bytes()
    check(sha(replay.FW)==replay.FW_SHA256 and json.loads(read("block.json"))==[] and
          json.loads(read("args.json"))==replay.command(f,debug=True), "ArmVirt profile")
    image = read("QemuObservation.efi")
    check("QEMU_LADDER_ONLY".encode("utf-16le") in image and runner.executable(image)[1]==read("loaded.text"),
          "different loaded instructions")
    a,e,b = [record(f,k) for k in ("pre","exit","parked")]
    check((a.midr,a.mpidr,a.hz,a.el)==(0x411fd070,0x80000000,62500000,4) and a.tile>>28==1 and
          a.tile!=ref["pre"]["tile_id"] and a.state==1 and a.status==replay.MASK and not a.negative and
          not any(a[22:28]) and not (a.sp or a.post_daif or a.stores or a.post_rgb), "first sample")
    check(json.loads(read("armed.json"))==[[f"Z1,{a.image+p:x},4","OK"] for p in armed], "sentinels")
    rows = [json.loads(line) for line in read("steps.jsonl").splitlines()]
    regs = {}
    after = False
    for (name,pc),row in zip(schedule.items(),rows,strict=True):
        r = regs[name] = runner.core(row)
        after |= name=="returned"
        check(name==row["site"] and r[32]==a.image+pc and a.alloc+40*4096<=r[31]<a.alloc+48*4096 and
              not r[31]%16 and r[33]&15==5 and r[33]&0x3c0==(0x2c0 if after else a.pre_daif),name+" CPU")
    check([regs[k][0] for k in ("mapped","captured","violet.end","returned","measured","fixture",
          "rejected_if","retention")]==[0,1,1,0,0x2c0,0x300,0x300,0], "guard path")
    check(regs["measured"][30]==a.image+schedule["fixture"], "helper return")
    key,n,stride,version = struct.unpack("<3QI4x",read("map-head.bin"))
    raw = read("mapped.bin")
    check(len(raw)==16384 and version==1 and 0<n<=256 and 40<=stride<=64 and not stride%8 and
          regs["map"][1:3]==(a.alloc+0x2948,a.alloc+0x128) and regs["exit"][1]==key, "final map")
    digest = replay.fnv(b"".join(raw[i:i+4]+raw[i+8:i+40] for i in range(0,n*stride,stride)))
    check(digest and e==a._replace(state=0,final=regs["map"][1],n=n,step=stride,final_hash=digest,
          key=key,used=key,sp=regs["exit"][31]-a.alloc) and
          b==e._replace(status=0,tick=b.tick) and b.tick>e.tick,"RAM witnesses")
    replay.memory_map(f,"pre",a)
    pre, green = replay.screen(f,"pre",a,None)
    check({k:v for k,v in pre.items() if k!="tile_id"} ==
          {k:v for k,v in ref["pre"].items() if k!="tile_id"} and
          ref["post"]["daif"]==regs["measured"][0] and ref["post"]["map_hash"]==digest,
          "control and fixture differ before the guard")
    violet = replay.paint(green,replay.VIOLET)
    check(regs["violet.begin"][:2]==(a.alloc,0) and
          read("violet.end.count")==struct.pack("<Q",2124), "violet stores")
    for site in ("violet.end","exit","returned","parked"):
        replay.raster(f,site,violet)
    log = read("serial.log").decode(errors="replace")
    tags = """BEGIN ARCH_OK COUNTER_OK IMAGE_OK ALLOC_OK GOP_OK FRAME REGION TILE BACKUP_OK BLT_WRITE_BEGIN
              BLT_WRITE_OK BLT_READ_OK RAW_OK OBS DWELL_BEGIN DWELL_OK STACK_BEGIN GATE VIOLET_OK FINAL
              EBS_ATTEMPT_ONCE EBS_SUCCESS HOLD"""
    check(re.findall(r"^B28 ([A-Z_]+)",log,re.M)==tags.split() and "B28 HOLD POST_RETAIN" in log.splitlines()
          and f"B28 GATE FF {n:04X} {digest:016X}" in log.splitlines() and
          f"B28 FINAL {e.sp:016X} {replay.tile_hash(violet):016X}" in log.splitlines(), "serial phases")
    return dict(physical_handoff="HOLD", xnu_entered=False, control=report, fixture=dict(pre=pre,
        outcome="ARMVIRT_IF_REJECT_VIOLET", exit_result=hex(b.status), measured=hex(regs["measured"][0]),
        injected=hex(regs["fixture"][0]), parked_daif=hex(regs["parked"][33]&0x3c0), violet_stores=2124,
        cyan_stores=0, orange_stores=0, parked_sha256=sha(f/"parked.bgrx")),
        evidence={str(p.relative_to(root)):sha(p) for folder in (control,f)
                  for p in [*folder.iterdir(),*(folder/"Opd2511B22Pkg").rglob("*")] if p.is_file()})


if __name__=="__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--replay",type=Path)
    args=ap.parse_args()
    if args.replay:
        root = args.replay.resolve()
        check(root.parent==OUT and root.name.startswith("run-"),"not a fixture pair")
        report=verify(root)
        check(report==json.loads((root/"result.json").read_text()),"saved evidence drift")
    else:
        root=fresh()
        observe(root)
        report=verify(root)
        with (root/"result.json").open("x") as output:
            json.dump(report,output,indent=2)
    report.pop("evidence")
    print(json.dumps(report,indent=2))
