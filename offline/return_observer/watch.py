"""Host-only, diskless ArmVirt return observer. No writes to guest state or archives.

    python3 -B offline/return_observer/watch.py
    python3 -B offline/return_observer/watch.py --replay <printed-run-directory>
"""
import argparse
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/"physical_ladder"))
from audit import check, core, executable, legacy, plan, sha
from review import arguments, base_address, screens
from verify import FW, FW_SHA256, QMP, RSP, frame, record, fnv

OUT = ROOT.parent/"m1-work/return-observer"
# Pin the reviewed record, never accept a caller-supplied EFI path or command.
PROFILES = {"phase": ("run-ttVqGqkr", "6a8b84ed66b37ac85fb881ee79166e6b2b235d755c4c86d0f5a4d99fff9e3bfa")}
FRAMES = {"worker":"pre", "exit":"violet", "returned":"returned", "cyan_done":"cyan", "post":"post"}


def profile(name, out):
    archive, digest = PROFILES[name]
    src = ROOT.parent/"m1-work/physical-ladder"/archive
    check(sha(src/"review.json")==digest and sha(FW)==FW_SHA256, "review or firmware drift")
    report = json.loads((src/"review.json").read_text())
    app = legacy.binary(src,"Qemu")
    check(not app.is_symlink() and sha(app)==report["binaries"]["Qemu"]["sha256"],"ArmVirt binary")
    img = app.read_bytes()
    va, text = executable(img)
    sites = plan(src,"Qemu")
    check(report["sites"]["Qemu"]==sites and report["phase_code"],"reviewed site list")
    # Match the actual linked instructions. A different shape needs its own review.
    ins = {va+i:struct.unpack_from("<I",text,i)[0] for i in range(0,len(text)-3,4)}
    ret, stop = sites["returned"], sites["post"]
    check(ins[ret]&0xff00001f==0xb5000000 and ins[stop]==0xd503205f and
          ins[stop+4]==0x17ffffff,"CBNZ X0 / terminal WFE loop")
    mask, = [p for p,w in ins.items() if w==0xf27a051f]  # TST X8,#0xc0
    sample, = [p for p,w in ins.items() if w==0xd53b4228 and sites["retention"]<p<sites["cyan_begin"]]
    expanded = {}
    for site,rva in sites.items():
        expanded[site]=rva
        if site=="returned":
            expanded.update(success=ret+4, if_test=mask)
        if site=="retention":
            expanded["sampled"]=sample+4
    expanded.update(back_edge=stop+4, loop=stop)
    cmd = arguments(src)
    check(cmd==json.loads((src/"Qemu/args.json").read_text()) and
          report["firmware"]==FW_SHA256, "archived configuration")
    # Only the ephemeral debugger socket names differ. No drives, variables or NIC.
    for opt, sock in (("-qmp","q"),("-gdb","g")):
        cmd[cmd.index(opt)+1] = f"unix:{out}/{sock},server=on,wait=off"
    return cmd, img, expanded, report["labels"]["virt"]


class Timeline(QMP):
    """Retain QMP order, including asynchronous events discarded by QMP.call."""
    def __init__(self, sock, journal):
        self.journal=journal
        super().__init__(sock)

    def note(self, kind, **data):
        self.journal.write(json.dumps(dict(ns=time.monotonic_ns(),kind=kind,**data))+"\n")
        self.journal.flush()

    def get(self):
        packet=super().get()
        self.note("qmp",packet=packet)
        return packet

    def call(self, op, **kwargs):
        self.note("send",id=self.seq+1,op=op,args=kwargs)
        return super().call(op,**kwargs)

    def finish(self, proc):
        self.call("quit")
        # Depending on QEMU, SHUTDOWN can follow the reply. Drain to actual EOF.
        end="eof"
        try:
            for line in self.stream:
                self.note("qmp",packet=json.loads(line))
        except ConnectionResetError:
            end="peer-reset"  # transport only; still require host SHUTDOWN, quit ACK and exit 0
        self.note("disconnect",transport=end,returncode=proc.wait(timeout=10))


def capture(out, name):
    cmd,img,sites,_=profile(name,out)
    va,text=executable(img)
    serial=out/"serial.log"
    with serial.open("xb") as f:
        proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT)
    try:
        deadline=time.monotonic()+80
        while True:
            check(proc.poll() is None and time.monotonic()<deadline and serial.stat().st_size<1<<24,
                  "ArmVirt boot deadline")
            log=serial.read_text(errors="replace")
            if "\nB28 DWELL_BEGIN\n" in log:
                break
            check("\nB28 HOLD " not in log,"ArmVirt refused")
            time.sleep(.025)
        check("EBS_ATTEMPT_ONCE" not in log,"late observer")
        base=base_address(log,img)
        fb=frame(log)[0]
        with socket.socket(socket.AF_UNIX) as qs, socket.socket(socket.AF_UNIX) as gs, \
             (out/"timeline.jsonl").open("x") as journal:
            journal.write(json.dumps(dict(ns=time.monotonic_ns(),kind="attach",profile=name,cmd=cmd))+"\n")
            qs.settimeout(10)
            qs.connect(str(out/"q"))
            q=Timeline(qs,journal)
            q.freeze()
            check(q.call("query-block")==[],"unexpected block device")
            gs.connect(str(out/"g"))
            g=RSP(gs)
            gs.settimeout(25)

            def dump(file,addr,size):
                check(0x40000000<=addr<=0x80000000-size and 0<size<=1920000,"RAM bounds")
                q.call("pmemsave",val=addr,size=size,filename=str(out/file))

            dump("loaded.text",base+va,len(text))
            check((out/"loaded.text").read_bytes()==text,"loaded code drift")
            for site,pc in sites.items():
                q.note("resume",site=site,pc=base+pc)
                g.until(base+pc)  # TCG hardware breakpoint, removed at each stop
                raw=g.request("g")
                check(not q.call("query-status")["running"],"unstopped VM")
                hmp=q.call("human-monitor-command",**{"command-line":"info registers"})
                q.note("registers",site=site,gdb=raw)
                r=core(dict(site=site,gdb=raw,hmp=hmp))
                if site=="worker":
                    alloc=r[0]
                    check(0x40000000<=alloc<=0x80000000-48*4096,"allocation")
                if site=="mapped":
                    dump("map.bin",alloc+0x2948,16384)
                if site=="captured":
                    dump("header.bin",alloc+0x128,32)
                if site=="violet_begin":
                    dump("final_daif.bin",alloc+0x120,8)
                if site in FRAMES:
                    stage=FRAMES[site]
                    if stage in ("pre","cyan","post"):
                        dump(stage+".bin",alloc+39*4096,280)
                    dump(stage+".bgrx",fb,1920000)
                    q.call("screendump",filename=str(out/(stage+".ppm")))
            q.finish(proc)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)


def transcript(rows, cmd, sites, base, text, va, a, fb, out):
    """Read the original, ordered QMP replies and GDB samples, not a summary."""
    check(all(r["ns"]>0 and (not i or r["ns"]>rows[i-1]["ns"]) for i,r in enumerate(rows)),
          "receive order")
    # Record the emulator timestamp separately: the QMP socket is drained after
    # each gdb stop, so the receive timestamps are not guest execution times.
    events=[(i,r["packet"]) for i,r in enumerate(rows) if "event" in r.get("packet",{})]
    check([e["event"] for _,e in events]==["STOP"]+["RESUME","STOP"]*len(sites)+["SHUTDOWN"],
          "unexpected or missing QMP event")
    for _,e in events:
        ts=e["timestamp"]
        check(ts["seconds"]>0 and 0<=ts["microseconds"]<1000000,"QMP clock fields")
    last,shutdown=events[-1]
    check(shutdown["data"]=={"guest":False,"reason":"host-qmp-quit"},"not host quit")
    seq=iter((i,r) for i,r in enumerate(rows) if "event" not in r.get("packet",{}))

    def take(kind):
        i,r=next(seq,(-1,{}))
        check(r.get("kind")==kind,"missing "+kind)
        return i,r

    check(take("attach")[1]["cmd"]==cmd,"command drift")
    check("QMP" in take("qmp")[1]["packet"],"QMP greeting")
    ident=0
    def call(op, **args):
        nonlocal ident
        ident+=1
        i,r=take("send")
        j,p=take("qmp")
        reply=p["packet"]
        check((r["id"],r["op"],r["args"])==(ident,op,args) and reply["id"]==ident and
              set(reply)=={"return","id"},"unexpected command/reply "+op)
        return i,j,reply["return"]

    def dump(file,addr,size):
        check(call("pmemsave",val=addr,size=size,filename=str(out/file))[2]=={} and
              (out/file).stat().st_size==size,"RAM read "+file)
    call("qmp_capabilities")
    begin=call("stop")[0]
    _,j,status=call("query-status")
    check(begin<events[0][0]<j and status["status"]=="paused" and not status["running"] and
          call("query-block")[2]==[],"initial pause or disk")
    dump("loaded.text",base+va,len(text))
    check((out/"loaded.text").read_bytes()==text,"runtime code mismatch")
    regs={}
    for k,(site,offset) in enumerate(sites.items()):
        i,step=take("resume")
        _,stop,status=call("query-status")
        check((step["site"],step["pc"])==(site,base+offset) and
              i<events[2*k+1][0]<events[2*k+2][0]<stop and
              status["status"]=="debug" and not status["running"],"stop order "+site)
        _,_,hmp=call("human-monitor-command",**{"command-line":"info registers"})
        _,sample=take("registers")
        r=regs[site]=core(dict(sample,hmp=hmp))
        check(sample["site"]==site and r[32]==base+offset and not r[31]%16 and
              a.alloc+40*4096<=r[31]<a.alloc+48*4096 and r[33]&15==5,"EL1h/PC/SP "+site)
        if site=="mapped":
            dump("map.bin",a.alloc+0x2948,16384)
        if site=="captured":
            dump("header.bin",a.alloc+0x128,32)
        if site=="violet_begin":
            dump("final_daif.bin",a.alloc+0x120,8)
        if site in FRAMES:
            stage=FRAMES[site]
            if stage in ("pre","cyan","post"):
                dump(stage+".bin",a.alloc+39*4096,280)
            dump(stage+".bgrx",fb,1920000)
            check(call("screendump",filename=str(out/(stage+".ppm")))[2]=={},"display read")
    quit_i,_,ack=call("quit")
    end_i,end=take("disconnect")
    check(quit_i<last<end_i and ack=={} and end["returncode"]==0 and
          end["transport"] in ("eof","peer-reset") and next(seq,None) is None,"unclean host quit")
    return regs


def verify(out, rows=None):
    check(out.parent==OUT and out.name.startswith("run-"),"unexpected replay path")
    if rows is None:
        rows=[json.loads(row) for row in (out/"timeline.jsonl").read_text().splitlines()]
    name=rows[0]["profile"]
    cmd,img,sites,label=profile(name,out)
    log=(out/"serial.log").read_text(errors="replace")
    base=base_address(log,img)
    va,text=executable(img)
    a,c,b=(record(out,s) for s in ("pre","cyan","post"))
    check(a.state==1 and not a.negative and a.image==base and a.tile==label and not a.post_daif and
          (a.fb,a.fmt,a.pitch*4,a.width,a.height,32)==frame(log) and
          (a.midr,a.mpidr,a.hz,a.el)==(0x411fd070,0x80000000,62500000,4) and
          0x40000000<=a.alloc<=0x80000000-48*4096,"ArmVirt identity")
    regs=transcript(rows,cmd,sites,base,text,va,a,a.fb,out)
    key,n,stride,v=struct.unpack("<3QI4x",(out/"header.bin").read_bytes())
    desc=(out/"map.bin").read_bytes()
    check(regs["worker"][0]==a.alloc and regs["map"][8]==16384 and regs["mapped"][0]==0 and
          regs["map"][1:3]==(a.alloc+0x2948,a.alloc+0x128) and
          0<n<=256 and 40<=stride<=64 and not stride%8 and v==1 and regs["exit"][1]==key,"map key")
    digest=fnv(b"".join(desc[i:i+4]+desc[i+8:i+40] for i in range(0,n*stride,stride)))
    check(f"B28 GATE FF {n:04X} {digest:016X}" in log.splitlines() and digest and
          c==a._replace(final_hash=digest,post_daif=c.post_daif) and
          b==c._replace(state=2,tick=b.tick) and b.tick>a.tick+10*a.hz,"RAM witness")
    ret=regs["returned"]
    final,=struct.unpack("<Q",(out/"final_daif.bin").read_bytes())
    check(ret[0]==0 and regs["success"][0]==0 and log.count("B28 EBS_ATTEMPT_ONCE")==1 and
          log.count("B28 EBS_SUCCESS")==1,"EBS return or branch")
    check(final==a.pre_daif and c.post_daif&0xc0==0xc0 and
          regs["if_test"][8]==(c.post_daif^0xffffffff) and regs["sampled"][8]==c.post_daif,
          "DAIF sample or I/F gate")
    after=False
    for site,r in regs.items():
        after |= site=="returned"
        check(r[33]&0x3c0==(c.post_daif if after else a.pre_daif),"native DAIF "+site)
    for site in ("captured","violet_done","retention","cyan_done","rechecked","rewrite","rewritten"):
        check(regs[site][0]&255==1,"refused "+site)
    check(regs["post"]==regs["loop"] and regs["post"][:32]==regs["back_edge"][:32] and
          log.count("B28 POST_MARKER_MEMORY_PASS")==1,"terminal loop")
    _,violet,_=screens(out,log,label,a,b,final)
    check(f'B28 FINAL {regs["exit"][31]-a.alloc:016X} {violet}' in log.splitlines(),"violet")
    return dict(profile=name,checkpoints=len(regs),exit_daif=hex(regs["exit"][33]&0x3c0),
                returned_x0=hex(ret[0]),returned_daif=hex(ret[33]&0x3c0),post_sample=hex(regs["sampled"][8]),
                display="green > violet > violet on return > cyan > orange, matches RAM",
                terminal=[hex(regs[s][32]) for s in ("post","back_edge","loop")],
                shutdown="host-qmp-quit",guest_shutdown=False)


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    group=cli.add_mutually_exclusive_group()
    group.add_argument("--profile",choices=PROFILES,default="phase")
    group.add_argument("--replay",type=Path)
    arg=cli.parse_args()
    if arg.replay:
        run=arg.replay.resolve()
    else:
        OUT.mkdir(exist_ok=True,parents=True)
        run=Path(tempfile.mkdtemp(dir=OUT,prefix="run-"))
        print(run,flush=True)
        capture(run,arg.profile)
    print(json.dumps(verify(run),indent=2))

