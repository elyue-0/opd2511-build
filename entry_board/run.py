"""Run a sealed pair only on diskless ArmVirt and capture a read-only witness.

No host transport, ESP, block devices, guest memory writes, register injection
or synthetic framebuffer. The EFI applications contain the linked kernel.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from entry_board.stage import OUT
from entry_board import labels
from entry_telemetry import kernel, tcg
from entry_telemetry.tcg import check, probe, dump
from chain import entry_poc
from observe import FW, FW_SHA256
from board_entry_memory import pe_audit, entry_paths

digest, emit = probe.digest, probe.emit
REL = Path("workspace/Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64")
VIRT_RAM = 0x40000000
PLANE_BYTES = 800*600*4
PREFIX = 0x4000
CONTEXT_BYTES = 48*4096
WITNESS = 39*4096


def read(path):
    return json.loads(path.read_bytes())


def profile(work, src, digest_hex, expected, input_sha256):
    check(work.parent == OUT and work.name.startswith("run-"), "not a private integrated build")
    raw = (work/"input.json").read_bytes()
    check(digest(raw) == input_sha256, "unverified manifest")
    meta = json.loads(raw)
    check(meta["kernel_sha256"] == digest_hex and meta["offsets"]["PRE_MMU_LOG"] == 1,
          "wrong diagnostic input")
    check("handoff_profile" not in meta or meta["handoff_profile"] == "guarded-v1",
          "unknown service stack and exception profile")
    guarded = "handoff_profile" in meta
    if guarded:
        from entry_cpu import audit as path_audit
    else:
        path_audit = entry_paths
    data, review = kernel.admit(src, digest_hex)
    r, buf = kernel.prepare(data, review, probe.LOW_DRAM)
    check(digest(FW.read_bytes()) == FW_SHA256, "firmware drift")
    images, paths = {}, {}
    ref = pe_audit.reference(src, digest_hex)
    for target in ("Qemu", "Board"):
        pe = work/REL/(target+"EntryLogger.efi")
        check(not pe.is_symlink() and pe.resolve().is_relative_to(work), "invalid binary")
        blob = pe.read_bytes()
        paths[target] = path_audit.review(blob, ref, target, review["audit"], pe_digest=expected[target])
        out = read(work/(target+".pe.json"))
        check(digest(blob) == expected[target] == out["pe_sha256"] and
              pe_audit.parse(blob)[:2] == (out["entry_rva"], out["image_bytes"]), "bad PE metadata")
        images[target] = pe
    bound = labels.validate(work, input_sha256, images)
    check(all(bound["targets"][target]["pe_sha256"] == h for target,h in expected.items()),
          "label audit disagrees with expected images")
    return dict(meta=meta, review=review, r=r, buf=buf, images=images, paths=paths, labels=bound,
                work=work, kernel=src, expected=expected, guarded=guarded,
                context_bytes=80*4096 if guarded else CONTEXT_BYTES)


def arguments(image, d, name):
    sock = d/name
    cmd = ["qemu-system-aarch64","-nodefaults","-machine",
           "virt,accel=tcg,secure=off,virtualization=off,gic-version=3",
           "-cpu","max,lpa2=off","-m","1024","-smp","1","-display","none",
           "-monitor","none","-serial","stdio","-nic","none","-no-reboot",
           "-device","ramfb","-bios",str(FW),"-kernel",str(image),
           "-qmp",f"unix:{sock}/q,server=on,wait=off"]
    if name == "Qemu":
        cmd += ["-gdb",f"unix:{sock}/g,server=on,wait=off"]
    return cmd


def address(serial, pe):
    # GenFw --zero removes the path. Firmware prints one or two equal
    # anonymous loader records. Bind the range to the observed code in RAM.
    base,entry = [(int(b,16),int(p,16)) for b,p in
                  re.findall(r"Loading driver at (0x\w+) EntryPoint=(0x\w+)",serial)][-1]
    rva, size, _ = pe_audit.parse(pe.read_bytes())
    check(VIRT_RAM <= base <= 2*VIRT_RAM-size and not base % 4096 and base+rva == entry,
          "unexpected ArmVirt address")
    plane,center = re.findall(r"^B28 TILE ([0-9A-F]+) ([0-9A-F]+)$",serial,re.M)[0]
    plane = int(plane,16)
    check(plane in (0x46ca0000,0x46cb0000) and int(center,16)==plane+tcg.OFFSET,
          "unexpected screen")
    return base, size, plane


def markers(pe):
    ins, code = entry_paths.disassemble(pe.read_bytes())
    line, = [p for p,s in ins.items() if s=="yield"]
    dwell, = [p for p,s in ins.items() if s=="mrs x8, CNTFRQ_EL0" and 0<line-p<80]
    calls = [p for p,t in entry_paths.edges(ins) if t==dwell-8 and ins[p].startswith("bl ")]
    check(len(calls)==2, "wrong dwell sites")
    return calls, code


def capture(d, p, g, q):
    pe = p["images"]["Qemu"]
    serial = (d/"serial.log").read_text(errors="replace")
    base, size, plane = address(serial, pe)
    sites = p["paths"]["Qemu"]["sites"]
    (cyan,orange), text = markers(pe)
    check(dump(q,d/"loader.text",base+4096,len(text))==text, "guest code")
    r = p["r"]
    words = [None]*10
    words[3:5] = base,size
    def frame(stage):
        dump(q,d/(stage+".bgrx"),plane,PLANE_BYTES)
        q.call("screendump", filename=str(d/(stage+".png")), format="png")
    def at(name,pc):
        g.until(pc)
        return probe.snapshot(g,q,d,name)
    def efi(name):
        return at(name,base+sites[name])
    frame("green")
    worker = efi("worker")
    c = words[2] = worker["x0"]
    check(VIRT_RAM <= c <= 2*VIRT_RAM-p["context_bytes"] and c%4096 == 0,
          "context outside guest")
    dump(q,d/"pre.bin",c+WITNESS,288)
    if p["guarded"]:
        # Capture both firmware callbacks at the same callsite. Each returns
        # to Capture before the corresponding map is checked by Worker.
        for phase, loc in (("initial",c+entry_paths.MAP),("late",base+sites["map_scratch"])):
            if phase == "late":
                efi("late_map")
            at(phase+"_call",base+sites["final_map"])
            emit(d/(phase+"_abi.json"),{name:g.read(name) for name in ("x2","x3","x4","x9","x19")})
            at(phase+"_return",base+sites["final_map_return"])
            efi("map_checked" if phase=="initial" else "late_captured")
            dump(q,d/(phase+"_map.bin"),loc,entry_paths.WINDOW-entry_paths.MAP)
        efi("late_checked")
    before = efi("exit")
    dump(q,d/"map.bin",c+entry_paths.MAP,entry_paths.WINDOW-entry_paths.MAP)
    dump(q,d/"ownership.bin",c+entry_paths.WINDOW,40)
    emit(d/"call.json", {name:g.read(name) for name in ("x8","x19")})
    frame("violet")
    efi("raw")
    if p["guarded"]:
        efi("mask")
        efi("vbar")
        efi("status")
    else:
        efi("status")
        efi("mask")
    efi("post")
    at("cyan_dwell",base+cyan)
    frame("cyan")
    at("orange_dwell",base+orange)
    frame("orange")
    dump(q,d/"post.bin",c+WITNESS,288)
    words[8:10]=before["SCTLR"],before["TCR_EL1"]
    check(entry_poc.locate(pe, words)[0]==base+sites["darwin"], "disassembly and map disagree")
    entry_poc.capture(g,q,d,pe,words)
    at("start",r["entry"])
    dump(q,d/"loaded.bin",r["pa"],len(p["buf"]))
    dump(q,d/"prefix_initial.bin",r["pa"]-PREFIX,PREFIX)
    at("first_cpu",r["first"])
    at("before_log",r["log"])
    dump(q,d/"at_log.bgrx",plane,PLANE_BYTES)
    dump(q,d/"at_log.bin",r["pa"],len(p["buf"]))
    for key in ("sampled","reject","park"):
        check(g.request(f"Z1,{r[key]:x},4")=="OK", "terminal observer")
    check(g.request("c")[:3] in ("S05","T05") and g.read("pc")==r["sampled"],"sample point not reached")
    emit(d/"sampled.json",{k:g.read(k) for k in ("pc","x1","x3","x4","x5","x27","CNTFRQ_EL0")})
    check(g.request(f"z1,{r['sampled']:x},4")=="OK" and g.request("c")[:3] in ("S05","T05"),
          "missing terminal stop")
    probe.snapshot(g,q,d,"terminal")
    dump(q,d/"after.bin",r["pa"],len(p["buf"]))
    dump(q,d/"prefix_final.bin",r["pa"]-PREFIX,PREFIX)
    frame("after")


def guest(name, out, p):
    d = out/name
    d.mkdir(mode=0o700)
    cmd = arguments(p["images"][name],out,name)
    emit(d/"args.json",cmd)
    serial = d/"serial.log"
    target = "OPD_PANEL_WRONG_CPU_HOLD" if name=="Board" else "\nB28 DWELL_BEGIN\n"
    with serial.open("xb") as f:
        proc = subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic()+80
        while True:
            check(proc.poll() is None and time.monotonic()<deadline and serial.stat().st_size<1<<24,
                  "ArmVirt deadline "+name)
            log = serial.read_text(errors="replace")
            if target in log:
                break
            check("\nB28 HOLD " not in log, "ArmVirt refused")
            time.sleep(.035)
        check("EBS_ATTEMPT_ONCE" not in log, "late observer")
        with socket.socket(socket.AF_UNIX) as qs,socket.socket(socket.AF_UNIX) as gs:
            qs.settimeout(12)
            qs.connect(str(d/"q"))
            q=probe.QMP(qs)
            q.freeze()
            blocks=q.call("query-block")
            emit(d/"block.json",blocks)
            check(blocks==[], "unexpected storage")
            if name=="Qemu":
                gs.connect(str(d/"g"))
                g=tcg.RSP(gs)
                gs.settimeout(35)
                try:
                    capture(d,p,g,q)
                except Exception:
                    if q.call("query-status")["running"]:
                        q.freeze()
                    (d/"stop.txt").write_text(q.call("human-monitor-command",**{"command-line":"info registers"}))
                    raise
            q.call("quit")
            check(proc.wait(timeout=8)==0, "VM exit")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=8)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work",type=Path)
    parser.add_argument("--kernel",type=Path,required=True)
    parser.add_argument("--sha256",required=True)
    parser.add_argument("--board",required=True)
    parser.add_argument("--qemu",required=True)
    parser.add_argument("--input-sha256",required=True)
    parser.add_argument("--replay",type=Path)
    args=parser.parse_args()
    p=profile(args.work.resolve(),args.kernel.resolve(),args.sha256,{"Board":args.board,"Qemu":args.qemu},
              args.input_sha256)
    if args.replay:
        out=args.replay.resolve()
        check(out.parent==p["work"] and out.name.startswith("vm-"), "bad replay path")
    else:
        out=Path(tempfile.mkdtemp(dir=p["work"],prefix="vm-"))
        print(out,flush=True)
        emit(out/"paths.json",p["paths"])
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda key:guest(key,out,p),("Board","Qemu")))
    from entry_board.replay import verify
    report=verify(out,p)
    if not args.replay:
        emit(out/"result.json",report)
    else:
        check(read(out/"result.json")==json.loads(json.dumps(report)), "result drift")
    print(json.dumps(report,indent=2))


if __name__=="__main__":
    main()
