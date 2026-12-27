"""Run the isolated pair exclusively inside two diskless ArmVirt VMs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import subprocess
import time

from audit import legacy
from audit import audit, check, core, executable
from stage_ladder import OUT, coded
from verify import QMP, RSP, frame
from review import arguments, base_address, replay


def observe_twin(work, sites):
    folder=work/"Qemu"
    folder.mkdir()
    cmd=arguments(work)
    (folder/"args.json").write_text(json.dumps(cmd))
    img=legacy.binary(work,"Qemu").read_bytes()
    va,code=executable(img)
    serial=folder/"serial.log"
    with serial.open("xb") as f:
        proc=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.STDOUT)
    try:
        deadline=time.monotonic()+80
        while True:
            check(proc.poll() is None and time.monotonic()<deadline and serial.stat().st_size<1<<24,
                  "ArmVirt deadline")
            text=serial.read_text(errors="replace")
            if "\nB28 DWELL_BEGIN\n" in text:
                break
            check("\nB28 HOLD " not in text,"ArmVirt refused")
            time.sleep(.025)
        check("EBS_ATTEMPT_ONCE" not in text,"late entry")
        base=base_address(text,img)
        fb=frame(text)[0]
        with socket.socket(socket.AF_UNIX) as qs,socket.socket(socket.AF_UNIX) as gs:
            qs.settimeout(10)
            qs.connect(str(folder/"q"))
            q=QMP(qs)
            q.freeze()
            blocks=q.call("query-block")
            check(blocks==[],"unexpected block device")
            (folder/"block.json").write_text(json.dumps(blocks))
            gs.connect(str(folder/"g"))
            g=RSP(gs)
            gs.settimeout(25)

            def dump(name,addr,size):
                check(0x40000000<=addr<=0x80000000-size and 0<size<=1920000,"RAM bounds")
                q.call("pmemsave",val=addr,size=size,filename=str(folder/name))
            def snapshot(name):
                check(q.call("query-status")["running"] is False,"running screen")
                dump(name+".bgrx",fb,1920000)
                q.call("screendump",filename=str(folder/(name+".ppm")))
                q.call("screendump",filename=str(folder/(name+".png")),format="png")
            dump("loaded.text",base+va,len(code))
            check((folder/"loaded.text").read_bytes()==code,"wrong guest code")
            snapshot("pre")
            with (folder/"steps.jsonl").open("x") as steps:
                for site,pc in sites.items():
                    g.until(base+pc)
                    row=dict(site=site,gdb=g.request("g"),hmp=q.call(
                        "human-monitor-command",**{"command-line":"info registers"}).split("FPCR=")[0])
                    steps.write(json.dumps(row)+"\n")
                    steps.flush()
                    regs=core(row)
                    if site=="worker":
                        alloc=regs[0]
                        check(0x40000000<=alloc<=0x80000000-48*4096,"allocation")
                        obs=alloc+39*4096
                        dump("pre.bin",obs,280)
                    if site=="map":
                        raw,header=regs[1:3]
                        check(alloc<=header and header+0x2820==raw and raw+16384<=obs,"descriptor bounds")
                    if site=="mapped":
                        dump("mapped.bin",raw,16384)
                    if site=="captured":
                        dump("header.bin",header,32)
                    if site.endswith("_begin"):
                        count=regs[2]
                        check(alloc+40*4096<=count<=alloc+48*4096-8,"owned stack")
                    if site.endswith("_done"):
                        dump(site+".count",count,8)
                    if site=="violet_begin" and coded(work):
                        dump("final_daif.bin",alloc+0x120,8)
                    if site=="exit":
                        snapshot("violet")
                    if site=="returned":
                        snapshot("returned")
                    if site in ("worker","returned","cyan_done","post") and "entry_mask" in sites:
                        dump(site+".return",obs+280,8)
                    if site=="cyan_done":
                        snapshot("cyan")
                        dump("cyan.bin",obs,280)
                    if site=="post":
                        snapshot("post")
                        dump("post.bin",obs,280)
            q.call("quit")
            check(proc.wait(timeout=10)==0,"VM exit")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)


def run(work):
    check(work.parent==OUT and work.name.startswith("run-"),"unexpected workspace")
    check(all(not (work/n).exists() for n in ("Board","Qemu","review.json")),"expected a new build")
    initial=audit(work)
    with ThreadPoolExecutor(2) as pool:
        board=pool.submit(legacy.execute,work,"Board")
        twin=pool.submit(observe_twin,work,initial["sites"]["Qemu"])
        board.result()
        twin.result()
    result=replay(work)
    check(all(result[k]==v for k,v in initial.items()),"source or binary drift")
    with (work/"review.json").open("x") as out:
        json.dump(result,out,indent=2)
    print("Wrong CPU refused. ArmVirt twin verified. Physical handoff HOLD.")


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("work",type=Path)
    run(cli.parse_args().work.resolve())
