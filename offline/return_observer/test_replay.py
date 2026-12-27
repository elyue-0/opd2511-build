"""Offline negative controls for a completed ArmVirt host observation."""
from copy import deepcopy
import json
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile

from watch import OUT, check, verify
from verify import check_frame


def reject(fn, message):
    try:
        fn()
    except ValueError as e:
        check(message in str(e), "unexpected rejection: "+str(e))
        return
    raise AssertionError("accepted: "+message)


def change_register(rows, site, reg, value):
    # Change *both* independent samples so only the semantic check can catch it.
    i, = [i for i,r in enumerate(rows) if r["kind"]=="registers" and r["site"]==site]
    g=bytearray.fromhex(rows[i]["gdb"])
    struct.pack_into("<I" if reg==33 else "<Q",g,reg*8,value)
    rows[i]["gdb"]=g.hex()
    h=rows[i-1]["packet"]
    key={32:"PC",33:"PSTATE"}.get(reg,f"X{reg:02d}")
    h["return"],n=re.subn(r"\b"+key+r"=[0-9A-Fa-f]+",f"{key}={value:08x}",h["return"])
    check(n==1,"missing HMP register")


def main(out):
    verify(out)
    rows=[json.loads(s) for s in (out/"timeline.jsonl").read_text().splitlines()]
    for site,reg,value,msg in [("returned",0,0x8000000000000002,"EBS return"),
                               ("returned",33,0x305,"native DAIF returned"),
                               ("if_test",8,0xfffffcff,"I/F gate"),
                               ("retention",0,0,"refused retention"),
                               ("loop",0,11,"terminal loop")]:
        bad=deepcopy(rows)
        change_register(bad,site,reg,value)
        reject(lambda:verify(out,bad),msg)
    for reason in ("guest-shutdown","guest-reset","guest-panic"):
        bad=deepcopy(rows)
        event,=[r["packet"] for r in bad if r.get("packet",{}).get("event")=="SHUTDOWN"]
        event["data"]=dict(guest=True,reason=reason)
        reject(lambda:verify(out,bad),"not host quit")
    stop=next(i for i,r in enumerate(rows) if r.get("packet",{}).get("event")=="STOP")
    reject(lambda:verify(out,rows[:stop]+rows[stop+1:]),"missing QMP event")
    reject(lambda:verify(out,rows[:-1]),"missing disconnect")
    # A stale violet screenshot paired with already cyan framebuffer memory.
    with tempfile.TemporaryDirectory(dir=OUT,prefix="negative-") as td:
        d=Path(td)
        shutil.copyfile(out/"cyan.bgrx",d/"cyan.bgrx")
        shutil.copyfile(out/"returned.ppm",d/"cyan.ppm")
        reject(lambda:check_frame(d,"cyan"),"scanout and guest RAM differ")
    print("Verified original and rejected 11 inconsistent controls. No VM started.")


if __name__=="__main__":
    main(Path(sys.argv[1]).resolve())
