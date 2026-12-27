"""Native negative controls. Never starts QEMU or interacts with a device."""
from contextlib import contextmanager
import json
from pathlib import Path
import re
import sys
import tempfile
from unittest.mock import patch

from review import check, core, replay, verify_saved
from stage_ladder import OUT, stage, coded, takes_over


def source_check(work):
    # Reapply the locked B28 staging rules to sources only. Each stage gets new
    # random labels. Normalize only the two corresponding literal definitions.
    with tempfile.TemporaryDirectory(dir=OUT,prefix="run-") as tmp:
        generated=Path(tmp)
        stage(generated,phase=coded(work),takeover=takes_over(work))
        expected=json.loads((generated/"ids.json").read_bytes())
        actual=json.loads((work/"ids.json").read_bytes())
        for name in ("Opd2511B22Pkg","host-tests","tools"):
            def listing(root):
                return {p.relative_to(root) for p in (root/name).rglob("*") if p.is_file()}
            files=listing(generated)
            check(files==listing(work),"missing or additional source")
            for rel in files:
                data=(generated/rel).read_bytes()
                if rel.name=="witness.inc":
                    for key in ("board","virt"):
                        old=f"0x{expected[key]:08X}U".encode()
                        check(data.count(old)==1,"expected one label")
                        data=data.replace(old,f"0x{actual[key]:08X}U".encode())
                check(data==(work/rel).read_bytes(),"staged source mismatch "+str(rel))


@contextmanager
def overlay(changes):
    """Read altered observations in memory. Original files remain read-only."""
    old_bytes,old_text=Path.read_bytes,Path.read_text
    def get_bytes(p,*args,**kwargs):
        return changes[p] if p in changes else old_bytes(p,*args,**kwargs)
    def get_text(p,*args,**kwargs):
        return changes[p].decode() if p in changes else old_text(p,*args,**kwargs)
    with patch.object(Path,"read_bytes",get_bytes),patch.object(Path,"read_text",get_text):
        yield


def controls(work):
    verify_saved(work)
    source_check(work)
    d=work/"Qemu"
    def reject(changes,why):
        with overlay(changes):
            try:
                replay(work)
            except ValueError as e:
                if str(e)!=why:
                    raise
            else:
                raise ValueError("accepted "+why)
        print("rejected",why)

    def flip(file,pos):
        data=bytearray(file.read_bytes())
        data[pos]^=1
        return bytes(data)
    # Keep PPM and BGRX in agreement on each contradictory pixel.
    for phase,x,y in (("violet",0,0),("returned",6,0),("cyan",48,48)):
        pixel=(252+y)*800+352+x
        bgrx=d/(phase+".bgrx")
        ppm=d/(phase+".ppm")
        reject({bgrx:flip(bgrx,pixel*4),ppm:flip(ppm,len(b"P6\n800 600\n255\n")+pixel*3+2)},
               "unexpected "+phase+" write set")
    bgrx=d/"post.bgrx"
    reject({bgrx:flip(bgrx,3)},"orange wrote outside RGB set")
    reject({d/"mapped.bin":flip(d/"mapped.bin",8)},"post-exit gates")
    reject({d/"header.bin":flip(d/"header.bin",0)},"real map key or EBS status")
    reject({d/"cyan_done.count":flip(d/"cyan_done.count",0)},"cyan count")
    if coded(work):
        reject({d/"final_daif.bin":flip(d/"final_daif.bin",0)},"final DAIF drift")
    if takes_over(work):
        for site in ("worker","returned","cyan_done","post"):
            page=d/(site+".return")
            reject({page:flip(page,0)},"return slot drift")
        # Change a complementary pair on every edge, preserving the camera
        # code's internal consistency. It must still match the register.
        bp,pp=d/"post.bgrx",d/"post.ppm"
        data,pixels=bytearray(bp.read_bytes()),bytearray(pp.read_bytes())
        for y in range(96):
            for x in range(96):
                if ((x//6 in (11,12) and y//6 in (0,15)) or
                    (y//6 in (11,12) and x//6 in (0,15))):
                    pos=(252+y)*800+352+x
                    for channel in range(3):
                        data[4*pos+channel]^=255
                        pixels[len(b"P6\n800 600\n255\n")+3*pos+channel]^=255
        reject({bp:bytes(data),pp:bytes(pixels)},"return edge mismatch")
    wrong=work/"Board/serial.log"
    reject({wrong:wrong.read_bytes()+b"\nB28 BEGIN\n"},"wrong CPU not refused")
    # Simultaneously alter the GDB and monitor views. Reject by meaning.
    steps=d/"steps.jsonl"
    mutations=[("returned",0,1,"real map key or EBS status"),
               ("retention",33,0x80,"retention CPU"),
               ("dwell_end",12,0x02000000,"cyan hold time")]
    if takes_over(work):
        mutations.extend([("raw_read",20,0x100,"entry sample mismatch"),
                          ("entry_mask",33,0x100,"entry_mask CPU"),
                          ("entry_barrier",33,0x100,"entry_barrier CPU"),
                          ("entry_ready",0,1,"entry sample mismatch"),
                          ("post_entry",1,0x100,"entry sample mismatch")])
    for name,reg,mask,why in mutations:
        rows=[json.loads(line) for line in steps.read_text().splitlines()]
        row,=[r for r in rows if r["site"]==name]
        regs=core(row)
        value=regs[reg]^mask if reg!=12 else regs[10]+1
        raw=bytearray.fromhex(row["gdb"])
        size=4 if reg==33 else 8
        raw[reg*8:reg*8+size]=value.to_bytes(size,"little")
        key="PSTATE" if reg==33 else f"X{reg:02d}"
        row.update(gdb=raw.hex(),hmp=re.sub(r"\b"+key+r"=[0-9a-fA-F]+",f"{key}={value:x}",row["hmp"]))
        reject({steps:"\n".join(map(json.dumps,rows)).encode()},why)


if __name__=="__main__":
    controls(Path(sys.argv[1]).resolve())
