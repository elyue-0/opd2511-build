"""Check the saved alternate panel observation without starting a VM."""
import json
from pathlib import Path
import re
import struct
import sys

from audit import audit, check, core, executable, legacy, sha
from stage_ladder import OUT
from verify import check_frame, decode_ppm, fnv, frame, pair, record


def arguments(work):
    return legacy.arguments(work,"Qemu")+["-gdb",f"unix:{work}/Qemu/g,server=on,wait=off"]


def base_address(log,image):
    match,=re.findall(r"Loading driver at (0x\w+) EntryPoint=(0x\w+) QemuPanelObserver\.efi",log)
    base,entry=(int(x,16) for x in match)
    pe,=struct.unpack_from("<I",image,60)
    offset,=struct.unpack_from("<I",image,pe+40)
    check(0x40000000<=base<=0x7fe00000 and not base%4096 and base+offset==entry,"ArmVirt image")
    return base


def phase_pixel(x,y,code,plain):
    # Build all four egress ranges from an independently serialized bit string.
    n = (x if y//6 in (0,15) else y)//6
    if code is None or not 1<=n<=12:
        return plain
    bits="".join("10" if bit=="1" else "01" for bit in format(code,"06b"))
    return (b"\xff" if bits[n-1]=="1" else b"\0")*3


def persistent_orange(buf,label,raw):
    from telemetry_ladder import optical
    def sample(x,y):
        at=3200*y+4*x
        return buf[at:at+3][::-1]
    # Verify every real pixel first. Only then present uniform marker
    # metadata to the old payload reader. No image file is altered.
    cells=optical.exact_grid(sample,352,252)
    for y in range(16):
        for x in range(16):
            if (x in (0,15) or y in (0,15)) and (x or y):
                want=phase_pixel(x*6,y*6,48+(raw>>6),b"\x00\x40\xff")
                check(cells[y][x]==optical.EXACT[tuple(want[::-1])],"return edge mismatch")
                cells[y][x]="orange"
    return optical.decode_grid(cells,label)["post"]


def check_entry(folder,regs,post):
    raw=regs["returned"][33]&0x3c0
    check(all(regs[k][20]==raw and regs[k][0]==0 for k in
              ("raw_read","entry_mask","entry_barrier","entry_ready")) and
          regs["post_entry"][0]==post.alloc and regs["post_entry"][1]==raw and
          post.post_daif==0x3c0,"entry sample mismatch")
    for k in ("worker","returned","cyan_done","post"):
        value=0 if k in ("worker","returned") else raw
        check((folder/(k+".return")).read_bytes()==value.to_bytes(8,"little"),"return slot drift")
    return raw


def screens(folder,serial,label,pre,post,final=None,raw=None):
    # Check all channels against QMP including the locator, unmodified data
    # modules and reserved bytes. Only endpoints carry distinct optical data.
    def read(stage):
        check_frame(folder,stage)
        return (folder/(stage+".bgrx")).read_bytes()
    green=read("pre")
    orange=read("post")
    last=decode_ppm(folder/"post.ppm") if raw is None else persistent_orange(orange,label,raw)
    evidence=pair(decode_ppm(folder/"pre.ppm"),last,label)
    for name,r in (("pre",pre),("post",post)):
        first=name=="pre"
        check(evidence[name]==dict(stage=1 if first else 2,tile_id=r.tile,mpidr=r.mpidr,hz=r.hz,
                                   daif=r.pre_daif if first else r.post_daif,
                                   map_hash=r.first_hash if first else r.final_hash),"optical fields")
    positions=[(252+y)*3200+(352+x)*4 for y in range(96) for x in range(96)]
    violet=bytearray(green)
    cyan=bytearray(green)
    outside=bytearray(orange)
    vcode = 16+final//64 if final is not None else None
    ccode = 32+post.post_daif//64 if final is not None else None
    count=0
    for i,p in enumerate(positions):
        y,x=divmod(i,96)
        if (x<6 or y<6 or x>=90 or y>=90) and not (x<6 and y<6):
            violet[p:p+3]=phase_pixel(x,y,vcode,b"\xff\x00\xb0")
            cyan[p:p+3]=phase_pixel(x,y,ccode,b"\xff\xff\x00")
            count+=1
        outside[p:p+3]=green[p:p+3]
    check(count==2124 and outside==green,"orange wrote outside RGB set")
    for name,expected in (("violet",violet),("returned",violet),("cyan",cyan)):
        check(read(name)==expected,"unexpected "+name+" write set")
    def signature(buf):
        return f"{fnv(b''.join(buf[i:i+3] for i in positions)):016X}"
    check("B28 RAW_OK "+signature(green) in serial.splitlines() and
          "B28 RETAINED "+signature(cyan) in serial.splitlines() and
          "B28 MARKER 2400 "+signature(orange) in serial.splitlines(),"pixel hashes")
    return evidence,signature(violet),sum(green[p:p+3]!=orange[p:p+3] for p in positions)


def replay(work):
    check(work.parent==OUT and work.name.startswith("run-"),"unexpected build path")
    report=audit(work)
    board=work/"Board"
    reject=(board/"serial.log").read_text(errors="replace")
    check(json.loads((board/"args.json").read_text())==legacy.arguments(work,"Board") and
          reject.count(legacy.REJECT)==1 and legacy.ENTRY not in reject and
          "B28 BEGIN" not in reject and "EBS_ATTEMPT_ONCE" not in reject,"wrong CPU not refused")
    d=work/"Qemu"
    check(json.loads((d/"args.json").read_text())==arguments(work) and
          json.loads((d/"block.json").read_text())==[],"ArmVirt profile")
    image=legacy.binary(work,"Qemu").read_bytes()
    check((d/"loaded.text").read_bytes()==executable(image)[1],"runtime .text mismatch")
    log=(d/"serial.log").read_text(errors="replace")
    base=base_address(log,image)
    tags=re.findall(r"^B28 ([A-Z_]+)",log,re.M)
    check(tags=="""BEGIN ARCH_OK COUNTER_OK IMAGE_OK ALLOC_OK GOP_OK FRAME REGION TILE BACKUP_OK
            BLT_WRITE_BEGIN BLT_WRITE_OK BLT_READ_OK RAW_OK DWELL_BEGIN DWELL_OK STACK_BEGIN GATE
            FINAL EBS_ATTEMPT_ONCE EBS_SUCCESS RETAINED POST_RETAIN_DWELL POST_CHANGE_BEGIN MARKER
            POST_MARKER_MEMORY_PASS""".split(),"stage order")
    a,c,b=(record(d,s) for s in ("pre","cyan","post"))
    check((a.fb,a.fmt,a.pitch*4,a.width,a.height,32)==frame(log) and a.state==1 and not a.negative
          and a.image==base and a.tile==report["labels"]["virt"] and not a.post_daif and
          (a.midr,a.mpidr,a.hz,a.el)==(0x411fd070,0x80000000,62500000,4) and
          0x40000000<=a.alloc<=0x80000000-48*4096 and
          (a.alloc+48*4096<=base or base+a.size<=a.alloc),"observation identity")
    sites=report["sites"]["Qemu"]
    rows=[json.loads(line) for line in (d/"steps.jsonl").read_text().splitlines()]
    check([row["site"] for row in rows]==list(sites),"incomplete or reordered sampling")
    regs={}
    exited=False
    takeover=report.get("takeover",False)
    for row in rows:
        name=row["site"]
        r=regs[name]=core(row)
        if name=="returned":
            exited=True
        observed=c.post_daif if exited else a.pre_daif
        if takeover and name in ("returned","raw_read","entry_mask"):
            observed=regs["returned"][33]&0x3c0
        check(r[32]==base+sites[name] and a.alloc+40*4096<=r[31]<a.alloc+48*4096 and not r[31]%16
              and r[33]&0x3cf==observed|5,name+" CPU")
        if name in ("captured","violet_done","retention","cyan_done","rechecked","rewrite","rewritten"):
            check(r[0]&255==1,name+" refused")
    for name,phase in (("violet",0),("cyan",1)):
        r=regs[name+"_begin"]
        check(r[0]==a.alloc and r[1]==phase and a.alloc+40*4096<=r[2]<=a.alloc+48*4096-8 and
              (d/(name+"_done.count")).read_bytes()==(2124).to_bytes(8,"little"),name+" count")
    key,n,stride,version=struct.unpack("<3QI4x",(d/"header.bin").read_bytes())
    desc=(d/"mapped.bin").read_bytes()
    check(regs["worker"][0]==a.alloc and regs["map"][8]==16384 and regs["mapped"][0]==0 and
          regs["map"][1]==a.alloc+0x2948 and regs["map"][2]==a.alloc+0x128 and
          len(desc)==16384 and version==1 and 0<n<=256 and 40<=stride<=64 and stride%8==0 and
          regs["exit"][1]==key and regs["returned"][0]==0,"real map key or EBS status")
    fingerprint=fnv(b"".join(desc[i:i+4]+desc[i+8:i+40] for i in range(0,n*stride,stride)))
    check(f"B28 GATE FF {n:04X} {fingerprint:016X}" in log.splitlines() and fingerprint and
          c==a._replace(final_hash=fingerprint,post_daif=c.post_daif) and c.post_daif&0xc0==0xc0
          and b==c._replace(state=2,tick=b.tick) and b.tick>a.tick+10*a.hz,"post-exit gates")
    timer=regs["dwell_end"]
    ticks=timer[12]-timer[10]
    check(timer[8]==a.hz and a.hz<=ticks<2*a.hz,"cyan hold time")
    final=None
    if report.get("phase_code"):
        final,=struct.unpack("<Q",(d/"final_daif.bin").read_bytes())
        check(final == regs["violet_begin"][33]&0x3c0, "final DAIF drift")
        report["final_daif"]=hex(final)
    raw=None
    if takeover:
        raw=check_entry(d,regs,c)
        report["return_daif"]=hex(raw)
        report["entry_daif"]=hex(c.post_daif)
    evidence,violet,changed=screens(d,log,a.tile,a,b,final,raw)
    check(f'B28 FINAL {regs["exit"][31]-a.alloc:016X} {violet}' in log.splitlines(),"violet signature")
    report.update(qemu=evidence,scope="Only the ArmVirt twin ran the accepted path",
                  physical_handoff="HOLD",boot_demonstrated=False,physical_execution=False,
                  wrong_cpu="REJECTED",direct_stores=13464,changed_pixels=changed,
                  stores_by_stage={"violet":2124,"cyan":2124,"orange":9216},
                  cyan_ticks=ticks,ebs_status=hex(regs["returned"][0]),final_map_rows=n)
    report["files"]={str(p.relative_to(work)):sha(p) for folder in (board,d)
                     for p in sorted(folder.iterdir()) if p.is_file()}
    return report


def verify_saved(work):
    report=replay(work)
    check(report==json.loads((work/"review.json").read_text()),"record drift")
    print("ArmVirt replay verified",report["binaries"]["Board"]["sha256"],"physical handoff HOLD")


if __name__=="__main__":
    verify_saved(Path(sys.argv[1]).resolve())
