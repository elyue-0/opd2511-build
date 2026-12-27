"""Replay the diskless EFI -> XNU cold probe from independent saved evidence."""
import json
import re
import struct
from entry_board.run import (address, arguments, markers, digest, read, check, entry_paths,
                             entry_poc, kernel, tcg, probe, PREFIX, CONTEXT_BYTES, PLANE_BYTES)
from entry_telemetry import pair
from telemetry_ladder import takeover
from telemetry.optical import raster


def registers(d, name, pc=None):
    vals = {k:int(v,16) for k,v in read(d/(name+".json")).items()}
    raw = (d/(name+".txt")).read_text()
    for k in ("pc","sp","cpsr","x0","x1","x20","x21","x22","x23","x24","x25","x26","x30"):
        label = f"X{int(k[1:]):02}" if k.startswith("x") else "PSTATE" if k=="cpsr" else k.upper()
        sample, = re.findall(r"\b"+label+r"=([0-9a-fA-F]+)",raw)
        check(int(sample,16)==vals[k],"inconsistent monitor sample "+name)
    check(pc is None or vals["pc"]==pc, "wrong stop "+name)
    return vals


def memory_map(d, key, alloc, base, size, plane, r, *, context_bytes=CONTEXT_BYTES):
    data = (d/"map.bin").read_bytes()
    actual,n,stride,version = struct.unpack_from("<3QI",data)
    check(actual==key and version==1 and 0<n<=256 and 40<=stride<=64 and stride%8==0 and
          len(data)==32+256*40+16384 and n*stride<=16384, "wrong final key or map")
    occupied=[]
    fnv=0xcbf29ce484222325
    for i in range(n):
        raw = 32+256*40+i*stride
        row = struct.unpack_from("<I4x4Q",data,raw)
        check(row==struct.unpack_from("<I4x4Q",data,32+i*40), "descriptor copy drift")
        kind,pa,va,pages,flags = row
        end = pa+pages*4096
        check(pa%4096==va%4096==0 and pa<end<1<<64 and
              all(pa>=b or end<=a for a,b,*_ in occupied), "inconsistent descriptors")
        occupied.append((pa,end,kind,va,flags))
        for v in struct.pack("<I4Q",*row):
            fnv=((fnv^v)*0x100000001b3)&0xffffffffffffffff
    win = r["pa"]-PREFIX
    limit = r["pa"]+probe.WINDOW
    inv = win ^ 0xffffffffffffffff
    check(struct.unpack("<5Q",(d/"ownership.bin").read_bytes())==
          (win,r["pa"],limit,win,inv),"allocation record")
    for a,b,kind in ((base,base+size,1),(alloc,alloc+context_bytes,2),
                     (plane,plane+0x300000,0),(win,limit,2)):
        check((a,b,kind,0,8) in occupied, "unconfirmed ArmVirt memory range "+hex(a))
    return n,fnv


def screens(d, label, log_id):
    # Cross-check the RAM plane and actual QEMU display sink, all pixels.
    stages=("green","violet","cyan","orange","after")
    green=(d/"green.bgrx").read_bytes()
    check(len(green)==PLANE_BYTES,"plane size")
    for s in stages:
        raw=(d/(s+".bgrx")).read_bytes()
        w,h,rgb=raster(d/(s+".png"))
        check((w,h)==(800,600) and len(raw)==PLANE_BYTES and raw[3::4]==green[3::4], "plane format or X")
        for y in range(h):
            offset=y*tcg.STRIDE
            row=raw[offset:offset+tcg.STRIDE]
            expected=bytearray(3*w)
            for channel in range(3):
                expected[channel::3]=row[2-channel::4]
            check(b"".join(bytes(rgb(x,y)) for x in range(w))==expected,
                  "scanout differs from framebuffer "+s)
            orig=green[offset:offset+tcg.STRIDE]
            if 252<=y<348:
                check(orig[:352*4]==row[:352*4] and orig[448*4:]==row[448*4:],"outside tile")
            else:
                check(row==orig,"outside tile row")
    sequence = takeover.sequence([takeover.inspect(d/(s+".bgrx"),label) for s in stages[:4]],label)
    before=d/"orange.bgrx"
    after=d/"after.bgrx"
    matched=pair.inspect(before,after,ebs_id=label,entry_id=log_id,
                         ebs_sha256=digest(before.read_bytes()), entry_sha256=digest(after.read_bytes()))
    check(matched["status"]=="EXACT" and matched["comparison"]["all_reserved_bytes_equal"],
          "screen pairing")
    return sequence,matched["entry_appearance"]


def verify(out,p,*,recorded=None):
    check(read(out/"paths.json")==json.loads(json.dumps(p["paths"])), "audit drift")
    for kind,pe in p["images"].items():
        cmd = arguments(pe,out,kind)
        if recorded is not None:
            # The immutable 57-file checkpoint predates relocation. Only
            # compare original command strings. Open files under the local root.
            local = str(p["work"].parents[2])+"/"
            cmd = [item.replace(local, str(recorded)+"/") for item in cmd]
        check(digest(pe.read_bytes())==p["expected"][kind] and read(out/kind/"block.json")==[] and
              read(out/kind/"args.json")==cmd, "unexpected VM "+kind)
    neg=(out/"Board/serial.log").read_text(errors="replace")
    check(neg.count("OPD_PANEL_WRONG_CPU_HOLD")==1 and "B28 BEGIN" not in neg and
          "OPD_XNU_COLD_DIAGNOSTIC" not in neg and "OPD_PANEL_PRE_EBS_HOLD" not in neg,
          "wrong-CPU control failed")
    d=out/"Qemu"
    log=(d/"serial.log").read_text(errors="replace")
    events=re.findall("^B28 (\\w+)",log,re.M)
    check(events=="""BEGIN ARCH_OK COUNTER_OK IMAGE_OK ALLOC_OK GOP_OK FRAME REGION TILE XNU_READY
    BACKUP_OK BLT_WRITE_BEGIN BLT_WRITE_OK BLT_READ_OK RAW_OK DWELL_BEGIN DWELL_OK STACK_BEGIN
    GATE FINAL EBS_ATTEMPT_ONCE EBS_SUCCESS RETAINED POST_RETAIN_DWELL POST_CHANGE_BEGIN MARKER
    POST_MARKER_MEMORY_PASS ORANGE_DWELL XNU_BRANCH""".split(), "boot trace")
    pe=p["images"]["Qemu"]
    base,size,plane=address(log,pe)
    (cyan,orange),text=markers(pe)
    check((d/"loader.text").read_bytes()==text,"code in memory")
    sites=p["paths"]["Qemu"]["sites"] | {"cyan_dwell":cyan,"orange_dwell":orange}
    stops=("worker","exit","raw","status","mask","post","cyan_dwell","orange_dwell")
    if p["guarded"]:
        stops=("worker","exit","raw","mask","vbar","status","post","cyan_dwell","orange_dwell")
    context_bytes=p["context_bytes"]
    regs={n:registers(d,n,base+sites[n]) for n in stops}
    c=regs["worker"]["x0"]
    gate=regs["exit"]
    before=regs["orange_dwell"]
    raw=regs["raw"]["cpsr"]&0x3c0
    check(c%4096==0 and regs["worker"]["sp"]==c+context_bytes-16 and read(d/"call.json")["x19"]==c,
          "owned stack or context")
    for name,z in regs.items():
        check(c+40*4096<=z["sp"]<c+context_bytes and not z["sp"]%16 and
              z["SCTLR"]&0x1005==0x1005 and z["TCR_EL1"]==gate["TCR_EL1"] and
              z["ESR_EL1"]==gate["ESR_EL1"],"inconsistent EFI state "+name)
    extra = {}
    if p["guarded"]:
        from entry_board import guarded
        extra["service_boundary"] = guarded.verify(d,p,base,c,regs,registers)
    else:
        check(all(regs[n]["x0"]==0 and regs[n]["cpsr"]&0x3c0==raw for n in ("raw","status","mask")) and
              regs["status"]["x20"]==regs["mask"]["x20"]==raw and regs["post"]["x1"]==raw and
              regs["post"]["x0"]==c and all(regs[n]["cpsr"]&0x3c0==0x3c0 for n in stops[5:]),
              "EBS status, first MRS or mask")
    r=p["r"]
    n,fingerprint=memory_map(d,gate["x1"],c,base,size,plane,r,context_bytes=context_bytes)
    check(f"B28 GATE FF {n:04X} {fingerprint:016X}" in log.splitlines() and
          f"B28 XNU_READY {r['pa']-PREFIX:016X} {r['entry']:016X}" in log.splitlines(),
          "UART and final map disagree")
    ids=p["meta"]["ids"]
    tag=ids["virt"]
    log_id=p["meta"]["log_ids"]["virt"]
    pre,post=[struct.unpack("<36Q",(d/(n+".bin")).read_bytes()) for n in ("pre","post")]
    check(pre[:6]==(1,tag,0,c,base,size) and pre[10:13]==(0xf0510,0x80000000,62500000) and
          pre[14:22]==(4,gate["SCTLR"],plane,0x300000,800,600,800,1) and not any(pre[34:]) and
          post[0]==2 and post[13]>pre[13]+10*pre[12] and post[25]==fingerprint and post[34:]==(0x3c0,raw)
          and all(pre[i]==post[i] for i in range(36) if i not in (0,13,25,34,35)), "EFI observation")
    words=[None,None,c,base,size,None,None,None,before["SCTLR"],before["TCR_EL1"]]
    initial=registers(d,"start",r["entry"])
    poc=entry_poc.validate(d,pe,words,r["args"],r["entry"],r["pa"]-PREFIX,
                           len(p["buf"])+PREFIX,initial,stack_pages=context_bytes//4096)
    check(int(poc["loaded_pc"],16)==base+sites["darwin"], "different DarwinEnter")
    sequence,last=screens(d,tag,log_id)
    check(sequence["return_daif"]==raw and sequence["worker_daif"]==gate["cpsr"]&0x3c0 and
          sequence["post"]["map_hash"]==fingerprint and sequence["pre"]["map_hash"]==pre[9] and
          sequence["pre"]["daif"]==pre[33], "optical and machine witnesses disagree")
    image,_=tcg.inputs(r,p["buf"],plane,log_id)
    cold=tcg.verify_firmware(d,r,plane,image,(d/"orange.bgrx").read_bytes(),label=log_id,
                             tcr=before["TCR_EL1"],esr=before["ESR_EL1"])
    kernel._check_context(d,r,p["review"]["memory"]["offsets"])
    # The chain decoder re-reads by path. The still-pair decoder is also
    # given a digest. Compare all bytes, decoded fields and both input modes.
    by_path, by_hash = cold["observation"].copy(), last.copy()
    check(by_path.pop("externally_pinned") is False and by_hash.pop("externally_pinned") is True and
          by_path == by_hash and
          last["entry"]["bootstrap_pagetables"]==r["root"],
          "entry record mismatch")
    return dict(status="ARMVIRT_EFI_XNU_COLD_PARK",images=p["expected"],kernel=p["review"]["audit"]["sha256"],
                control="Board image rejected ArmVirt CPU",blocks=0,efi_base=hex(base),
                window=hex(r["pa"]-PREFIX),context=hex(c),final_map_rows=n,final_key=gate["x1"],
                map_hash=hex(fingerprint),ebs_status=regs["raw"]["x0"],return_daif=hex(raw),
                cache=poc,stops={k:hex(v) for k,v in r.items()},entry=last["entry"],
                screens=["green","violet","cyan","orange","yellow"],l2_blocks_each=cold["l2_blocks_each"],
                table_sha256=cold["table_sha256"],tcr=hex(before["TCR_EL1"]),
                scope="Diskless TCG only. Terminal before enabling XNU translations or entering arm_init.",
                physical_handoff="HOLD",**extra)
