"""Read-only OPD2511 entry constraints. No PE, boot arguments or ADT output."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from physical import check as old
from physical.check import BLOCK, LINK, MAX, PAGE, WINDOW, need
from m1.kernel_audit import audit_kernel

WORK = ROOT.parent/"m1-work"
KERNEL = WORK/"kernel/52076903323/mach.opd2511.standalone"
KERNEL_SHA = "f9c8e4f5a2c50b4b5723ebd8371dbcdb6669dfdc74ac52e2d927ad55174e7b71"
ARCHIVE = Path("/mnt/e/OPD2511-rescue")
THIRD = WORK/"physical-ladder/run-homQYk4q"
PANEL = Path("/mnt/e/OPD2511/panel-d68e303d-once")
SEALED = Path("/mnt/e/OPD2511/evidence/takeover-d68e303d")
PREFIX = LINK % BLOCK
SPAN = WINDOW + PREFIX
LIMIT = 1 << 39
ALIGN = 16384
BOOT_TABLES = 34*PAGE
ARGS_BYTES = 0x480


def sealed(path, digest):
    b=path.read_bytes()
    need(hashlib.sha256(b).hexdigest()==digest, "changed evidence: "+path.name)
    return b


def third_observation():
    """Bind the supplied optical metadata to the exact analyzed build, never to live pages."""
    manifest=sealed(PANEL/"SHA256SUMS","b13eca921563c55d63013e6ebe65b5b40313a8dd7e48029426f816bb8aac10da")
    hashes={name:h for h,name in (line.split(maxsplit=1) for line in manifest.decode().splitlines())}
    r,f=[old.read(PANEL/k,hashes[k]) for k in ("result.json","frames.json")]
    review=old.read(THIRD/"review.json","1e6864758cc21f681a9105574720875daa3964b3a8f35c397e0198af710cab3e")
    release=sealed(SEALED/"SHA256SUMS",r["release_manifest_sha256"])
    pe=review["binaries"]["Board"]
    need(pe=={"sha256":r["efi_sha256"],"bytes":r["efi_bytes"]} and
         (pe["sha256"]+"  BoardPanelObserver.efi").encode() in release.splitlines(),"release identity")
    image=sealed(SEALED/"BoardPanelObserver.efi",pe["sha256"])
    label=review["labels"]["board"]
    need(len(image)==pe["bytes"] and image.count(struct.pack("<III",0x4d44504f,label,label^0xffffffff))==1
         and hex(label)==r["label"]=="0xd68e303d" and review["takeover"] is True and
         r["physical_attempts"]==1 and not r["remaining_attempts"] and not r["xnu_tested"],"observation scope")
    a=r["readings"]
    pair=f["payload_pair"]
    need(f["fixed_center_crosscheck"] and pair["physical_handoff"]=="HOLD" and
         a["daif_at_call"] is None and f["daif_at_exit_call"] is None and
         f["return_daif"]==int(a["first_after_return"],16) and
         f["retained_daif"]==int(a["after_mask_and_retention"],16),"return interpretation")
    for i,(k,h,d) in enumerate([("pre","first_map_hash","pre_daif"),("post","final_map_hash","after_mask_and_retention")],1):
        need(pair[k]==dict(stage=i,daif=int(a[d],16),mpidr=int(a["mpidr"],16),hz=a["counter_hz"],
                           map_hash=int(a[h],16),tile_id=label),"optical sample binding")
    return dict(label=r["label"],readings=a,calibrated=f["calibrated_pass"],
                fixed_center=f["fixed_center_crosscheck"],descriptor_rows_supplied=False,
                allocation_proven=False,xnu_tested=False)


def inspect_kernel(path, sha256):
    meta=audit_kernel(path,require_standalone=True)
    need(meta["sha256"]==sha256 and int(meta["image_base"],16)==LINK and
         meta["undefined"]==0 and meta["tg0_bytes"]==meta["tg1_bytes"]==PAGE,"M1 standalone identity")
    data=sealed(path,sha256)
    tcr=int(meta["boot_tcr"],16)
    need((tcr&63,tcr>>16&63,tcr>>14&3,tcr>>30&3,tcr>>32&7)==(25,25,0,2,2),"boot granule/IPS")
    # Mach-O file order diverges from VM order after sparse __DATA.
    p=32
    seg={}
    for _ in range(struct.unpack_from("<I",data,16)[0]):
        cmd,n=struct.unpack_from("<II",data,p)
        if cmd==0x19:
            name,va,size,fo,fs,_,prot=struct.unpack_from("<16s4Q2I",data,p+8)
            if size:
                off=va-LINK
                need(0<=off and off+size<=meta["vm_span"] and fs<=size and fo+fs<=len(data),"segment range")
                key=name.split(b"\0")[0].decode()
                need(key not in seg,"duplicate load segment")
                seg[key]=(off,size,fo,fs,prot)
        if cmd==2:
            syms,count,strings,_=struct.unpack_from("<4I",data,p+8)
        p+=n
    names={"__mh_execute_header","__start","_start_first_cpu","_arm_init","_bootstrap_pagetables",
           "_excepstack","_excepstack_top","_intstack","_intstack_top","_LowExceptionVectorBase"}
    found={}
    for i in range(count):
        index,typ,_,_,va=struct.unpack_from("<IBBHQ",data,syms+16*i)
        if typ&0xe!=0xe or data[strings+index:strings+index+1]!=b"_":
            continue
        start=strings+index
        name=data[start:data.index(b"\0",start)].decode(errors="replace")
        if name in names:
            need(name not in found,"duplicate boot symbol")
            found[name]=va-LINK
    need(set(found)==names and found["__mh_execute_header"]==0 and
         found["__start"]==int(meta["entry_offset"],16) and
         found["_arm_init"]==int(meta["arm_init_va"],16)-LINK,"kernel entry symbols")
    for k in ("__start","_start_first_cpu","_arm_init","_LowExceptionVectorBase"):
        need(any(off<=found[k] and found[k]+4<=off+fs and prot&4 for off,_,_,fs,prot in seg.values()),
             "non-executable entry: "+k)
    boot=found["_bootstrap_pagetables"]
    off,_,fo,fs,_=seg["__DATA_CONST"]
    file_at=fo+boot-off
    need(boot%PAGE==0 and off<=boot and boot+BOOT_TABLES<=off+fs and
         not any(data[file_at:file_at+BOOT_TABLES]),"initial bootstrap tables")
    off,size,_,_,prot=seg["__BOOTDATA"]
    spans=[(found[k],found[k+"_top"]) for k in ("_excepstack","_intstack")]
    need(prot&2 and all(off<=a<b<=off+size and not (a|b)%16 for a,b in spans) and
         sum(b-a for a,b in spans)==old.extent(old.merge(spans)),"initial stacks")
    return dict(sha256=sha256,file_bytes=len(data),vm_span=meta["vm_span"],boot_tcr=hex(tcr),
                ips_bits=40,identity_bits=39,table_bytes=BOOT_TABLES,offsets=found,
                segment_copy={k:dict(offset=o,source=f,copy=n,zero=s-n) for k,(o,s,f,n,_) in seg.items()})


def layout(meta, tree_bytes):
    """Offsets relative to W.Kernel. No external ramdisk or other input blobs."""
    need(type(tree_bytes) is int and 0<=tree_bytes<=0xffffffff and tree_bytes%4==0,"ADT length")
    args=(meta["vm_span"]+ALIGN-1)&-ALIGN
    tree=args+PAGE
    top=(tree+tree_bytes+ALIGN-1)&-ALIGN
    need(top<=WINDOW-BLOCK and top+2*PAGE<=WINDOW-PREFIX,"payload or first VM roots exceed initial mapping")
    return dict(boot_args_offset=args,adt_offset=tree if tree_bytes else 0,adt_va=LINK+tree if tree_bytes else 0,top_offset=top,
                initial_mapped_end=WINDOW-PREFIX,headroom=WINDOW-PREFIX-top)


def check_boot_args(meta, base, args_pa, args, tree_bytes):
    """Validate a supplied boot_args memory tuple only. This never certifies the ADT contents."""
    need(type(base) is int and 0<base<=LIMIT-SPAN and not base%BLOCK,"allocation geometry")
    kernel=base+PREFIX
    cfg=layout(meta,tree_bytes)
    need(len(args)==ARGS_BYTES and args_pa==kernel+cfg["boot_args_offset"] and
         struct.unpack_from("<HHI4Q",args)==(2,2,0,LINK,kernel,WINDOW,kernel+cfg["top_offset"]) and
         struct.unpack_from("<QI",args,0x60)==(cfg["adt_va"],tree_bytes) and
         struct.unpack_from("<Q",args,0x478)==(WINDOW,),"boot_args memory ABI")
    if not tree_bytes:
        need(not any(args[0x28:0x478]),"unexpected pre-MMU argument data")
    old.reservation(kernel,kernel+cfg["top_offset"],(base,SPAN))
    return cfg


def maps(archive):
    """Decode only the four existing map captures, with their original checksums."""
    h=old.read(old.B28/"evidence/reservation-adjudication.json",old.RANGES)["source_hashes"]
    first=old.read(old.B8/"bootenv.json",h["upload/bootenv.json"])
    def get(name,digest):
        return old.read(old.match(archive/"efi-test","usb-*/"+name+".json",digest),digest)
    return first["cpu"]["registers"],dict(
        bootenv=first["memory_map"],
        usb_memmap=get("memmap",h["upload/memmap.json"]),
        b12_pre=old.canary(get("ownedcanary",h["upload/ownedcanary.json"])),
        b11_pre=old.canary(get("alignedspan",old.B11)))


def eligible(rows, allowed, *, reserved=()):
    """Independent set of candidate allocation starts. No cross-descriptor joins."""
    need(len(reserved)<=512 and all(type(x) is type(y) is int and 0<=x<y<=MAX
                                    for x,y in reserved),"invalid exclusion")
    available=old.exclude(allowed,reserved)
    good=set()
    for lo,hi,kind,va,attr in rows:
        if kind!=7 or va not in (0,lo) or not attr&8 or attr&~0x101f:
            continue
        for x,y in available:
            start=(max(lo,x)+BLOCK-1)&-BLOCK
            last=min(hi,y,LIMIT)-SPAN
            good.update(range(start,last+1,BLOCK))
    return good


def bootstrap_pages(base):
    """Two 4 KiB roots and one L2 table per touched 1 GiB slot in each space."""
    need(type(base) is int and 0<base<=LIMIT-SPAN and not base%BLOCK,"identity range")
    def slots(start):
        return ((start+WINDOW-1)>>30)-(start>>30)+1
    pages=2+slots(base)+slots(LINK-PREFIX)
    need(pages*PAGE<=BOOT_TABLES,"bootstrap table capacity")
    return pages


def evaluate(archive=ARCHIVE,kernel=KERNEL,sha256=KERNEL_SHA,tree_bytes=None,*,reserved=()):
    need(sha256==KERNEL_SHA,"historical M1 reference")
    info=inspect_kernel(kernel,sha256)
    third=third_observation()
    shared,_,history=old.historical(archive)
    cpu,records=maps(archive)
    mmfr=int(cpu["ID_AA64MMFR0_EL1"],16)
    need(history["board_pa_bits"]>=info["ips_bits"] and mmfr>>28&15 in (0,1) and
         int(cpu["CURRENTEL"],16)==4 and int(cpu["MIDR_EL1"],16)==0x512f0021 and
         int(cpu["TCR_EL1"],16)==0x480803514 and int(cpu["SCTLR_EL1"],16)==0x30d0198d,
         "historical EL1/granule/PA")
    starts=set.intersection(*(eligible(old.decode(m),shared,reserved=reserved) for m in records.values()))
    pages=sorted(set(map(bootstrap_pages,starts)))
    return dict(scope="metadata only, no live allocation or physical ADT",physical_handoff="HOLD",
                allocation_authorized=False,boot_demonstrated=False,third=third,
                kernel=info,layout=None if tree_bytes is None else layout(info,tree_bytes),
                geometry=dict(prefix=PREFIX,allocation_bytes=SPAN,pages=SPAN//PAGE,kernel_window=WINDOW,
                              unmapped_tail=PREFIX,bootstrap_root_and_l2_pages=pages,
                              common_start_count=len(starts),below_4GiB=sum(a+SPAN<=1<<32 for a in starts)),
                history=history)


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tree-bytes",type=lambda s:int(s,0),help="exact byte length for geometry only")
    print(json.dumps(evaluate(tree_bytes=ap.parse_args().tree_bytes),indent=2))
