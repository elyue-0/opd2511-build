"""Lab-only inspection for the pinned 26C5035r filesets. Never change guest pointers."""
import json
import struct
from adt import LINK, WINDOW, BLOCK, digest, check
from kernel_audit import _boot_tcr, audit_kernel

BUNDLES = {"com.apple.security.AppleImage4","com.apple.driver.AppleMobileFileIntegrity",
           "com.apple.iokit.CoreAnalyticsFamily","com.apple.iokit.IOCryptoAcceleratorFamily",
           "com.apple.kec.corecrypto","com.apple.kext.CoreTrust","com.apple.security.Image4"}
STORAGE = {"com.apple.filesystems.apfs", "com.apple.iokit.IOStorageFamily",
           "com.apple.driver.AppleEffaceableStorage"}
STORAGE_SHA = "d9adefc68a57694fb44e8f86d4ab80947b3b26199ca0d93e5689945fcfff2d04"
COMPRESSION = "8b7da3bcbc524d070564c74a03084d75c1ad35ff51c1ea22d12a01f783a60ab8"
ZLIB = "com.apple.AppleFSCompression.AppleFSCompressionTypeZlib"
STORAGE_INPUTS = {
    COMPRESSION: ("17e4266d0fde2414db3f6cbe049fa1d4ad83cf7763cac1ccb9f931e3917c9fb2",
                  "8ae7f35cf5b0754d7cc13f57c0aa614e3c6f4971"),
    STORAGE_SHA: ("3986b1308c3f79f3be26ca8582b0632a0b4b11ed0c03de784e02432c4d1efcdf",
                  "7520d451c94a0e16ddf5382e87fa5a146e0f8069"),
    "78d1b44e5ee750c3842ca9808468bf0f6ed487576a33b324f19b1c339f656c29":
        ("17e4266d0fde2414db3f6cbe049fa1d4ad83cf7763cac1ccb9f931e3917c9fb2",
         "8ae7f35cf5b0754d7cc13f57c0aa614e3c6f4971"),
}
STOCK = "d1003b5143ffd88439b4d45b6017f587171cfe6855660bed05370a2ea5db9fe9"


def audit_collection(path, data, *, measured=False):
    import advance
    from run import load_symbols
    folder=path.parent
    record=json.loads((folder/"kernel.json").read_text())
    summary=json.loads((folder/"summary.json").read_text())
    check(record["candidate_written"] and record["mapping_complete"] and not record["allow_missing"]
          and not record["stub_symbol"] and not record["stubbed"] and not record["missing"]
          and record["page_size"]==4096 and summary["status"]=="MAPPED_ONLY"
          and digest(data)==record["candidate_sha256"]==summary["candidate_sha256"]
          and record["inputs"]["kernelcache_sha256"]==summary["stock_sha256"]==STOCK,
          "unqualified offline pairing")
    original=audit_kernel(folder/"mach.development.bcm2837.unstripped.noctf")
    check(original["sha256"]==record["inputs"]["native_sha256"]==summary["native_sha256"] and
          original["lc_dyld_chained_fixups_bytes"],"native collection origin")
    def read(fmt,pos):
        return struct.unpack_from("<"+fmt,data,pos)
    def commands(pos,kind):
        magic,cpu,sub,ft,n,z,flags,_=read("8I",pos)
        check((magic,cpu,sub,ft)==(0xfeedfacf,0x100000c,0xc0000002,kind)
              and (kind==12 or flags&0x80000000),"wrong fileset header")
        p=pos+32
        end=p+z
        check(0<n<=128 and end<=len(data),"header bounds")
        for _ in range(n):
            c,l=read("2I",p)
            check(l>=8 and l%8==0 and p+l<=end,"command size")
            yield c,p,l
            p+=l
        check(p==end,"command end")
    def entry(p,n):
        check(n==288 and read("II",p+8)==(6,68),"thread state")
        return read("Q",p+16+32*8)[0]
    members={}
    rows=[]
    pcs=[]
    fixups=[]
    for c,p,n in commands(0,12):
        if c==25:
            name,va,size,off,fs,_,prot=read("16s4Q2I",p+8)
            check(fs==size and va==LINK+off and off%4096==0 and 0<size<=len(data)-off,"nonlinear range")
            rows.append((off,size,prot,name.rstrip(bytes(1))))
        elif c==0x80000035:
            va,fo,i=read("QQI",p+8)
            check(32<=i<n and LINK+fo==va and fo+32<len(data),"member offset")
            name=data[p+i:p+n].partition(bytes(1))[0].decode()
            check(name not in members, "duplicate member")
            members[name]=fo
        elif c==5:
            pcs.append(entry(p,n))
        elif c==0x80000034:
            fixups.append(read("II",p+8))
    bundles = BUNDLES
    measured_scope = None
    profiles = STORAGE_INPUTS
    five_roots = (COMPRESSION,)
    if measured:
        from policy_restore import measured as strict
        layout = strict.select(record["candidate_sha256"])
        measured_scope = strict.provenance(path, data, profile=layout)
        profiles = {layout.apfs: (layout.build.noctf, layout.build.revision)}
        five_roots = (layout.apfs,)
    if record["candidate_sha256"] in profiles:
        extra = [ZLIB] if record["candidate_sha256"] in five_roots else []
        check(summary["roots"] == ["com.apple.security.AppleImage4", "com.apple.driver.AppleMobileFileIntegrity",
                                    "com.apple.filesystems.apfs", "com.apple.iokit.IOStorageFamily",*extra] and
              summary["root_count"] == 4+len(extra) and (summary["native_sha256"], summary["revision"]) ==
              profiles[record["candidate_sha256"]] and
              record["personalities_dropped"] == ["com.apple.iokit.CoreAnalyticsFamily", "com.apple.security.Image4"],
              "unreviewed storage profile")
        bundles = BUNDLES | STORAGE | set(extra)
    check(set(members)==bundles|{"com.apple.kernel"} and set(record["closure"])==bundles|
          {"com.apple.kpi."+n for n in ("bsd","dsep","iokit","libkern","mach","private","unsupported")},
          "unexpected collection members")
    check(len(data)<WINDOW-BLOCK and rows[0][0]==0 and rows[0][3]==b"__TEXT","outer header")
    end=0
    holes=[]
    for off,size,_,_ in sorted(rows):
        check(off>=end,"overlapping segments")
        if off>end:
            # Only LC_SEGMENT_64 ranges are loaded. Old bytes in a retired
            # region of the stock file must stay outside the mapped payload.
            holes.append([end,off])
        end=off+size
    check(end==len(data),"unmapped bytes")
    (fo,sz),=fixups
    check(fo+sz<=end and read("I",fo)[0]==0 and read("I",fo+16)[0]==0,"unrecognized chains")
    table=fo+read("I",fo+4)[0]
    check(read("I",table)[0]==len(rows) and fo+28<=table<=fo+sz-4*(len(rows)+1),"chain count")
    total=0
    previous_end=0
    for i,(off,size,_,_) in enumerate(rows):
        delta=read("I",table+4+4*i)[0]
        if not delta:
            continue
        where=table+delta
        length,page,fmt,base,_,pages=read("IHHQIH",where)
        check(where+length<=fo+sz and page==16384 and fmt==8 and off==base and
              length==22+2*pages and pages*page<=size,"bad chain descriptor")
        for j in range(pages):
            start=read("H",where+22+2*j)[0]
            if start==0xffff:
                continue
            slot=off+page*j+start
            while True:
                check(slot%4==0 and slot<off+page*(j+1) and slot+8<=off+size,"slot bounds")
                check(slot>=previous_end,"overlapping pointers")
                previous_end=slot+8
                word=read("Q",slot)[0]
                dest=word&0xffffffff
                check(dest<end and not any(lo<=dest<hi for lo,hi in holes),"pointer outside mapped ranges")
                total+=1
                step=(word>>51)&2047
                if not step:
                    break
                slot+=4*step
    stats=record["statistics"]
    check(total==stats["native_chain_sites"]+stats["kext_chain_sites_kept"],"fixup count drift")
    h=members["com.apple.kernel"]
    nested=list(commands(h,2))
    check(nested[0][0]==25 and read("16sQ",nested[0][1]+8)==(b"__TEXT".ljust(16,bytes(1)),LINK+h),
          "kernel header slide")
    for c,p,n in nested:
        if c==5:
            pcs.append(entry(p,n))
        elif c==2:
            syms,num,strings,length=read("4I",p+8)
            check(syms+num*16<=end and strings+length<=end and num==original["symbols"],"symbol table")
    extra=advance.EXTRA+("__start","_start_first_cpu","_unixnu_kernel_stack_shift")
    symbols=load_symbols(data,header=h,extra=extra)
    pc=symbols["__start"]
    start=symbols["_start_first_cpu"]
    check(pcs==[pc,pc],"root and kernel entry")
    code,= [(off,size) for off,size,prot,_ in rows if prot&4]
    check(all(code[0]<=v-LINK<sum(code) for v in (pc,start,symbols["_arm_init"])),"cold code range")
    insn=read("I",pc-LINK)[0]
    check(insn>>26==5 and pc+4*((insn&0x3ffffff)^0x2000000)-4*0x2000000==start,"entry branch")
    tcr,msr=_boot_tcr(data,start-LINK,sum(code))
    check(hex(tcr)==original["boot_tcr"],"boot TCR drift")
    check(read("I",symbols["_unixnu_kernel_stack_shift"]-LINK)[0]==14,"initial stack ABI")
    result = dict(status="QEMU_FILESET_LAYOUT_ONLY",sha256=digest(data),image_base=hex(LINK),
                entry_va=hex(pc),first_cpu_va=hex(start),arm_init_va=hex(symbols["_arm_init"]),
                tcr_write_va=hex(LINK+msr),boot_tcr=hex(tcr),kernel_header_offset=h,fixups=total,unmapped_ranges=holes,
                segments=len(rows),members=sorted(members),physical_handoff="HOLD",boot_demonstrated=False)
    if measured_scope is not None:
        result["strict_measurement"] = measured_scope
    return result, symbols
