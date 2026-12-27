"""Observe real ArmVirt ramfb output. The observer never writes guest memory."""
import json
import re
import struct
from pathlib import Path
import sys

from entry import check, digest, emit

VIDEO = struct.Struct("<6Q")
COMMAND = b"-noprogress vc-text=1 -v\0"
WIDTH, HEIGHT, STRIDE = 800, 600, 3200


def frame(serial):
    def one(label, fmt):
        values, = re.findall(r"^B28 "+label+" "+fmt+"$",serial,re.M)
        return tuple(int(v,16) for v in values.split())
    w,h,s,fmt=one("FRAME",r"([0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{2})")
    pa,tile=one("TILE",r"([0-9A-F]{16} [0-9A-F]{16})")
    region=one("REGION",r"([0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4} [0-9A-F]{4})")
    check((w,h,s*4,fmt)==(WIDTH,HEIGHT,STRIDE,1) and region==(352,252,96,96) and
          not pa%4096 and 0x40000000<=pa<=0x48000000-STRIDE*h and
          tile==pa+region[1]*STRIDE+region[0]*4,"unexpected QEMU GOP")
    return pa,1,s*4,w,h,32


def expected(out, serial, buf, off, command=COMMAND):
    # Reconstruct the firmware's expected output on the host only after it
    # consumes IMAGE.BIN. Compare the whole payload against guest RAM next.
    fb=frame(serial)
    inp=bytes(buf[off:off+0x480])
    check(not any(inp[0x28:0x58]) and inp[0x6c:0x46c]==command.ljust(1024,b"\0"),
          "unsafe input video")
    (out/"boot_args.input").write_bytes(inp)
    VIDEO.pack_into(buf,off+0x28,*fb)
    blob=buf[off:off+0x480]
    (out/"boot_args.bin").write_bytes(blob)
    layout=json.loads((out/"layout.json").read_bytes())
    layout.update(boot_args_sha256=digest(blob),efi_input_sha256=digest(inp),video=list(fb))
    emit(out/"layout.json",layout)
    return fb


def capture(q,out,fb,stage):
    check(q.call("query-status")["running"] is False,"running scanout")
    pa,_,stride,_,h,_=fb
    q.call("pmemsave",val=pa,size=stride*h,filename=str(out/(stage+".bgrx")))
    q.call("screendump",filename=str(out/(stage+".ppm")))
    if stage in ("pre-EBS","stop"):
        q.call("screendump",filename=str(out/(stage+".png")),format="png")
    print("scanout",stage,digest((out/(stage+".ppm")).read_bytes())[:16],flush=True)

ABI = {"_unixnu_kernel_stack_shift":4, "_PAGE_SHIFT_CONST":4, "_kernel_stack_size":8,
       "_kernel_stack_mask":8, "_stack_addr_mask":8, "_vm_kernel_slide":8,
       "_page_size":8, "_page_mask":8}
VC = {"_vinfo":96, "_gc_enabled":4, "_gc_acquired":4, "_gc_buffer_columns":4, "_gc_buffer_rows":4,
      "_gc_buffer_size":4, "_gc_buffer_characters":8, "_gc_x":4, "_gc_y":4, "_console_mirror":1}
VISIT = ("_machine_stack_attach", "_PE_create_console", "_initialize_screen", "_gc_enable", "_vc_paint_char")


def symbols_for(data,meta):
    import advance
    extra=(*ABI,*VC,*VISIT,"_iso_font")
    table=advance._load_symbols(data,header=meta.get("kernel_header_offset",0),extra=extra)
    return {k:table[k] for k in extra}


def record_console(mem,syms):
    values={k:mem.read(syms[k],size,"vc."+k) for k,size in VC.items()}
    def number(k):
        return int.from_bytes(values[k],"little")
    if number("_gc_buffer_size")==3700 and number("_gc_buffer_characters"):
        mem.read(number("_gc_buffer_characters"),3700,"vc.characters")
    mem.read(syms["_iso_font"],4096,"vc.font")
    return values


class Monitor:
    def __init__(self,data,meta,fb,profile=None,platform_io=None):
        from chain import timebase
        self.timers=timebase.addresses(data,meta) if profile else None
        self.samples={}
        self.syms=symbols_for(data,meta)
        self.stops={self.syms[k]:k for k in VISIT}
        self.platform_io=platform_io
        self.bsd=bool(platform_io and platform_io.mapping and platform_io.mapping.plain)
        self.matched={}
        self.cpu=None
        if platform_io:
            self.stops.update({pc:k for k,pc in platform_io.sites.items()})
        self.watch_events=[]
        if self.timers:
            self.stops.update({self.timers[k]:k for k in timebase.WATCH})
        self.fb=fb
        self.slot=None
        if "kernel_header_offset" in meta:
            # No fixed KC virtual address. Resolve the declared import from
            # the exact candidate's own indirect symbol table.
            sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"offline"))
            from stack_abi import Mach, ROOTS, page_import
            kc=Mach(data,0,12)
            self.slot=page_import(Mach(data,kc.files[ROOTS[1]][1],11))

    def record_stops(self,stage,watch):
        from chain import timebase
        if self.timers and stage!="vm_return":
            self.watch_events.append(dict(stop=stage,armed=timebase.armed(watch)))

    def inspect(self,stage,mem,regs):
        if self.cpu:
            self.cpu.check_stop(stage,regs,(mem.out/(stage+".txt")).read_text(),mem)
        if self.platform_io:
            self.platform_io.check_stop(stage,regs,(mem.out/(stage+".txt")).read_text(),mem)
        from chain import timebase
        if self.bsd and stage in timebase.WATCH:
            self.matched[stage]=timebase.sample(mem,self.timers,mem.g.read("cpsr"))
        if self.timers and stage in (*timebase.STAGES,"_bsd_init"):
            self.samples[stage]=timebase.sample(mem,self.timers,mem.g.read("cpsr"))
        if stage in ("_kernel_bootstrap_thread","_InitIOKit","_img4_interface_register","_panic","_bsd_init"):
            for k,size in ABI.items():
                mem.read(self.syms[k],size,"abi."+k)
            if self.slot is not None:
                mem.read(self.slot,8,"abi.amfi_stack_slot")
        extra=self.bsd and stage=="_trust_cache_runtime_init"
        if stage in ("_panic","_bsd_init") or extra:
            values=record_console(mem,self.syms)
            va=struct.unpack_from("<Q",values["_vinfo"],16)[0]
            for label,off in (("first",0),("last",HEIGHT*STRIDE-32)):
                mem.read(va+off,32,"vc."+label)
        if stage in ("_gc_enable","_img4_interface_register") or extra:
            capture(mem.q,mem.out,self.fb,stage)


def check_frame(folder,stage):
    raw=(folder/(stage+".bgrx")).read_bytes()
    ppm=(folder/(stage+".ppm")).read_bytes()
    prefix=b"P6\n800 600\n255\n"
    pix=ppm[len(prefix):]
    check(ppm.startswith(prefix) and len(raw)==STRIDE*HEIGHT and len(pix)==WIDTH*HEIGHT*3,
          "scanout raster size")
    check(all(pix[k::3]==raw[2-k::4] for k in range(3)), "scanout and guest RAM differ at "+stage)
    return pix


def check_tile(pix):
    # B28 verifies a centered 96x96 checkerboard with a four-pixel green border.
    for y in range(96):
        for x in range(96):
            i=((252+y)*WIDTH+352+x)*3
            rgb=(0,255,0) if min(x,y)<4 or max(x,y)>=92 else (
                (255,0,255) if (y//24+x//24)%2 else (0,255,255))
            check(pix[i:i+3]==bytes(rgb),"B28 pre-EBS tile mismatch")


def glyphs(pix,chars,font,cursor):
    # Reconstruct only the pixel tests from the guest's own ISO font and
    # character backing store. Pixel bit order follows video_console.c.
    check(len(chars)==3700 and len(font)==4096 and all(32<=c<127 for c in chars),"invalid console cells")
    mono=pix[0::3]
    check(len(mono)==WIDTH*HEIGHT and mono==pix[1::3]==pix[2::3] and set(mono)=={0,255},
          "expected a monochrome text console")
    check(not any(mono[592*WIDTH:]),"unexpected pixels below console")
    patterns=[bytes(255 if v&(1<<j) else 0 for j in range(8)) for v in range(256)]
    for n,c in enumerate(chars):
        row,col=divmod(n,100)
        mask=255 if (col,row)==cursor else 0
        for line in range(16):
            offset=(row*16+line)*WIDTH+col*8
            check(mono[offset:offset+8]==patterns[font[16*c+line]^mask],
                  "console glyph mismatch at cell "+str(n))
    return [chars[i:i+100].decode("ascii").rstrip() for i in range(0,len(chars),100)]


def verify_input(folder,blob,layout,serial,command=COMMAND):
    fb=frame(serial)
    inp=(folder/"boot_args.input").read_bytes()
    check(len(inp)==len(blob)==0x480 and not any(inp[0x28:0x58]) and
          digest(inp)==layout["efi_input_sha256"] and list(fb)==layout["video"] and
          inp[:0x28]+VIDEO.pack(*fb)+inp[0x58:]==blob and
          layout["command_line"]==command[:-1].decode("ascii") and
          blob[0x6c:0x46c]==command.ljust(1024,bytes(1)), "GOP handoff drift")
    return fb


def verify_display(folder,fb,mem,syms,buf,base,stages,logs,fileset,*,checkpoint=False):
    endpoint = "_bsd_init" if "_bsd_init" in stages else "_panic"
    stamp = "_trust_cache_runtime_init" if checkpoint else "stop"
    required=("_PE_create_console","_initialize_screen","_machine_stack_attach","_load_context",
              "_kernel_bootstrap_thread","_gc_enable","_vc_paint_char",endpoint)
    check([s for s in stages if s in required]==list(required),"display startup order")
    pix=check_frame(folder,"pre-EBS")
    check_tile(pix)
    for stage in ("entry","arm_vm_init","_gc_enable"):
        check(check_frame(folder,stage)==pix,"GOP not retained at "+stage)
    final=check_frame(folder,stamp)
    check(final!=pix,"no framebuffer takeover")
    if fileset:
        middle=check_frame(folder,"_img4_interface_register")
        check(middle!=pix and middle!=final,"no change across Image4 registration")
    values=record_console(mem,syms)
    def val(k):
        return int.from_bytes(values[k],"little")
    v=values["_vinfo"]
    va=struct.unpack_from("<Q",v,16)[0]
    check(struct.unpack_from("<4I",v)==(HEIGHT,WIDTH,32,STRIDE) and
          struct.unpack_from("<Q5I",v,64)==(fb[0],37,100,STRIDE,1,0),"kernel video geometry")
    check((val("_gc_enabled"),val("_gc_acquired"),val("_console_mirror"),
           val("_gc_buffer_columns"),val("_gc_buffer_rows"),val("_gc_buffer_size"))==
          (1,1,1,100,37,3700),"inactive console")
    physical=(folder/(stamp+".bgrx")).read_bytes()
    for label,off in (("first",0),("last",HEIGHT*STRIDE-32)):
        key="vc."+label
        check(mem.read(va+off,32,key)==physical[off:off+32] and
              int(mem.items[key]["pages"][0]["pa"],16)==fb[0]+off,"framebuffer mapping")
    cursor=val("_gc_x"),val("_gc_y")
    check(cursor[0]<100 and cursor[1]<37,"cursor bounds")
    chars=mem.read(val("_gc_buffer_characters"),3700,"vc.characters")
    font=mem.read(syms["_iso_font"],4096,"vc.font")
    offset=syms["_iso_font"]-base
    check(0<=offset<=len(buf)-4096 and font==buf[offset:offset+4096],"wrong kernel font")
    rows=glyphs(final,chars,font,cursor)
    # Full unwrapped lines also seen in independent msgbuf captures.
    lines=[s for s in rows if len(s)>=24 and s in logs["msgbuf_tail"]]
    check(len(set(lines))>=3,"too few independent log matches")
    if fileset:
        check("Security policy loaded: AppleImage4 hooks (AppleImage4)" in lines,
              "Image4 policy missing from screen")
    if endpoint == "_bsd_init":
        check("Security policy loaded: Apple Mobile File Integrity (AMFI)" in lines,
              "AMFI policy missing from screen")
        if not checkpoint:
            check("IOServicePH::kIOMessageSystemCapabilityChange: did 0xf->0xf" in lines,
                  "missing IOKit power transition")
    print("QEMU GOP retained through gc_enable, 3700 console cells verified,",len(lines),"matching log lines")
    return rows,lines
