"""Pure host-side access model for the pinned cold logger and historical control.

Decode only the observed instruction subset. Registers, addresses and stores
are integers in Python. No guest is run and no physical pointer is accessed.
The proof obligation stops immediately before _opd_bootstrap_log, assuming
ordinary EL1 execution and no exception, trap or external interference.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from board_entry_memory import check as c
from board_entry_memory.check import need, old, PAGE, PREFIX, LINK, WINDOW, BLOCK, MAX
from m1.diagnostic import verify
from m1.kernel_audit import audit_kernel

KERNEL = c.WORK/"kernel/52109868284/mach.opd2511.entrylog"
DIGEST = "08f716faee828e879e0ea7f797e2475310988c4dc8da132ffd8cd3a8a5e75f51"
OLD_KERNEL = c.WORK/"kernel/52105531321/mach.opd2511.entrylog"
OLD_DIGEST = "00abb072bd1a630f0928121c39f2395816031c95818b6c36ea10709533a86031"
OLD_COLD = "177850896b6ad4f4fa1e8a29d8dbb8a209b7c64eb8961101ce21771e67925ce1"
COLD = "7f7074dde6a61e55297d9ef7a9c05e24b017cfba0f0b3f2034836b82a50127e7"
LEAF = 0x40000000000601
SYS = {0xd510109f:"OSLAR_EL1=xzr", 0xd5034fdf:"DAIFSet=15", 0xd518c000:"VBAR_EL1=x0",
       0xd5033fdf:"ISB",0xd51bd07f:"TPIDRRO_EL0=xzr", 0xd51bd05f:"TPIDR_EL0=xzr",
       0xd50041bf:"SPSel=1", 0xd50040bf:"SPSel=0", 0xd5033b9f:"DSB ISH"}
MASKS = {0x926b2000:0x3fe00000, 0x92409800:0x7fffffffff,
         0x92748c00:0xfffffffff000, 0x926b6800:0xffffffe00000}


def sx(val,n):
    return val-(1<<n) if val>>(n-1) else val


def material(kernel, digest, historical):
    need((digest==OLD_DIGEST)==historical,"old kernel requires explicit --historical")
    info = c.inspect_kernel(kernel,digest)
    d = verify(kernel,audit_kernel(kernel,require_standalone=True))
    need(d["file_sha256"]==digest, "diagnostic mismatch")
    if not historical:
        need(d.get("debug_lock_untouched") is True and d.get("cold_sha256")==COLD,
             "expected no debug lock writes and synchronized exception vectors")
    src = c.sealed(kernel,digest)
    offsets = {**info["offsets"],**d["offsets"]}
    code = info["segment_copy"]["__TEXT_EXEC"]

    def section(off,n):
        pos = off-code["offset"]
        need(pos>=0 and pos+n<=code["copy"] and off%4==0,"code extent")
        at = code["source"]+pos
        return src[at:at+n]

    vec = offsets["_LowExceptionVectorBase"]
    need(not vec%2048 and all(section(vec+128*i,4)==b"\0\0\0\x14" for i in range(16)),
         "low vector landing pads")
    start,first,end = (offsets[k] for k in ("__start","_start_first_cpu","_opd_bootstrap_log"))
    entry, = struct.unpack("<I",section(start,4))
    need(entry>>26==5 and start+4*sx(entry&0x3ffffff,26)==first,"cold branch")
    body = section(first,end-first)
    need(hashlib.sha256(body).hexdigest()==(OLD_COLD if historical else COLD), "unexpected pre-log instructions")
    words = {start:entry, **{first+4*i:w for i,(w,) in enumerate(struct.iter_unpack("<I",body))}}
    if not historical:
        need(words[first]==0xd5034fdf and 0xd510109f not in words.values() and
             words[first+20]==0xd518c000 and words[first+24]==0xd5033fdf,"cold system instructions")
    cfg = c.layout(info,0)
    flags, = struct.unpack_from("<I",src,24)
    need(not flags&0x80000000, "not the direct Mach-O path")
    return offsets, words, cfg["boot_args_offset"], flags


def expected(base,pool):
    """Independent reference: 128 leaf blocks per address space, ordered L2 pages."""
    out = {}
    next_table = pool+2*PAGE
    for root,start in ((pool,base),(pool+PAGE,LINK-PREFIX)):
        for delta in range(0,WINDOW,BLOCK):
            va = start+delta
            first = root+8*((va>>30)&511)
            if first not in out:
                out[first] = next_table|3
                next_table += PAGE
            second = (out[first]&-PAGE)+8*((va>>21)&511)
            out[second] = (base+delta)|LEAF
    need(next_table<=pool+c.BOOT_TABLES, "reference capacity")
    return out,(next_table-pool)//PAGE


def simulate(offsets, words, args, flags, base, *, size=WINDOW, bias=PREFIX):
    need(0<base<=c.LIMIT-c.SPAN and base%BLOCK==0,"allocation bound")
    need(bias==LINK%BLOCK and args%0x4000==0, "physical and argument alignment")
    k = base+bias
    pool = k+offsets["_bootstrap_pagetables"]
    end = offsets["_opd_bootstrap_log"]
    need(base<pool and pool+c.BOOT_TABLES<=k+args and k+args+0x4000<=base+WINDOW,"payload bound")
    loads = {(k+args+8,8):LINK, (k+args+16,8):k, (k+args+24,8):size,
             (k+args+0x470,8):0, (k+24,4):flags}
    x = [None]*31+[0]
    x[0] = k+args
    pc = offsets["__start"]
    stack,system,stores = {},[],{}
    flag_a = flag_b = select = None
    clear = 0
    seen = set()
    for _ in range(1600):
        if pc==end:
            break
        need(pc in words,"external or missing instruction")
        seen.add(pc)
        op = words[pc]
        rd,rn,rm = op&31,(op>>5)&31,(op>>16)&31
        mask = op&0xfffffc00
        here = pc
        pc += 4
        if op in SYS:
            system.append(SYS[op])
            if op==0xd518c000:
                need(x[0]==k+offsets["_LowExceptionVectorBase"] and not x[0]%2048, "VBAR address")
            if op in (0xd50041bf,0xd50040bf):
                select = (op>>8)&1
        elif op==0x9100001f:
            stack[select] = x[0]  # A value assignment, not a stack memory access.
        elif op&0xfc000000==0x14000000:
            pc = here+4*sx(op&0x3ffffff,26)
        elif op&0xff000010==0x54000000:
            cond = op&15
            need(cond in (0,1,2), "unknown branch condition")
            if (flag_a==flag_b,flag_a!=flag_b,flag_a>=flag_b)[cond]:
                pc = here+4*sx((op>>5)&0x7ffff,19)
        elif op&0xff000000==0x36000000:
            if not (x[rd]>>(op>>19&31))&1:
                pc = here+4*sx((op>>5)&0x3fff,14)
        elif op&0x9f000000==0x90000000:
            imm = ((op>>5&0x7ffff)<<2)|(op>>29&3)
            x[rd] = ((k+here)&-PAGE)+PAGE*sx(imm,21)
        elif op&0xff800000==0xd2800000:
            x[rd] = (op>>5&65535)<<(16*(op>>21&3))
        elif op&0xffe0fc00==0xaa000000:
            x[rd] = x[rn]|x[rm]
        elif mask in MASKS:
            x[rd] = x[rn]&MASKS[mask]
        elif op==0xb24a016b:
            x[11] |= 1<<54
        elif op&0xffc00000==0xd3400000:
            r,s = op>>16&63,op>>10&63
            need(s==63 or s+1==r,"unexpected bitfield")
            x[rd] = (x[rn]>>r) if s==63 else (x[rn]<<(64-r))&MAX
        elif op&0xffe0fc00==0x9a80b000:
            x[rd] = x[rn] if sx(flag_a,64)<sx(flag_b,64) else x[rm]
        elif op&0xff800000 in (0x91000000,0xf1000000) or op&0xffe00000 in (0x8b000000,0xcb000000,0xeb000000):
            a = x[rn]
            if op&0x10000000:
                b = (op>>10&4095)<<(12 if op&(1<<22) else 0)
            else:
                b = (x[rm]<<(op>>10&63))&MAX
            if op&(1<<29):
                flag_a,flag_b = a,b
            if rd!=31:
                x[rd] = (a-b if op&(1<<30) else a+b)&MAX
        elif op&0xffc00000 in (0xf9400000,0xb9400000):
            width = 8 if op&(1<<30) else 4
            key = (x[rn]+width*(op>>10&4095),width)
            need(key in loads,"unexpected data load")
            x[rd] = loads.pop(key)
        elif op==0xf8008420:
            # Closed form only for exactly STR post-index, SUBS #1, B.NE -8.
            need(not clear and x[:3]==[0,pool,c.BOOT_TABLES//8] and
                 words[pc]==0xf1000442 and words[pc+4]==0x54ffffc1, "table clear loop")
            clear = x[2]*8
            x[1] += clear
            x[2] = 0
            flag_a = flag_b = 1
            seen.update((pc,pc+4))
            pc += 8
        elif op in (0xf900014c,0xf800854c):
            addr = x[10]
            need(clear and pool<=addr<=pool+clear-8 and not addr%8 and addr not in stores,"unexpected table store")
            stores[addr] = x[12]
            if op==0xf800854c:
                x[10] += 8
        else:
            raise ValueError(f"unmodeled opcode {op:#x} at {here:#x}")
    else:
        raise ValueError("did not reach logger")
    skip = 0xd5033fdf if words[offsets["_start_first_cpu"]]==0xd510109f else 0xd510109f
    need(not loads and system==[v for p,v in SYS.items() if p!=skip], "load coverage or system register order")
    need(stack=={1:LINK+offsets["_excepstack_top"],0:LINK+offsets["_intstack_top"]} and
         x[30]==LINK+offsets["_arm_init"],"stack or LR arithmetic")
    need(x[20:27]==[k+args,0,LINK,k,WINDOW,pool,0],"log point register inputs")
    table,pages = expected(base,pool)
    need(stores==table and pages==c.bootstrap_pages(base),"translation entries")
    return pages,seen


def reject_controls(program, base):
    offsets,words,args,flags = program
    # Vary host-side assumptions only. No mutation of linked or staged bytes.
    cases = [
        (program,base+PAGE,{}),
        (program,base,dict(size=WINDOW-BLOCK)),
        (program,base,dict(bias=0)),
        ((offsets,words,args+PAGE,flags),base,{}),
        ((offsets,words,args,flags|0x80000000),base,{}),
        ((offsets,words,WINDOW,flags),base,{}),
    ]
    for name in ("_LowExceptionVectorBase","_bootstrap_pagetables","_arm_init","_intstack_top","_excepstack_top"):
        changed = dict(offsets)
        changed[name] += PAGE
        cases.append(((changed,words,args,flags),base,{}))
    for inputs,origin,kw in cases:
        try:
            simulate(*inputs,origin,**kw)
        except ValueError:
            continue
        raise ValueError("accepted inconsistent pre-log inputs")
    return len(cases)


def review(kernel=KERNEL, digest=DIGEST, *, historical=False):
    program = material(kernel,digest,historical)
    offsets,words,args,flags = program
    shared,_,history = old.historical(c.ARCHIVE)
    cpu,records = c.maps(c.ARCHIVE)
    observer = c.third_observation()
    starts = set.intersection(*(c.eligible(old.decode(m),shared) for m in records.values()))
    need(len(starts)==5964 and len({(p>>21)&511 for p in starts})==512,"historical coverage")
    midr = int(cpu["MIDR_EL1"],16)
    sctlr = int(cpu["SCTLR_EL1"],16)
    el1 = (int(cpu["ID_AA64PFR0_EL1"],16)>>4)&15
    tg4 = (int(cpu["ID_AA64MMFR0_EL1"],16)>>28)&15
    need(int(cpu["CURRENTEL"],16)==4 and midr==0x512f0021 and el1 in (1,2) and
         sctlr==0x30d0198d and tg4 in (0,1) and history["board_pa_bits"]>=40,"B8 CPU evidence")
    pages = Counter()
    reached = set()
    for base in sorted(starts):
        n,seen = simulate(*program,base)
        pages[n] += 1
        reached.update(seen)
    first = offsets["_start_first_cpu"]
    omitted = {pc-first for pc in set(words)-reached}
    # Header bit 31 is clear. The unslid kernel mapping never crosses 1 GiB.
    # Both pool-exhaustion branches target the same self-loop.
    need(omitted==set(range(0xa4,0xcc,4))|set(range(0x21c,0x22c,4))|{0x230},
         "unexpected uncovered path")
    need(pages=={4:4567,5:1397}, "bootstrap consumption")
    controls = reject_controls(program,min(starts))
    sysops = [v for p,v in SYS.items() if p in words.values()]
    debug = ["historical only: original OSLAR_EL1 debug state change before VBAR_EL1"] if historical else []
    return dict(status="PRE_LOG_ACCESS_MODEL_PASS",kernel_sha256=digest,
        historical_only=historical,debug_lock_untouched=not historical,
        cold_code_sha256=OLD_COLD if historical else COLD,
        scope="integer model only, assuming uninterrupted EL1 execution; no live ownership or boot",
        entry_offset=offsets["__start"],log_offset=offsets["_opd_bootstrap_log"],
        static_words=len(words),distinct_reached_words=len(reached),rejected_models=controls,
        header_flags=hex(flags),historical_candidate_count=len(starts),bootstrap_pages=pages,
        entry_system_operations=sysops,boot_args_offset=args,
        data_reads={"boot_args_u64":[8,16,24,0x470],"header_u32":[24]},
        stores={"only_kernel_relative_interval":[offsets["_bootstrap_pagetables"],
             offsets["_bootstrap_pagetables"]+c.BOOT_TABLES],"clear_u64":c.BOOT_TABLES//8,
             "root_u64":[2,3],"leaf_u64":256},
        stack_memory_accesses=0,external_calls=0,low_vector_self_loops=16,
        historical_cpu=dict(midr=hex(midr),pfr0_el1=el1,tgran4=tg4,
                            pa_bits=history["board_pa_bits"],sctlr=hex(sctlr),
                            modeled_sctlr_after_darwinenter=hex(sctlr&~0x1005)),
        previous_observer=observer["label"],previous_observer_xnu=observer["xnu_tested"],
        unproven=debug+["higher-level trap policy and any fault handling",
                  "live EL1 cache transition, RAM ownership and access with translation off",
                  "panel access and visibility during the separate logger"],
        physical_handoff="HOLD")


if __name__=="__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--historical",action="store_true",help="replay CI 52105531321 only")
    ap.add_argument("--kernel",type=Path)
    ap.add_argument("--sha256")
    arg = ap.parse_args()
    if arg.historical:
        if arg.kernel or arg.sha256:
            ap.error("--historical has fixed inputs")
        report = review(OLD_KERNEL,OLD_DIGEST,historical=True)
    else:
        if (arg.kernel is None)!=(arg.sha256 is None):
            ap.error("supply both --kernel and --sha256 for a new diagnostic")
        report = review() if arg.kernel is None else review(arg.kernel,arg.sha256)
    print(json.dumps(report,indent=2))
