"""Offline control-flow verification for the pinned EDK2 cold logger.

This checks instruction reachability under normal AAPCS64 calls, intact
firmware tables, context and stack, and the archived B28 ABI. It is not a
proof of successful return, register values at runtime, or cache coherence.
No link map, guest execution, platform access or EFI services.
"""
import argparse
import ast
from collections import Counter
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from board_entry_memory import pe_audit as pe
from board_entry_memory.pe_audit import need, sha
from m1.kernel_audit import audit_kernel
from physical_ladder.exit_paths import ALLOWED, target

# Static reading keeps chain imports (including the QEMU debugger) out of this tool.
POC = {node.targets[0].id:ast.literal_eval(node.value)
       for node in ast.parse((ROOT/"chain/entry_poc.py").read_text()).body
       if isinstance(node,ast.Assign) and isinstance(node.targets[0],ast.Name)
       and node.targets[0].id in ("CODE","SIZE","SRC","REV")}
SIZE = POC["SIZE"]
PREFIX = 0x4000
# Key, Count, Stride, Version, padding; 256 x OPD_ROW; 16384-byte raw map.
MAP = 0x128
WINDOW = MAP + 32 + 256*40 + 16384
KERNEL, OWNED = WINDOW+8, WINDOW+24
STACK = ["mov x9, sp", "mov sp, x1", "stp x9, x30, [sp, #-0x10]!", "blr x2",
         "ldp x9, x30, [sp], #0x10", "mov sp, x9", "ret"]
OPS = ALLOWED | set("ubfx bfxil ands sturh".split())
SLOTS = {8:"OutputString",0x98:"HandleProtocol",0x140:"LocateProtocol",0x28:"AllocatePages",
         0x30:"FreePages",0x38:"GetMemoryMap",0xe8:"ExitBootServices",0xf8:"Stall",0x78:"Blt"}


def disassemble(data):
    entry,_,_ = pe.parse(data)
    op = struct.unpack_from("<I",data,60)[0]+24
    need(not struct.unpack_from("<Q",data,op+24)[0], "expected EDK2 zero image base")
    sec = op+240
    n = struct.unpack_from("<H",data,op-18)[0]
    off, = (a for a in range(sec,sec+n*40,40) if data[a:a+8]==b".text\0\0\0")
    vs,va,size,raw = struct.unpack_from("<4I",data,off+8)
    need(va==entry and vs<=size and not vs%4,"linked entry or code length")
    asm = subprocess.check_output(["llvm-objdump-22","-d","--disassemble-zeroes","--no-show-raw-insn","-"],input=data).decode()
    ins = {int(pc,16):" ".join(op.split()).split(" //")[0]
           for pc,op in re.findall(r"^ +([a-f0-9]+):\s+(.+)$",asm,re.M)}
    need(list(ins)==list(range(va,va+vs,4)), "instruction coverage")
    return ins,data[raw:raw+vs]


def one(values,name):
    seq = list(values)
    need(len(seq)==1, f"{name}: expected one, found {len(seq)}")
    return seq[0]


def conditional(op):
    return op in ("cbz","cbnz","tbz","tbnz") or op.startswith("b.")


def edges(ins):
    for pc,line in ins.items():
        op = line.split()[0]
        if op in ("bl","b") or conditional(op):
            yield pc,target(line)


def walk(ins, start, stops, *, permit_return=False, map_site=None, block=()):
    """Match direct BL/RET pairs. Both arms of each conditional are possible.
    The Worker may return only before an EBS attempt. No service dispatch
    except the identified final map read may be traversed from its entry.
    """
    todo = [(start,())]
    seen = set()
    while todo:
        pc,stack = todo.pop()
        if pc in block or (pc,stack) in seen:
            continue
        need(pc in ins and len(stack)<24 and len(seen)<500000, f"invalid flow at {pc:#x}")
        seen.add((pc,stack))
        if pc in stops:
            continue
        line = ins[pc]
        op = line.split()[0]
        if op=="ret":
            need(line=="ret" and (stack or permit_return),f"unexpected return {pc:#x}")
            if stack:
                todo.append((stack[-1],stack[:-1]))
        elif op=="bl":
            todo.append((target(line),stack+(pc+4,)))
        elif op=="b":
            todo.append((target(line),stack))
        else:
            if conditional(op):
                todo.append((target(line),stack))
            else:
                need(op in OPS or (pc==map_site and op=="blr"), f"unexpected transfer/op {pc:#x}: {line}")
            todo.append((pc+4,stack))
    return {pc for pc,_ in seen}


def worker(ins, *, pages=48):
    need(type(pages) is int and pages in (48, 80), "unsupported stack geometry")
    thunk = one((p for p in ins if [ins.get(p+j*4) for j in range(len(STACK))]==STACK),"stack thunk")
    site = one((p for p,q in edges(ins) if q==thunk and ins[p].startswith("bl ")),"stack switch")
    a = re.fullmatch(r"adrp x2, (0x[0-9a-f]+)(?: <.+>)?",ins[site-16])
    b = re.fullmatch(r"add x2, x2, #(0x[0-9a-f]+)",ins[site-12])
    need(a and b and ins[site-8].startswith("mov x0, x") and
         re.fullmatch(rf"add x1, x\d+, #{pages:#x}, lsl #12",ins[site-4]),"stack callback or range")
    w = int(a[1],16)+int(b[1],16)
    need(w in ins, "worker outside .text")
    return thunk+12,w


def dispatches(ins, thunk_site, darwin=None, *, legacy=False):
    """Bind every indirect transfer to the producing load and known ABI slot."""
    found = {}
    for pc,s in ins.items():
        if not s.startswith(("blr ","br ")):
            continue
        if pc==thunk_site or (darwin is not None and pc==darwin+SIZE-4):
            continue
        reg = s.split()[1]
        for at in range(pc-4,pc-80,-4):
            line = ins.get(at,"")
            op = line.split(" ")[0]
            need(op in OPS,f"intervening branch at {at:#x}")
            if op.startswith("st") or op in ("cmp","ccmp","tst"):
                continue
            if not re.match(r"\w+ [wx]"+reg[1:]+r"(,|$)",line):
                continue
            m = re.fullmatch(r"ldr "+reg+r", \[x\d+, #(0x[0-9a-f]+)\]",line)
            need(m and int(m[1],16) in SLOTS,f"unknown indirect producer {pc:#x}: {line}")
            found[pc] = SLOTS[int(m[1],16)]
            break
        need(pc in found, f"unclassified indirect transfer {pc:#x}")
    expected = Counter(SLOTS.values())
    expected.update(["Stall","OutputString"])
    if not legacy:
        expected.update(["AllocatePages","FreePages"])
    need(Counter(found.values())==expected, f"unexpected protocol sites: {dict(Counter(found.values()))}")
    return found


def uart(ins, profile):
    # The archived PL011 implementation materializes both DR and FR addresses.
    pattern = re.compile(r"mov [wx]\d+, #0x90000(?:00|18)$|movk [wx]\d+, #0x900, lsl #16$")
    sites = [p for p,s in ins.items() if pattern.fullmatch(s)]
    if profile=="Board":
        need(not sites, "ArmVirt PL011 in board code")
    else:
        need(len(sites)==2 and ins[sites[-1]+4].startswith("str w"),"missing ArmVirt PL011 controls")
    return sites


def exit_pair(ins, w, slots, darwin=None):
    ebs,mem = (one((a for a,v in slots.items() if v==name),name)
               for name in ("ExitBootServices","GetMemoryMap"))
    need([ins[ebs+i] for i in (-12,-8,-4,0,4)]==[
        "ldp x8, x0, [x19, #0x50]",f"ldr x1, [x19, #{MAP:#x}]",
        "ldr x8, [x8, #0xe8]","blr x8","mrs x20, DAIF"],"EBS image, key or first return read")
    need(ins[ebs+8].startswith("cbnz x0, ") and ins[ebs+12]=="msr DAIFSet, #0xf" and
         ins[ebs+16]=="isb","EBS status and mask sequence")
    need(ins[ebs+32]=="mov x0, x19" and ins[ebs+36]=="mov x1, x20" and
         ins[ebs+40].startswith("bl "), "pass context and raw DAIF")
    post = target(ins[ebs+40])
    need(not any(ebs-8<=dst<=ebs+40 or dst==post and pc!=ebs+40 for pc,dst in edges(ins)),
         "alternate entry into EBS or return sequence")
    hold = one((pc for pc,s in ins.items() if s=="wfe"),"hold loop")
    need(ins[hold+4].startswith("b ") and target(ins[hold+4])==hold,"nonterminal hold")
    before = walk(ins,w,{ebs,hold},permit_return=True,map_site=mem)
    need({mem,ebs}<=before, "unreachable map or EBS")
    after = {hold} if darwin is None else {hold,darwin}
    error = walk(ins,target(ins[ebs+8]),after)
    success = walk(ins,ebs+12,after)
    need(hold in error and after<=success and not {darwin,ebs+12,ebs+16,post}.intersection(error)
         and not any(ins[p].startswith(("msr ","at ","dc ","ic ")) for p in error),"bad hold route")
    need(not any(ins[p].startswith("str w") and ins.get(p+4)=="dsb sy" for p in error),
         "post frame on EBS failure")
    need([ins[p] for p in sorted(ins) if ins[p].startswith("msr ") and
          (darwin is None or p<darwin or p>=darwin+SIZE)]==["msr PAR_EL1, x9","msr DAIFSet, #0xf"],
         "unexpected system register writes")
    # The unchanged EBS failure arm may log on the virtual serial port, never
    # attempt another EFI dispatch, mark a successful return, or branch to XNU.
    return dict(worker=w,final_map=mem,exit=ebs,raw=ebs+4,status=ebs+8,mask=ebs+12,
                post=post,hold=hold,pre_pcs=len(before),success_pcs=len(success),
                failure_pcs=len(error)),success


def entry_blob(ins, text):
    need(SIZE==0x100 and sha((ROOT/"handoff/darwin/Entry.S").read_bytes())==POC["SRC"] and
         POC["CODE"]=="a1305cee0faece27ebb40b3af70c3dd59eb0b945ff135c29221710f96f9925ee",
         "DarwinBoot source or reference drift")
    off = one((off for off in range(0,len(text)-SIZE+1,4) if sha(text[off:off+SIZE])==POC["CODE"]),
              "exact DarwinEnter text")
    darwin = min(ins)+off
    incoming = [(p,q) for p,q in edges(ins) if darwin<=q<darwin+SIZE and not darwin<=p<darwin+SIZE]
    call,dst = one(incoming,"DarwinEnter incoming edge")
    need(darwin==dst and ins[call].startswith("bl ") and ins[darwin+0xfc]=="br x1",
         "DarwinEnter target or tail")
    return darwin,call


def arguments(ins, call, args, entry, top):
    """Evaluate the straight-line register setup after the last trace/check.
    A tuple is a symbolic base plus a byte offset. Never treat context loads
    as an actual physical address. A 32-bit write cannot preserve an address.
    """
    first = call
    while first>min(ins):
        op = ins[first-4].split()[0]
        if op in ("b","bl","br","blr","ret","brk") or conditional(op):
            break
        first -= 4
    need(call-96<=first<call and not any(first<q<=call for _,q in edges(ins)), "argument setup entry")
    values = {"19":("C",0),"zr":("",0)}

    def get(reg):
        tag,n = values.get(reg[1:],("?",0))
        need(tag!="?" and not (tag and reg[0]=="w"),"unknown/truncated input "+reg)
        return tag,n

    def put(reg,tag,n):
        need(reg[1:]!="zr" and 0<=n<(1<<(64 if reg[0]=="x" else 32)) and
             (not tag or reg[0]=="x"),"truncated output "+reg)
        values[reg[1:]] = tag,n

    for pc in range(first,call,4):
        line = ins[pc]
        fields = line.replace(",","").replace("[","").replace("]","").split()
        op,dest,src = fields[:3]
        if op=="ldr":
            base,n = get(src)
            off = n+(int(fields[3][1:],0) if len(fields)==4 else 0)
            need(base=="C" and off in (KERNEL,OWNED),"context member offset")
            put(dest,"K" if off==KERNEL else "B",0)
        elif op=="mov":
            if src.startswith("#"):
                put(dest,"",int(src[1:],0))
            else:
                put(dest,*get(src))
        elif op=="movk":
            base,n = get(dest)
            shift = int(fields[4][1:]) if len(fields)==5 else 0
            need(not base,"partial address rewrite")
            put(dest,"",(n&~(65535<<shift))|(int(src[1:],0)<<shift))
        elif op=="add":
            tag,n = get(src)
            other = fields[3]
            if other.startswith("#"):
                need(len(fields)==4 or fields[4:]==["lsl","#12"],"add shift")
                n += int(other[1:],0)<<(12 if len(fields)>4 else 0)
            else:
                alt,m = get(other)
                need(len(fields)==4 and not (tag and alt),"ambiguous addition")
                tag = tag or alt
                n += m
            put(dest,tag,n)
        else:
            raise ValueError(f"unhandled argument instruction {pc:#x}: {line}")
    observed = [get(f"x{i}") for i in range(6)]
    need(observed==[("K",args),("K",entry),("B",0),("",PREFIX+top),("",0),("",0)],
         "DarwinEnter argument mismatch "+repr(observed))
    return first,observed


def gate(ins, flow, reached, darwin, call):
    """The preserved first return is not the exception mask at the end."""
    start,post,hold = flow["mask"],flow["post"],flow["hold"]
    need([ins.get(post+i) for i in (36,40)]==["mov x20, x1","mov x19, x0"], "Post raw/context binding")
    saved = one((pc for pc in reached if ins[pc]=="str x20, [x8, #0x118]"),"saved raw DAIF")
    need(ins[saved-8]=="cmp x9, #0x3c0" and ins[saved-4].startswith("b.ne "),"post mask")
    before = one((p for p in range(call-156,call,4) if ins.get(p)=="mrs x8, DAIF"),"edge DAIF")
    need(ins[before+4]=="cmp x8, #0x3c0" and ins[before+8].startswith("b.ne "),"edge mask")
    for cut in (saved,before):
        need(darwin not in walk(ins,start,{darwin,hold},block={cut}), "undominated handoff")
    reject = walk(ins,target(ins[before+8]),{darwin,hold})
    need(hold in reject and darwin not in reject,"edge reject reaches branch")
    return dict(raw_stored=saved,final_daif=before)


def context(ins, flow, reached, darwin, profile):
    """Bind X19 back to Post's X0, and the window fields to the final
    EntryBytes(C,FALSE). Check the caller's branch polarity at each step.
    The instruction shapes are specific to the archived CLANGPDB profile.
    """
    final = flow["final_daif"]
    enter = final-0x8c
    edge = one((pc for pc,q in edges(ins) if q==enter),"EnterXnu incoming edge")
    need(edge in reached and ins[edge].startswith("bl ") and
         [ins[edge+i] for i in (-16,-12,-8,-4)]==
         ["mov w10, #0x2","mov x0, x19","str x10, [x9, x8]","dsb sy"] and
         ins[enter+12]=="mov x19, x0","Post witness and argument")
    # No explicit transfer into the middle of the final checks other than the
    # identified internal failure and RawMatches branches.
    need(not any(enter<q<=flow["darwin_call"] and not enter<=p<flow["darwin_call"]
                 and q!=final-8 for p,q in edges(ins)),"alternate entry to final checks")
    for start,end in ((flow["post"]+44,edge),(enter+16,flow["darwin_call"])):
        for pc in range(start,end,4):
            op = ins[pc].split()[0]
            if op.startswith("st") or op in ("cmp","ccmp","tst"):
                continue
            need(not re.match(r"\w+ [wx]19,|ldp .+, [wx]19,",ins[pc]),"context overwritten")
    verify = final-56
    need(ins[verify].startswith("bl ") and ins[verify-8]=="mov x0, x19" and
         ins[verify-4]=="mov w1, wzr","final verification mode")
    checker = target(ins[verify])
    calls = [p for p,q in edges(ins) if q==checker]
    need([ins[p-4] for p in calls]==["mov w1, #0x1","mov w1, wzr","mov w1, wzr"] and
         calls[0]<flow["worker"]<calls[1]<flow["exit"] and calls[2]==verify,
         "one load, pre-exit and final rechecks")
    need(ins[checker+32].startswith("bl ") and
         [ins[checker+i] for i in (64,68,76,80)]==[f"ldr x0, [x19, #{WINDOW:#x}]",
            "mov w1, #0x4000","movk w1, #0x1000, lsl #16","mov w2, #0x1"],"full window size")
    census = target(ins[checker+32])
    ctr = census+16
    # sub 7; cmn 5; b.lo reject has carry precisely for unsigned 2..6.
    need([ins[ctr+i] for i in (0,8,12,16)]==["mrs x9, CTR_EL0","ubfx x9, x9, #16, #4",
         "sub x9, x9, #0x7","cmn x9, #0x5"] and ins[ctr+20].startswith("b.lo ") and
         ins[target(ins[ctr+20])]=="mov w0, wzr","cache line guard")
    cpu,hz = (0x512f0021,19200000) if profile=="Board" else (0xf0510,62500000)
    need([ins[census+i] for i in (56,60,64,68,72,76)]==[
            f"mov w10, #{cpu&65535:#x}",f"movk w10, #{cpu>>16:#x}, lsl #16","cmp x9, x10",
            f"mov w9, #{hz&65535:#x}",f"movk w9, #{hz>>16:#x}, lsl #16","ccmp x8, x9, #0x0, eq"],
            "CPU or timer profile")
    hold = final-16
    for pred in (final-112,final-96,verify):
        need(ins[pred].startswith("bl ") and ins[pred+4]=="tst w0, #0xff" and
             ins[pred+8].startswith("b.eq ") and target(ins[pred+8])==hold,"verification reject gate")
    need(ins[final-28].startswith("bl ") and ins[final-24]=="and w8, w0, #0xff" and
         ins[final-20].startswith("tbnz w8, #0x0, ") and target(ins[final-20])==final and
         darwin not in walk(ins,hold,{flow["hold"],darwin}),"frame verification")
    for cut in (verify,census,enter):
        need(darwin not in walk(ins,flow["mask"],{flow["hold"],darwin},block={cut}),
             "undominated final checks")
    return dict(load=calls[0],pre_verify=calls[1],post_verify=verify,enter=enter,ctr=ctr,
                profile=census,verify_body=checker)


def review(data, ref, profile, meta, *, pe_digest):
    image = pe.audit_image(data,ref,pe_sha256=pe_digest,require_log=True)
    need(profile in ("Board","Qemu"),"unknown target")
    title = "OPD_XNU_COLD_DIAGNOSTIC" if profile=="Board" else "OPD_ARMVIRT_ONLY XNU_COLD"
    need(data.count(title.encode("utf-16le"))==1,"target profile title")
    ins,text = disassemble(data)
    darwin,call = entry_blob(ins,text)
    thunk,w = worker(ins)
    serial = uart(ins,profile)
    slots = dispatches(ins,thunk,darwin)
    flow,reached = exit_pair(ins,w,slots,darwin)
    need(call in reached, "missing direct call")
    flow.update(gate(ins,flow,reached,darwin,call))
    args = pe.align(meta["vm_span"],0x4000)
    entry = int(meta["entry_offset"],16)
    top = args+0x4000
    need(meta["sha256"]==ref.digest and 0<entry<meta["vm_span"]<=args<64<<20, "entry bounds")
    first,observed = arguments(ins,call,args,entry,top)
    flow.update(setup=first,darwin_call=call,darwin=darwin,branch=darwin+0xfc)
    flow.update(context(ins,flow,reached,darwin,profile))
    # For a page-aligned EFI base, and a separately allocated 2 MiB aligned
    # B = Kernel - 0x4000. The possible line widths match the profile check.
    lines = {}
    for stride in (16,32,64,128,256):
        low,high = darwin&-stride,pe.align(darwin+SIZE,stride)
        need(0<=low<high<=image["image_bytes"] and (PREFIX+top)%stride==0,"cache extent")
        lines[stride] = [low,high]
    return dict(status="AARCH64_ENTRY_PATH_AUDIT_PASS",target=profile,pe_sha256=image["pe_sha256"],
                kernel_sha256=ref.digest,protocol_sites=dict(Counter(slots.values())),pl011_sites=serial,
                sites=flow,darwin_code_sha256=POC["CODE"],darwin_revision=POC["REV"],
                code_cache_rva_half_open=lines,payload_cache_bytes=PREFIX+top,
                args=observed,context={"K":"C->Window.Kernel","B":"C->OwnedBase","base_bias":PREFIX},
                scope="static control flow, intact ABI and context assumed; no runtime or boot proof",
                physical_handoff="HOLD")


def audit(pe, kernel, sha256, *, target, pe_sha256):
    from board_entry_memory.pe_audit import reference
    kernel = Path(kernel)
    ref = reference(kernel,sha256)
    return review(Path(pe).read_bytes(),ref,target,audit_kernel(kernel,require_standalone=True),
                  pe_digest=pe_sha256)


if __name__=="__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pe",type=Path,required=True)
    ap.add_argument("--pe-sha256",required=True)
    ap.add_argument("--kernel",type=Path,required=True)
    ap.add_argument("--sha256",required=True)
    ap.add_argument("--target",choices=("Board","Qemu"),required=True)
    print(json.dumps(audit(**vars(ap.parse_args())),indent=2))
