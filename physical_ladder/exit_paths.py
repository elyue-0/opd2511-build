"""Read-only supplement to physical/panel.py and physical_ladder/review.py.
Walk both return paths of the single EBS call in the linked AArch64 PE.
Assumes normal ABI returns, intact stack and firmware protocol tables. This
does not model faults, page mappings, external handlers or actual scanout.
The instruction signatures match these two CLANGPDB builds. Use the existing
source and PE review first. This is not a general memory safety verifier.
"""
import argparse
from bisect import bisect_right
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess


def check(ok, why):
    if not ok:
        raise ValueError(why)


def target(line):
    return int(re.search(r"0x([a-f0-9]+) <", line)[1], 16)


def walk(ins, stop, start, blocked=()):
    """Follow both arms of each conditional and match each RET to its BL.
    Never treat a compiler trap or a top-level RET as a valid terminal.
    """
    todo = [(start, ())]
    seen = set()
    while todo:
        pc, stack = todo.pop()
        if (pc, stack) in seen or pc in blocked:
            continue
        seen.add((pc, stack))
        check(len(stack) < 24 and len(seen) < 500000, "unbounded graph")
        if pc == stop:
            continue
        line = ins[pc]
        op = line.split()[0]
        if op == "ret":
            check(stack and line == "ret", f"unpaired return {pc:#x}")
            todo.append((stack[-1], stack[:-1]))
        elif op == "bl":
            todo.append((target(line), stack + (pc + 4,)))
        elif op == "b":
            todo.append((target(line), stack))
        else:
            if op in ("cbz", "cbnz", "tbz", "tbnz") or op.startswith("b."):
                todo.append((target(line), stack))
            else:
                check(op in ALLOWED or line in ("ubfx w10, w10, #6, #4","bfxil w9, w8, #6, #4"),
                      f"unexpected transfer or opcode {pc:#x}: {line}")
            todo.append((pc+4, stack))
    return {pc for pc, _ in seen}


ALLOWED = set("""add adrp and at bfi bic ccmp cinc cmn cmp csel cset csinc dsb
eor isb ldp ldr ldrb ldrh ldrsw ldur ldurb lsl lsr madd mov movk mrs msr mul
mvn neg orr rev sbfx stp str strb strh stur sturb sub subs tst ubfiz udiv
umull yield""".split())


def review(d, sha256):
    a = d/"workspace/Build/Opd2511B28/DEBUG_CLANGPDB/AARCH64"
    img = a/"BoardPanelObserver.efi"
    mp = a/"Opd2511B22Pkg/Application/Board/OUTPUT/BoardPanelObserver.map"
    pe = img.read_bytes()
    report = json.loads((d/"review.json").read_text())
    check(hashlib.sha256(pe).hexdigest() == sha256 == report["binaries"]["Board"]["sha256"], "PE digest")
    if "sources" in report:
        check(hashlib.sha256(mp.read_bytes()).hexdigest() == report["sources"][str(mp.relative_to(d))],
              "link map digest")
    head = struct.unpack_from("<I", pe, 60)[0]
    opt = head + 24
    check(pe[head:head+6] == b"PE\0\0\x64\xaa" and pe[opt:opt+2] == b"\x0b\x02" and
          struct.unpack_from("<I", pe, opt+108)[0] == 16 and
          all(not any(pe[opt+112+8*i:opt+120+8*i]) for i in (1, 9, 12, 13)),
          "expected AArch64 PE32+ without imports, TLS, IAT or delayed imports")
    sym = {name:int(v,16) for v,name in re.findall(r"^([0-9a-f]+) +\w+ +0 +(\w+)$",mp.read_text(),re.M)}
    asm = subprocess.check_output(["llvm-objdump-22","-d","--no-show-raw-insn",img],text=True)
    ins = {int(pc,16):" ".join(op.split()).split(" //")[0]
           for pc,op in re.findall(r"^ +([a-f0-9]+):\s+(.+)$",asm,re.M)}
    by = {v:k for k,v in sym.items()}
    starts = sorted(by)
    def owner(pc):
        return by[starts[bisect_right(starts,pc)-1]]
    def calls(name):
        return [pc for pc, s in ins.items() if s.startswith("bl ") and target(s) == sym[name]]

    check(min(ins) == sym["_ModuleEntryPoint"] == struct.unpack_from("<I", pe, opt+16)[0] and
          len(ins)*4 == max(ins)+4-min(ins), "disassembly extent")
    check(len(calls("Line")) == 4 and all(owner(p) == "_ModuleEntryPoint" for p in calls("Line")),
          "unexpected console call")
    stack_call, = calls("B22StackCall")
    w = sym["Worker"]
    check(owner(stack_call) == "Run" and ins[stack_call-16].split(" <")[0] == f"adrp x2, {w&~4095:#x}" and
          ins[stack_call-12] == f"add x2, x2, #{w&4095:#x}", "stack target")

    # Linked load site, table offset and branch register for this compiler.
    # GOP Blt is cached in the context, not a boot services table offset.
    sites = [pc for pc, line in ins.items() if line.startswith(("blr ", "br "))]
    layout = [
        ("Line", "blr x9", 8, "ldr x9, [x8, #0x8]"),
        ("Line", "br x2", 12, "ldr x2, [x0, #0x8]"),
        *[("Run", "blr x8", dist, f"ldr x8, [x19, #{off:#x}]")
          for dist,off in ((4,0xf8),(20,0x98),(20,0x140),(20,0x28),(12,0x30),(12,0xf8))],
        ("Capture", "blr x9", 32, "ldr x9, [x0, #0x38]"),
        ("Worker", "blr x8", 4, "ldr x8, [x8, #0xe8]"),
        ("Blt", "blr x8", 56, "ldr x8, [x19, #0x78]"),
        ("B22StackCall", "blr x2", 4, "stp x9, x30, [sp, #-0x10]!"),
    ]
    for pc, (name, op, dist, load) in zip(sites, layout, strict=True):
        check((owner(pc), ins[pc], ins[pc-dist]) == (name, op, load), f"dispatch changed {pc:#x}")
    ebs = sites[9]
    stop = sym["Stop"]
    check(ins[stop] == "wfe" and ins[stop+4].startswith("b ") and target(ins[stop+4]) == stop,
          "unexpected stop")
    takeover = report.get("takeover",False)
    check(type(takeover) is bool and takeover==("ReturnColor" in sym) and
          (not takeover or report.get("phase_code") is True),"unrecognized entry profile")
    branch = ebs+(8 if takeover else 4)
    start = branch+4
    check(ins[ebs-8] == "ldr x1, [x19, #0x128]" and ins[branch].startswith("cbnz x0, "), "EBS key/status")
    error = walk(ins, stop, target(ins[branch]))
    success = walk(ins, stop, start)
    check({owner(p) for p in error} == {"Worker", "Trace", "Text", "PostHold", "Stop"},
          "failure path leaves private hold code")
    check(stop in success and sym["Post"] in success, "missing Post or Stop")
    extracts = [p for p in success if ins[p].startswith("ubfx ")]
    if report.get("phase_code"):
        extract, = extracts
        check(owner(extract)=="PhaseColor" and
              ins[extract-8]=="ldr x10, [x0, #0x120]" and ins[extract-4]=="mov w9, #0x10" and
              ins[extract-16]=="ldr x10, [x10, #0x7110]" and ins[extract-20]=="mov w9, #0x20" and
              ins[extract-24]=="add x10, x9, #0x20, lsl #12" and ins[extract-28]=="ldr x9, [x0, #0x10]",
              "phase DAIF inputs")
    else:
        check(not extracts, "unexpected phase code")
    stores = {p for p in success if ins[p].startswith("str w") and ins[p+4] == "dsb sy"}
    check(sorted(owner(p) for p in stores) == (["LadderMark", "Post"] if "LadderMark" in sym else ["Post"]),
          "frame store sites")
    snap = next(p for p in calls("SnapshotReady") if owner(p)=="Post")
    raw = next(p for p in calls("RawMatches") if owner(p)=="Post")
    daif = next(p for p in sorted(success) if owner(p)=="Post" and ins[p].endswith(", DAIF"))
    mask, = [p for p in success if owner(p)=="SnapshotReady" and ins[p]=="tst x8, #0xc0"]
    check(ins[mask-4] == "mvn w8, w8" and ins[mask+4].startswith("b.ne ") and
          ins[target(ins[mask+4])] == "mov w0, wzr", "SnapshotReady I/F requirement")
    writes=["msr PAR_EL1, x9"] + (["msr DAIFSet, #0xf"] if takeover else [])
    check([line for line in ins.values() if line.startswith("msr ")] == writes,
          "unexpected system register write")
    gates = (snap, raw, daif)
    check(snap < raw < daif and ins[daif-8] == "cmp x8, x9" and
          ins[daif+4].endswith(", #0xfffffffffffffcff") and ins[daif+8].endswith(", #0xc0"),
          "post retention and DAIF checks")
    extra={}
    branches=[(snap+8,"b.eq"), (raw+8,"b.eq"), (daif-4,"b.ne"), (daif+12,"b.ne")]
    if takeover:
        # x20 is callee saved across Trace and holds the raw post-firmware
        # value until the AAPCS64 x1 argument is passed into Post.
        check(ins[ebs+4]=="mrs x20, DAIF" and ins[start]=="msr DAIFSet, #0xf" and
              ins[start+4]=="isb" and ins[start+16].startswith(f'bl {sym["Trace"]:#x} ') and
              ins[start+20]=="mov x0, x19" and ins[start+24]=="mov x1, x20" and
              ins[start+28].startswith(f'bl {sym["Post"]:#x} ') and ins[sym["Post"]+36]=="mov x20, x1" and
              not error.intersection((start, start+4, sym["Post"])) and
              not stores.intersection(error), "invalid exit ownership branch")
        # Both the old masked-I/F guard and the exact owner mask check
        # must succeed before recording a raw value or writing either frame.
        saved, = [p for p in success if ins[p]=="str x20, [x8, #0x118]"]
        reads=sorted(p for p in success if owner(p)=="Post" and ins[p]=="ldr x8, [x8, #0x118]")
        check(len(reads)==2 and daif<saved<reads[0]<reads[1] and
              ins[daif+20]=="tst x20, #0xfffffffffffffc3f" and
              ins[saved-16]=="ldr x9, [x8, #0x110]" and ins[saved-8]=="cmp x9, #0x3c0" and
              all(ins[pc+4]=="cmp x8, x20" for pc in reads),"separate entry observations")
        branches.extend([(saved-12,"b.ne"), (saved-4,"b.ne"), *((pc+8,"b.ne") for pc in reads)])
        gates += (start,start+4,daif+20,saved-8,saved,reads[0])
        orange, = [pc for pc in stores if owner(pc)=="Post"]
        check(orange not in walk(ins,stop,start,{reads[1]}) and
              {p for p in success if ins[p].startswith("bfxil ")}=={sym["ReturnColor"]+24} and
              [ins[sym["ReturnColor"]+i] for i in (0,12,16,20,24)]==
              ["ldr x8, [x0, #0x10]","add x9, x8, #0x20, lsl #12","ldr x8, [x9, #0x7118]",
               "mov w9, #0x30","bfxil w9, w8, #6, #4"],"orange payload provenance")
        extra.update(return_sample=hex(ebs+4), status_branch=hex(branch), entry_mask=hex(start),
                     stored_raw=hex(saved), raw_rechecks=list(map(hex,reads)))
    # Both frame stores must be unreachable when any gate is removed. Check the
    # actual reject arms too, including the FinalTileHash comparison.
    for gate in gates:
        check(not (stores & walk(ins, stop, start, {gate})), f"unguarded store through {gate:#x}")
    for branch, cond in branches:
        check(ins[branch].startswith(cond+" ") and
              (cond != "b.eq" or ins[branch-4] == "tst w0, #0xff"), "missing rejection")
        rejected = walk(ins, stop, target(ins[branch]))
        check(stop in rejected and sym["PostHold"] in rejected and not (stores & rejected),
              f"unsafe reject arm {branch:#x}")
    return dict(sha256=sha256, if_test=hex(mask), indirect_sites=len(sites), ebs=hex(ebs), stop=hex(stop),
                error_reachable_pcs=len(error), success_reachable_pcs=len(success),
                post_store_sites=sorted(map(hex, stores)), post_gate_sites=list(map(hex, gates)), **extra)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("run", type=Path)
    ap.add_argument("--sha256", required=True)
    args = ap.parse_args()
    print(json.dumps(review(args.run, args.sha256), indent=2))
