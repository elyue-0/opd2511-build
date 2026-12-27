"""Local-only static checks for the alternate optical pair."""
import re
import subprocess
import sys

from stage_ladder import ROOT, TITLE, PHASE_TITLE, ENTRY_TITLE, coded, prepare, takes_over
sys.path.insert(0,str(ROOT/"physical"))
import panel as legacy
sys.path.insert(0,str(ROOT/"observation"))
from checkpoints import executable
from trace import core
from verify import check, sha


def linked(work,target):
    return work/legacy.BIN/"Opd2511B22Pkg/Application"/target/"OUTPUT"


def plan(work,target):
    path=linked(work,target)/(target+"PanelObserver.map")
    sym={name:int(v,16) for v,name in re.findall(r"^([0-9a-f]+) +\w+ +0 +(\w+)$",path.read_text(),re.M)}
    asm=subprocess.check_output(["llvm-objdump-22","-d","--no-show-raw-insn",legacy.binary(work,target)],text=True)
    ins={int(pc,16):" ".join(op.split()).split(" //")[0]
         for pc,op in re.findall(r"^ +([a-f0-9]+):\s+(.+)$",asm,re.M)}
    def find(start,end,op):
        return [pc for pc,s in ins.items() if sym[start]<=pc<sym[end] and s==op]
    def calls(name):
        op,={s for s in ins.values() if s.startswith("bl "+hex(sym[name])+" ")}
        return find("Worker","ScreenImage",op)

    capture,=calls("Capture")
    violet,cyan=calls("LadderMark")
    first,recheck,rewrite,written=calls("SnapshotReady")
    map_site,=find("Capture","Object","blr x9")
    ebs,=find("Worker","Post","blr x8")
    takeover=takes_over(work)
    status=ebs+8 if takeover else ebs+4
    if takeover:
        check(ins[ebs+4]=="mrs x20, DAIF" and ins[ebs+12]=="msr DAIFSet, #0xf" and
              ins[ebs+16]=="isb" and ins[ebs+32]=="mov x0, x19" and ins[ebs+36]=="mov x1, x20" and
              ins[ebs+40].startswith(f'bl {sym["Post"]:#x} ') and
              [s for s in ins.values() if s.startswith("msr ")]==["msr PAR_EL1, x9", "msr DAIFSet, #0xf"],
              "first return sample and OS entry")
    check(ins[map_site-32]=="ldr x9, [x0, #0x38]" and ins[ebs-4]=="ldr x8, [x8, #0xe8]" and
          ins[ebs-8]=="ldr x1, [x19, #0x128]" and ins[status].startswith("cbnz x0, ") and
          capture<violet<ebs<first<cyan<recheck<rewrite<written,"map, key, or gate order")
    if coded(work):
        final, = find("Worker","Post","mrs x8, DAIF")
        check(capture < final < violet and ins[final+4]=="str x8, [x19, #0x120]",
              "unexpected final snapshot store")
    # Follow direct calls and both conditional branches. The pre-exit worker
    # may return to its caller for restoration. Stop at that function return.
    todo=[map_site+4,capture+4,ebs+4]
    seen=set()
    while todo:
        pc=todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        if pc==ebs:
            continue
        line=ins[pc]
        op=line.split()[0]
        check(op not in ("br","blr"),"unexpected dispatch "+hex(pc))
        if op in ("ret","brk"):
            continue
        if op in ("b","bl","cbz","cbnz","tbz","tbnz") or op.startswith("b."):
            todo.append(int(re.search(r"0x([a-f0-9]+) <",line)[1],16))
        if op!="b":
            todo.append(pc+4)
    check({ebs,violet,cyan,first,recheck,rewrite,written}<=seen,"unreachable gate")
    check(ins[sym["Stop"]]=="wfe","terminal loop")
    if target=="Qemu":
        timer=[op for pc,op in ins.items() if cyan<pc<recheck and op.startswith("mrs ")]
        check(timer==["mrs x8, CNTFRQ_EL0","mrs x10, CNTVCT_EL0","mrs x12, CNTVCT_EL0"],
              "timer register assignment")
    entry_sites=dict(raw_read=ebs+8,entry_mask=ebs+12,entry_barrier=ebs+16,entry_ready=ebs+20,
                     post_entry=sym["Post"]) if takeover else {}
    return dict(worker=sym["Worker"],map=map_site,mapped=map_site+4,captured=capture+4,
                violet_begin=violet,violet_done=violet+4,exit=ebs,returned=ebs+4,**entry_sites,retention=first+4,
                cyan_begin=cyan,cyan_done=cyan+4,dwell_end=recheck,rechecked=recheck+4,
                rewrite=rewrite+4,rewritten=written+4,post=sym["Stop"])


def audit(work):
    takeover=takes_over(work)
    result=legacy.audit(work,takeover=takeover)
    # Only run the pinned, host-side B28 COFF checker on the two Stack objects.
    for line in prepare.pinned("SHA256SUMS",prepare.M).decode().splitlines():
        digest,name=line.split(maxsplit=1)
        if name.startswith("./host-tests/") or name=="./tools/audit_stack.py":
            check((work/name).read_bytes()==prepare.pinned(name,digest),"host input drift")
    passed=subprocess.check_output([sys.executable,"-B",prepare.PREV/"tools/audit_stack.py",
                                    work/legacy.BIN],text=True)
    check(passed.count("B22_CODE_RELOCATION_PASS")==2,"unverified stack objects")
    pkg=work/"Opd2511B22Pkg"
    app=pkg/"Application"
    common=(app/"Common.c").read_text()
    code=(work/"Board.i").read_text()
    phase=coded(work)
    check((app/"Observation.h").read_bytes()==(ROOT/"observation/Observation.h").read_bytes() and
          (app/"Tile.h").read_bytes()==(ROOT/"telemetry/Tile.h").read_bytes(),"shared source drift")
    check(all(s not in common+code for s in ("INJECT_STOP","BAD_KEY","QEMU_OBSERVATION_ONLY","QEMU_LADDER_ONLY")) and
          "0x09000000" not in code and "0x512f0021ULL" in code and
          "if(!LadderMark(C,FALSE,&Stores))return;" in common and
          'if(!LadderMark(C,TRUE,&Stores))PostHold("HOLD CYAN");' in common and
          common.count("->ExitBootServices(")==1 and "while(N-S<F)" in common and
          "Bs->Stall(10000000U)" in common,"unexpected diagnostic mode")
    previous=(prepare.PREV/"Opd2511B22Pkg/Application/Common.c").read_text()
    for start,end in (("STATIC BOOLEAN SnapshotReady(","/* Qualify"),("STATIC BOOLEAN Restore(","STATIC BOOLEAN Run("),
                      (' if(!Trace("STACK_RETURN_PRE_HOLD")',"EFI_STATUS EFIAPI UefiMain(")):
        check(common[common.index(start):common.index(end)]==previous[previous.index(start):previous.index(end)],
              "changed original gate "+start)
    result["sites"]={}
    files=[work/"Board.i",work/"Qemu.i",work/"ids.json"]
    if phase:
        result["phase_code"]=True
    if (work/"board-release").exists():
        from debug_fields import verify_image
        check(takeover and not (work/"board-release").is_symlink(), "unrecognized release")
        for target in ("Board","Qemu"):
            verify_image(work,target,legacy.BIN)
            debug=(work/legacy.BIN/"Opd2511B22Pkg/Application"/target/"DEBUG")
            files.extend(debug/(target+"PanelObserver."+extension) for extension in ("efi","pdb"))
        files.append(work/"board-release")
        result["board_release"]=True
    if takeover:
        result["takeover"]=True
    board_title=ENTRY_TITLE if takeover else PHASE_TITLE if phase else TITLE
    virt_title=legacy.VIRT+(" TAKEOVER" if takeover else " PHASE" if phase else " LADDER")
    for target,title in (("Board",board_title),("Qemu",virt_title)):
        binary=legacy.binary(work,target)
        check(title.encode("utf-16le") in binary.read_bytes() and not binary.is_symlink(),"profile identity")
        check(subprocess.check_output(["gcc","-pipe","-E","-P","-I","host-tests",f"Opd2511B22Pkg/Application/{target}.c"],
                                      cwd=work)==(work/(target+".i")).read_bytes(),"preprocessor mismatch")
        result["sites"][target]=plan(work,target)
        files.extend([linked(work,target)/(target+"PanelObserver.map"),linked(work,target)/"Stack.obj"])
    files.extend(p for p in pkg.rglob("*") if p.is_file())
    result["sources"]={str(p.relative_to(work)):sha(p) for p in sorted(files)}
    return result
