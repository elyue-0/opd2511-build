"""Stage the pinned QEMU-only observation target into a new private directory."""
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1]/"m1-work/ebs-ladder"
sys.path.insert(0,str(HERE.parent/"observation"))
import stage
from stage import patch

CASES = ("normal/0","normal/1","partial-violet/0","partial-cyan/0")


def prepare(work):
    top = work.parent.parent
    if (top.parent != OUT or not top.name.startswith("run-") or work.exists() or
            str(work.relative_to(top)) not in CASES):
        raise ValueError("expected fresh ladder path")
    stage.OUT = top
    stage.stage(work)
    app = work/"Opd2511B22Pkg/Application"
    c = app/"Common.c"
    v = app.parent/"Library/Visual.h"
    step = app/"FrameStep.inc"
    shutil.copyfile(HERE/"FrameStep.inc",step)
    if (app/"Board.c").exists() or (app/"Board.inf").exists():
        raise ValueError("unexpected board sources")
    patch(c, 'Line(L"QEMU_OBSERVATION_ONLY");',
             '#if B22_BOARD\n#error "ArmVirt only"\n#endif\n Line(L"QEMU_LADDER_ONLY");Line(L"QEMU_OBSERVATION_ONLY");')
    patch(c, "STATIC BOOLEAN ChangeMarker(", '#include "FrameStep.inc"\nSTATIC BOOLEAN ChangeMarker(')
    patch(v, "STATIC UINT32 Color(CONST VOID *,UINTN,UINTN,UINTN);",
             "STATIC UINT32 Color(CONST VOID *,UINTN,UINTN,UINTN);\nSTATIC UINT32 LadderSource(CONST VOID *,UINTN,UINTN);")
    patch(v, "Read(Ctx,A)&0xffffffU)!=B27PixelWord(Color(Ctx,X,Y,1)",
             "Read(Ctx,A)&0xffffffU)!=B27PixelWord(LadderSource(Ctx,X,Y)")
    patch(v, "Old&0xffffffU)!=B27PixelWord(Color(Ctx,X,Y,1)",
             "Old&0xffffffU)!=B27PixelWord(LadderSource(Ctx,X,Y)")
    # No firmware calls in the interval from successful final capture to EBS.
    patch(c, ' if(!Numbers("GATE",Vals,Gw,3))return;', ''' if(!Numbers("GATE",Vals,Gw,3))return;
 {
  UINT64 Stores;
  if(!LadderMark(C,FALSE,&Stores))return;
  if(!Trace("VIOLET_OK"))return;
 }''')
    patch(c, ' Commit(WIT(C),3);', ''' if(!LadderMark(C,TRUE,&Stores))PostHold("HOLD CYAN");
 H=C->FinalTileHash;
 if(!Trace("CYAN_OK"))PostHold("HOLD CYAN_TRACE");
 Commit(WIT(C),3);''')
    patch(c, "while(N-S<F*3ULL)", "while(N-S<F)")
    # Stop on a verified store, never skip a failed readback or continue to EBS.
    if work.parent.name != "normal":
        when = "PostExit" if work.parent.name == "partial-cyan" else "!PostExit"
        patch(step, '  if(DirectRead(NULL,A)!=Next)return FALSE;',
              '  if(DirectRead(NULL,A)!=Next)return FALSE;\n  if('+when+'&&*Stores==17){Trace("INJECT_STOP");return FALSE;}')
    # Only the failed pre-exit branch parks after the original restoration,
    # making the restored screen observable without a firmware return.
    if work.parent.name == "partial-violet":
        patch(c,' return Ok?EFI_SUCCESS:EFI_DEVICE_ERROR;', ' if(!Ok)Stop();\n return Ok?EFI_SUCCESS:EFI_DEVICE_ERROR;')


if __name__ == "__main__":
    prepare(Path(sys.argv[1]).resolve())
