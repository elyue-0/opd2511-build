"""Offline board and ArmVirt build, using the unmodified B28 source lock."""
from pathlib import Path
import argparse
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = ROOT.parent/"m1-work/physical-ladder"
sys.path.insert(0,str(ROOT))
from physical import prepare
from observation.stage import patch

FRAME = ROOT/"ebs_ladder/FrameStep.inc"
TITLE = "OPD_LADDER   Green Violet   Cyan Orange   Manual restart"


ENTRY_TITLE = "OPD_ENTRY    Green Violet   Cyan Orange   Manual restart"
PHASE_TITLE = "OPD_PHASE    Green Violet   Cyan Orange   Manual restart"


def frame_source(phase=False):
    """Preserve the archived generator and substitute only border RGB."""
    frame = FRAME.read_text()
    if not phase:
        return frame
    insert = (HERE/"Phase.inc").read_text()
    changes = (
        ("STATIC BOOLEAN LadderBorder(",insert+"\nSTATIC BOOLEAN LadderBorder("),
        ("LadderBorder(X,Y)?LADDER_CYAN:", "LadderBorder(X,Y)?PhaseColor(Ctx,X,Y,TRUE):"),
        ("Next,Target=PostExit?LADDER_CYAN:LADDER_VIOLET;", "Next,Target;"),
        ("LadderBorder(X,Y)?LADDER_VIOLET:", "LadderBorder(X,Y)?PhaseColor(C,X,Y,FALSE):"),
        ("  Want=PostExit?LADDER_VIOLET:", "  Target=PhaseColor(C,X,Y,PostExit);\n  Want=PostExit?PhaseColor(C,X,Y,FALSE):"),
    )
    for old,new in changes:
        if frame.count(old)!=1:
            raise ValueError("unexpected border generator")
        frame=frame.replace(old,new)
    return frame


def coded(work):
    frame = (work/"Opd2511B22Pkg/Application/FrameStep.inc").read_bytes()
    for flag in (False,True):
        if frame == frame_source(flag).encode("ascii"):
            return flag
    raise ValueError("unknown optical program")


def takes_over(work):
    path = work/"Opd2511B22Pkg/Application/ReturnTile.inc"
    if not path.exists():
        return False
    if path.is_symlink() or path.read_bytes()!=(HERE/"ReturnTile.inc").read_bytes() or not coded(work):
        raise ValueError("unrecognized interrupt entry profile")
    return True


def entry_sample(app):
    """Opt-in OS entry. Keep the original passive observations unchanged."""
    c = app/"Common.c"
    (app/"ReturnTile.inc").write_bytes((HERE/"ReturnTile.inc").read_bytes())
    patch(app/"witness.inc", '#include "Observation.h"', '''#define Color PayloadColor
#include "Observation.h"
#undef Color
#include "ReturnTile.inc"''')
    patch(c, PHASE_TITLE, ENTRY_TITLE)
    patch(c, 'OPD_PANEL_ARMVIRT_ONLY PHASE', 'OPD_PANEL_ARMVIRT_ONLY TAKEOVER')
    patch(c, 'STATIC VOID Post(B22_CONTEXT *)', 'STATIC VOID Post(B22_CONTEXT *,UINT64)')
    patch(c, 'STATIC VOID Post(B22_CONTEXT *C){', 'STATIC VOID Post(B22_CONTEXT *C,UINT64 Raw){')
    patch(c, ' if(!PostDaif(C))PostHold("HOLD POST_DAIF");', ''' if(!PostDaif(C))PostHold("HOLD POST_DAIF");
 if(WIT(C)->PostDaif!=0x3c0ULL||(Raw&~0x3c0ULL))PostHold("HOLD ENTRY_DAIF");
 RETURN_DAIF(C)=Raw;
 if(RETURN_DAIF(C)!=Raw)PostHold("HOLD ENTRY_READ");''')
    patch(c, ' if(!Trace("POST_CHANGE_BEGIN")',
          ' if(RETURN_DAIF(C)!=Raw)PostHold("HOLD ENTRY_RECHECK");\n if(!Trace("POST_CHANGE_BEGIN")')
    patch(c, ''' if(C->Bs->ExitBootServices(C->Image,C->Map.Key)!=EFI_SUCCESS)PostHold("HOLD EBS_FAILED");
 if(!Trace("EBS_SUCCESS"))PostHold("HOLD EBS_TRACE");
 Post(C);''', r''' {
  UINT64 Raw;
  EFI_STATUS Status=C->Bs->ExitBootServices(C->Image,C->Map.Key);
  REG(Raw,DAIF);
  if(Status!=EFI_SUCCESS)PostHold("HOLD EBS_FAILED");
  /* Standard AArch64 OS entry. No calls or stack stores on the return edge. */
  __asm__ __volatile__("msr DAIFSet, #15\nisb":::"memory");
  if(!Trace("EBS_SUCCESS"))PostHold("HOLD EBS_TRACE");
  Post(C,Raw);
 }''')


def stage(work, *, phase=False, takeover=False):
    if takeover and not phase:
        raise ValueError("coded frame required")
    if work.parent != OUT or not work.name.startswith("run-") or any(work.iterdir()):
        raise ValueError("expected a new private ladder build")
    saved = prepare.OUT
    try:
        prepare.OUT = OUT
        prepare.stage(work)
    finally:
        prepare.OUT = saved
    pkg = work/"Opd2511B22Pkg"
    app = pkg/"Application"
    c = app/"Common.c"
    v = pkg/"Library/Visual.h"
    (app/"FrameStep.inc").write_text(frame_source(phase))
    patch(c,"OPD_PANEL_PRE_EBS   Green before   Orange after   Manual restart",PHASE_TITLE if phase else TITLE)
    patch(c,"OPD_PANEL_ARMVIRT_ONLY","OPD_PANEL_ARMVIRT_ONLY PHASE" if phase else "OPD_PANEL_ARMVIRT_ONLY LADDER")
    patch(c,"STATIC BOOLEAN ChangeMarker(",'#include "FrameStep.inc"\nSTATIC BOOLEAN ChangeMarker(')
    patch(v,"STATIC UINT32 Color(CONST VOID *,UINTN,UINTN,UINTN);",
          "STATIC UINT32 Color(CONST VOID *,UINTN,UINTN,UINTN);\nSTATIC UINT32 LadderSource(CONST VOID *,UINTN,UINTN);")
    patch(v,"Read(Ctx,A)&0xffffffU)!=B27PixelWord(Color(Ctx,X,Y,1)",
          "Read(Ctx,A)&0xffffffU)!=B27PixelWord(LadderSource(Ctx,X,Y)")
    patch(v,"Old&0xffffffU)!=B27PixelWord(Color(Ctx,X,Y,1)",
          "Old&0xffffffU)!=B27PixelWord(LadderSource(Ctx,X,Y)")
    # Return to the verified B28 restore path only before any exit attempt.
    patch(c,' if(!Numbers("GATE",Vals,Gw,3))return;', ''' if(!Numbers("GATE",Vals,Gw,3))return;
 {
  UINT64 Stores;
  if(!LadderMark(C,FALSE,&Stores))return;
 }''')
    patch(c,' if(!PostDaif(C))PostHold("HOLD POST_DAIF");',
          ''' if(!PostDaif(C))PostHold("HOLD POST_DAIF");
 if(!LadderMark(C,TRUE,&Stores))PostHold("HOLD CYAN");
 H=C->FinalTileHash;''')
    patch(c,"while(N-S<F/20ULL)","while(N-S<F)")
    if takeover:
        entry_sample(app)


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("work",type=Path)
    cli.add_argument("--phase", action="store_true")
    cli.add_argument("--takeover", action="store_true", help="include --phase and standard OS exception mask after successful exit")
    cli.add_argument("--release",action="store_true",help="clear debug metadata in the new board output only")
    args=cli.parse_args()
    if args.release and not args.takeover:
        cli.error("--release requires --takeover")
    stage(args.work.resolve(),phase=args.phase or args.takeover,takeover=args.takeover)
    if args.release:
        (args.work/"board-release").write_text("GenFw --zero\n")
