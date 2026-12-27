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


def stage(work, *, phase=False):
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


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("work",type=Path)
    cli.add_argument("--phase", action="store_true")
    args=cli.parse_args()
    stage(args.work.resolve(),phase=args.phase)
