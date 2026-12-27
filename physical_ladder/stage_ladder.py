"""Offline board and ArmVirt build, using the unmodified B28 source lock."""
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = ROOT.parent/"m1-work/physical-ladder"
sys.path.insert(0,str(ROOT))
from physical import prepare
from observation.stage import patch

FRAME = ROOT/"ebs_ladder/FrameStep.inc"
TITLE = "OPD_LADDER   Green Violet   Cyan Orange   Manual restart"


def stage(work):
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
    shutil.copyfile(FRAME,app/"FrameStep.inc")
    patch(c,"OPD_PANEL_PRE_EBS   Green before   Orange after   Manual restart",TITLE)
    patch(c,"OPD_PANEL_ARMVIRT_ONLY","OPD_PANEL_ARMVIRT_ONLY LADDER")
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
    stage(Path(sys.argv[1]).resolve())
