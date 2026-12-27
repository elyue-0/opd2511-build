"""Stage a pinned B28 QEMU app only. Existing workspaces stay untouched."""
import hashlib
from pathlib import Path
import secrets
import shutil
import sys

HERE = Path(__file__).resolve().parent
WS = HERE.parents[1]
OUT = WS/"m1-work/observation"
PREV = WS/"b28-board-scanout-continuity-v1"


def patch(path, old, new):
    s = path.read_text()
    if s.count(old) != 1:
        raise ValueError("unexpected B28 anchor "+old)
    path.write_text(s.replace(old, new))


def stage_pixels(pkg):
    """Apply only the B28 map, readback and color adaptations to a private copy."""
    app = pkg/"Application"
    c = app/"Common.c"
    shutil.copyfile(HERE.parent/"telemetry/Tile.h", app/"Tile.h")
    shutil.copyfile(HERE/"Observation.h", app/"Observation.h")
    patch(c, "STATIC BOOLEAN Pattern(", '#include "witness.inc"\nSTATIC BOOLEAN Pattern(')
    # Preserve the first map separately, before any allocation.
    s = c.read_text()
    a, b = s.index('if(Bs->HandleProtocol'), s.index('/* Recapture immediately')
    if s[a:b].count("&Initial") != 3:
        raise ValueError("initial map capture")
    c.write_text(s[:a]+s[a:b].replace("&Initial", "&First")+s[b:])
    patch(c, "!Backup(C)||!Pattern(C)", "!Backup(C)||!ArmRecord(C,FALSE)||!Pattern(C)")
    patch(c, 'PostHold("HOLD POST_RETAIN");',
          'PostHold("HOLD POST_RETAIN");\n if(!PostDaif(C))PostHold("HOLD POST_DAIF");')
    patch(c, "W=B25Color(R,J);", "W=Color(C,J,R,1);")
    patch(c, "W=B27Color(R,J);", "W=Color(C,J,R,2);")
    patch(c, "DirectWrite,NULL,&N", "DirectWrite,C,&N")
    # Retain B27's bounded preflight, every old pixel check, byte preservation
    # and immediate readback. Only the two pixel sources change.
    v = pkg/"Library/Visual.h"
    patch(v, "STATIC inline BOOLEAN B27Rewrite(", "STATIC UINT32 Color(CONST VOID *,UINTN,UINTN,UINTN);\nSTATIC inline BOOLEAN B27Rewrite(")
    patch(v, "Read(Ctx,A)&0xffffffU)!=B27PixelWord(B25Color(Y,X)", "Read(Ctx,A)&0xffffffU)!=B27PixelWord(Color(Ctx,X,Y,1)")
    patch(v, "B25Color(Y,X)", "Color(Ctx,X,Y,1)")
    patch(v, "B27Color(Y,X)", "Color(Ctx,X,Y,2)")


def stage(run):
    if run.parent.parent != OUT or run.name not in ("0", "1"):
        raise ValueError("invalid QEMU output")
    checks = PREV/"SHA256SUMS"
    if hashlib.sha256(checks.read_bytes()).hexdigest() != "1d7bd930b23af259ce2b49d7f0dab222866fd62930cc1c0c18e89b946fd6c7a8":
        raise ValueError("B28 manifest drift")
    for line in checks.read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        if name.startswith("./Opd2511B22Pkg/") and not Path(name).name.startswith("Board."):
            data = (PREV/name).read_bytes()
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError("B28 drift "+name)
            target = run/name
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_bytes(data)
    pkg = run/"Opd2511B22Pkg"
    app = pkg/"Application"
    patch(pkg/"Opd2511B22Pkg.dsc", "  Opd2511B22Pkg/Application/Board.inf", "")
    patch(app/"Qemu.inf", "QemuEbsContinuity", "QemuObservation")
    tile = 0x10000000 | secrets.randbits(28)
    (app/"Mode.h").write_text(f"#define OPD_TILE_ID 0x{tile:08X}U\n#define BAD_KEY {run.name}\n")
    shutil.copyfile(HERE/"witness.inc", app/"witness.inc")
    stage_pixels(pkg)
    c = app/"Common.c"
    patch(c, 'Line(L"B28_QEMU_ONLY");', 'Line(L"QEMU_OBSERVATION_ONLY");')
    patch(c, "ArmRecord(C,FALSE)", "ArmRecord(C,BAD_KEY)")
    patch(c, 'if(!Trace("DWELL_BEGIN")||Bs->Stall(10000000U)', 'if(!Publish(C,H)||!Trace("DWELL_BEGIN")||Bs->Stall(3000000U)')
    patch(c, "while(N-S<F*10ULL)", "while(N-S<F*3ULL)")
    patch(c, ''' if(C->Bs->ExitBootServices(C->Image,C->Map.Key)!=EFI_SUCCESS)PostHold("HOLD EBS_FAILED");''',
        ''' {
  volatile OBS *R=WIT(C);
  R->FinalRaw=(UINTN)C->Map.Raw;R->FinalCount=C->Map.Count;R->FinalStride=C->Map.Stride;
  R->FinalHash=C->MapHash;R->Key=C->Map.Key;R->UsedKey=BAD_KEY ? ~C->Map.Key : C->Map.Key;
  R->Sp=C->FinalSp;
  Commit(R,0);
  R->Status=C->Bs->ExitBootServices(C->Image,R->UsedKey);
  if(!Sample(R,C->Arch.Midr))PostHold("HOLD CPU");
  if(R->Status!=EFI_SUCCESS||BAD_KEY){Trace("EBS_REFUSED");Finish(R,4);}
 }''')
    patch(c, ' Vals[0]=H;\n if(!Numbers("RETAINED"', ' Commit(WIT(C),3);\n Vals[0]=H;\n if(!Numbers("RETAINED"')
    patch(c, 'if(!Trace("POST_CHANGE_BEGIN")', 'if(!Sample(WIT(C),C->Arch.Midr)||!Trace("POST_CHANGE_BEGIN")')
    patch(c, ' Vals[0]=Stores;Vals[1]=H;', ''' if(!Sample(WIT(C),C->Arch.Midr))PostHold("HOLD CPU");
 WIT(C)->Stores=Stores;WIT(C)->PostRgb=H;
 Vals[0]=Stores;Vals[1]=H;''')
    patch(c, 'PostHold("HOLD POST_TRACE");\n Stop();', 'PostHold("HOLD POST_TRACE");\n Finish(WIT(C),2);')


if __name__ == "__main__":
    stage(Path(sys.argv[1]).resolve())
