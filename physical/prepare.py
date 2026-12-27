"""Prepare an offline EDK2 build and its ArmVirt counterpart. No transport."""
import hashlib
import json
from pathlib import Path
import secrets
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from observation.stage import PREV, stage_pixels, patch

OUT = ROOT.parent/"m1-work/panel"
M = "1d7bd930b23af259ce2b49d7f0dab222866fd62930cc1c0c18e89b946fd6c7a8"


def pinned(name, digest):
    data = (PREV/name).read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("B28 source drift "+name)
    return data


def stage(work):
    if work.parent != OUT or not work.name.startswith("run-") or any(work.iterdir()):
        raise ValueError("require fresh offline build directory")
    for row in pinned("SHA256SUMS", M).decode().splitlines():
        digest, name = row.split(maxsplit=1)
        if name.startswith(("./Opd2511B22Pkg/", "./host-tests/")) or name == "./tools/audit_stack.py":
            target = work/name
            target.parent.mkdir(exist_ok=True, parents=True)
            target.write_bytes(pinned(name, digest))
    pkg = work/"Opd2511B22Pkg"
    app = pkg/"Application"
    stage_pixels(pkg)
    c = app/"Common.c"
    # Same payload and EBS key path. Distinct labels, profiles and trace sinks.
    ids = dict(board=0xd0000000 | secrets.randbits(28), virt=0x40000000 | secrets.randbits(28))
    (app/"witness.inc").write_text(f'''#if B22_BOARD
#define OPD_TILE_ID 0x{ids["board"]:08X}U
#else
#define OPD_TILE_ID 0x{ids["virt"]:08X}U
#endif
#include "Observation.h"
STATIC CONST volatile UINT32 PanelLabel[3] = {{0x4d44504fU,OPD_TILE_ID,~OPD_TILE_ID}};
''')
    (work/"ids.json").write_text(json.dumps(ids, indent=2)+"\n")
    for target in ("Board", "Qemu"):
        patch(app/(target+".inf"), target+"EbsContinuity", target+"PanelObserver")

    patch(c, "!Backup(C)||!ArmRecord(C,FALSE)", """PanelLabel[0]!=0x4d44504fU||PanelLabel[1]!=OPD_TILE_ID||
    PanelLabel[2]!=~OPD_TILE_ID||!Backup(C)||!ArmRecord(C,FALSE)""")
    patch(c, "B28_BOARD_WRONG_CPU_HOLD", "OPD_PANEL_WRONG_CPU_HOLD")
    patch(c, "B28_BOARD_ONCE_ENTRY", "OPD_PANEL_ONCE_ENTRY")
    patch(c, "B28_BOARD_PRE_EBS_HOLD", "OPD_PANEL_PRE_EBS_HOLD")
    patch(c, "B28_BOARD_PRE_EBS: center cyan/magenta, then red/yellow; manual restart",
          "OPD_PANEL_PRE_EBS   Green before   Orange after   Manual restart")
    patch(c, "B28_QEMU_ONLY", "OPD_PANEL_ARMVIRT_ONLY")
    patch(c, ' if(!Trace("DWELL_BEGIN")', ''' if(!Sample(WIT(C),C->Arch.Midr))goto Done;
 Commit(WIT(C),1);
 if(!Trace("DWELL_BEGIN")''')
    patch(c, " if(C->Bs->ExitBootServices", """ WIT(C)->FinalHash=C->MapHash;
 if(C->Bs->ExitBootServices""")
    # Keep the retained-frame checks on both sides of a counter-based dwell.
    # Waiting another ten seconds before the second record was a blind interval.
    patch(c, "while(N-S<F*10ULL)", "while(N-S<F/20ULL)")
    patch(c, ' if(!Trace("POST_CHANGE_BEGIN")', ''' if(!Sample(WIT(C),C->Arch.Midr)||WIT(C)->FinalHash!=C->MapHash)
  PostHold("HOLD POST_SAMPLE");
 if(!Trace("POST_CHANGE_BEGIN")''')
    patch(c, 'PostHold("HOLD POST_TRACE");\n Stop();',
          'PostHold("HOLD POST_TRACE");\n Commit(WIT(C),2);\n Stop();')
    if c.read_text().count("->ExitBootServices(") != 1:
        raise ValueError("unexpected number of exit sites")


if __name__ == "__main__":
    stage(Path(sys.argv[1]).resolve())
