"""Stage an offline ArmVirt pair from the locked third observation and a new diagnostic link."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
LAB = ROOT.parent / "m1-work"
OUT = LAB / "entry-integration"
THIRD = LAB / "physical-ladder/run-homQYk4q"
REVIEW = "1e6864758cc21f681a9105574720875daa3964b3a8f35c397e0198af710cab3e"
ENTRY = "b598a6dede1925669d887f9225c11676faaa8c4da4e1b57d27cd1ff1d2d48519"
sys.path.insert(0, str(ROOT))
from physical_ladder import stage_ladder
from observation.stage import patch
from board_entry_memory.generate import generate
from m1.diagnostic import verify
from m1.kernel_audit import audit_kernel
from board_entry_memory.check import need, KERNEL_SHA


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inherit(work):
    data = (THIRD/"review.json").read_bytes()
    need(sha(data) == REVIEW, "third observation review")
    review = json.loads(data)
    prev = stage_ladder.OUT
    try:
        stage_ladder.OUT = OUT
        stage_ladder.stage(work, phase=True, takeover=True)
    finally:
        stage_ladder.OUT = prev
    ids = json.loads((work/"ids.json").read_bytes())
    low = {ids[name] & 0xfffffff for name in ("board", "virt")}
    need(len(low) == 2 and 0 not in low and all(ids[n] != review["labels"][n] for n in ids), "label collision")
    names = {n for n in review["sources"] if n.startswith("Opd2511B22Pkg/")}
    need(len(names) == 19, "third observation inventory")
    need(names == {str(p.relative_to(work)) for p in (work/"Opd2511B22Pkg").rglob("*") if p.is_file()},
         "unexpected staged member")
    for n in names:
        before = (THIRD/n).read_bytes()
        now = (work/n).read_bytes()
        if n.endswith("/witness.inc"):
            for kind, tag in ids.items():
                now = now.replace(f"0x{tag:08X}U".encode(), f"0x{review['labels'][kind]:08X}U".encode())
        need(sha(before) == review["sources"][n] and before == now, "inherited file drift "+n)
    return ids


def stage(work, kernel, digest, *, guarded=False):
    need(work.parent == OUT and not work.stat().st_mode & 0o077, "private build directory")
    need(digest != KERNEL_SHA, "ordinary kernel cannot be staged")
    observed = verify(kernel, audit_kernel(kernel, require_standalone=True))
    need(observed["file_sha256"] == digest and observed.get("debug_lock_untouched") is True,
         "require synchronized cold path preserving the existing debug lock")
    ids = inherit(work)
    pkg = work/"Opd2511B22Pkg"
    app = pkg/"Application"
    meta = generate(kernel, digest, app)
    need(meta["offsets"]["PRE_MMU_LOG"] == 1, "only the terminal cold path")
    # Unmodified BSD-2-Clause-Patent DarwinBoot entry. See handoff/darwin.
    entry = (ROOT/"handoff/darwin/Entry.S").read_bytes()
    need(sha(entry) == ENTRY, "entry assembly drift")
    (app/"Entry.S").write_bytes(entry)
    (app/"Bridge.inc").write_bytes((HERE/"Bridge.inc").read_bytes())
    (app/"Window.h").write_bytes((ROOT/"board_entry_memory/Window.h").read_bytes())
    (work/"host-tests/Base.h").write_text(
        "#include <Uefi.h>\ntypedef uint16_t UINT16;\n#define STATIC_ASSERT _Static_assert\n#define OFFSET_OF offsetof\n")
    for target in ("Board", "Qemu"):
        inf = app/(target+".inf")
        patch(inf, target+"PanelObserver", target+"EntryLogger")
        patch(inf, "  Stack.S", "  Stack.S\n  Entry.S\n  PayloadData.S")
    # ArmVirt max is the only emulator supported by the linked kernel probe.
    patch(pkg/"Library/Policy.c", "return A->Midr==0x411fd070ULL;", "return A->Midr==0x000f0510ULL;")
    c = app/"Common.c"
    patch(c, '#include "../Library/Visual.h"', '''#include "../Library/Visual.h"
#include "Window.h"
#include "Payload.h"
#define OPD_IMAGE_MAX (OPD_SOURCE_BYTES + 0x40000ULL)''')
    patch(c, " B22_MAP Map;", " B22_MAP Map;\n OPD_WINDOW Window;\n UINT64 OwnedBase,BaseInverse;")
    patch(c, "N<=0x200000ULL&&", "N<=OPD_IMAGE_MAX&&OpdPayloadInImage(B,N)&&")
    patch(c, "N>0x200000ULL||", "N>OPD_IMAGE_MAX||!OpdPayloadInImage(B,N)||")
    patch(c, '#include "FrameStep.inc"', '#include "FrameStep.inc"\n#include "Bridge.inc"')
    patch(c, " Commit(WIT(C),2);\n Stop();", " Commit(WIT(C),2);\n EnterXnu(C);")
    patch(c, " if(!C->MapHash)return;", " if(!C->MapHash||!EntryBytes(C,FALSE))return;")
    patch(c, ' Where="BACKUP";', ''' Where="XNU_WINDOW";
 if(!PrepareEntry(C))goto Done;
 Where="BACKUP";''')
    patch(c, " if(Verified){", ''' if(Verified){
  if(!ReleaseEntry(C)){Trace("HOLD XNU_FREE");return FALSE;}''')
    patch(c, "OPD_PANEL_ONCE_ENTRY", "OPD_XNU_COLD_DIAGNOSTIC")
    patch(c, stage_ladder.ENTRY_TITLE, "OPD_ENTRY    Orange to yellow    Manual restart")
    patch(c, "OPD_PANEL_ARMVIRT_ONLY TAKEOVER", "OPD_ARMVIRT_ONLY XNU_COLD")
    need(c.read_text().count("->ExitBootServices(") == 1, "exit sites")
    if guarded:
        from entry_windows.stage import harden as service_stack
        from entry_cpu.stage import harden as install_vectors
        need(not {ids["board"] & 0xfffffff, ids["virt"] & 0xfffffff} &
             {0x9f319bc, 0x7c855df}, "reuse of frozen diagnostic label")
        service_stack(work)
        install_vectors(work)
        meta["handoff_profile"] = "guarded-v1"
    meta["review_sha256"] = REVIEW
    meta["ids"] = ids
    meta["log_ids"] = {k: (v & 0xfffffff) | (0xb0000000 if k == "board" else 0x50000000)
                       for k, v in ids.items()}
    meta["sources"] = {str(p.relative_to(work)):sha(p.read_bytes()) for p in sorted(pkg.rglob("*")) if p.is_file()}
    (work/"input.json").write_text(json.dumps(meta, indent=2)+"\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("work", type=Path)
    cli.add_argument("--kernel", type=Path, required=True)
    cli.add_argument("--sha256", required=True)
    cli.add_argument("--guarded", action="store_true",
                     help="reserve the larger service stack, revalidate the final map and own EL1 vectors")
    args = cli.parse_args()
    stage(args.work.resolve(), args.kernel.resolve(), args.sha256, guarded=args.guarded)
