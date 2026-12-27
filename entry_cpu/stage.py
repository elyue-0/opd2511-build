"""Opt-in EL1 vector takeover for a fresh integrated diagnostic build."""
from pathlib import Path

from board_entry_memory.pe_audit import need, sha

HERE = Path(__file__).resolve().parent
OLD_STACK = "f1dd5c38d372cd049033c42e788b9410b6ccb30eddcc104d87c3840bdf710745"
OLD = r'''  UINT64 Raw;
  EFI_STATUS Status=C->Bs->ExitBootServices(C->Image,C->Map.Key);
  REG(Raw,DAIF);
  if(Status!=EFI_SUCCESS)PostHold("HOLD EBS_FAILED");
  /* Standard AArch64 OS entry. No calls or stack stores on the return edge. */
  __asm__ __volatile__("msr DAIFSet, #15\nisb":::"memory");
'''
WORKER = "STATIC VOID EFIAPI Worker(B22_CONTEXT *C){"
SCREEN = " if(!ScreenImage(C))return;"


def stage_sources(common, stack):
    """Keep the legacy stage intact. Refuse changed or duplicate anchors."""
    need(sha(stack) == OLD_STACK, "unexpected stack source")
    code = common.decode("ascii")
    need(all(code.count(s) == 1 for s in (OLD, WORKER, SCREEN, "->ExitBootServices("))
         and "OpdEntryFaultVectors" not in code and "EnterXnu(C);" in code,
         "unexpected entry worker")
    code = code.replace(WORKER, (HERE/"Check.inc").read_text("ascii")+WORKER)
    code = code.replace(SCREEN, " if(!ScreenImage(C)||!EntryVectorsOk(C))return;")
    code = code.replace(OLD, (HERE/"Takeover.inc").read_text("ascii"))
    return code.encode("ascii"), stack+b"\n"+(HERE/"Vectors.S").read_bytes()


def harden(work):
    """Run after entry_windows.stage.harden and before source hashing."""
    work = Path(work)
    need(work.is_dir() and not work.is_symlink() and not work.stat().st_mode & 0o077 and
         not any((work/p).exists() for p in ("workspace", "input.json", "build.log")),
         "fresh private stage required")
    app = work/"Opd2511B22Pkg/Application"
    paths = (app/"Common.c", app/"Stack.S")
    for p in paths:
        need(p.is_file() and p.resolve() == work.resolve()/p.relative_to(work)
             and p.stat().st_nlink == 1, "refuse redirected or shared stage file")
    common, stack = (p.read_bytes() for p in paths)
    need(common.count(b"if(!Revalidate(C))return;") == 1, "missing late map guard")
    changed = stage_sources(common, stack)
    for path, blob in zip(paths, changed, strict=True):
        path.write_bytes(blob)
