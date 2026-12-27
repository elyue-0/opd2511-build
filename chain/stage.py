"""Enable the QEMU guest image path on a staged, positive-only RAM witness."""
from pathlib import Path
import hashlib
import shutil
import sys

app = Path(sys.argv[1])/"Opd2511B22Pkg/Application"
shutil.copyfile(sys.argv[2], app/"Payload.h")
if "#define K_POC 0x1ULL" in (app/"Payload.h").read_text().splitlines():
    # The BootArgs.h ABI is unchanged from the source used by handoff/stage.py.
    entry = Path(__file__).resolve().parents[1]/"handoff/darwin/Entry.S"
    if hashlib.sha256(entry.read_bytes()).hexdigest() != "b598a6dede1925669d887f9225c11676faaa8c4da4e1b57d27cd1ff1d2d48519":
        raise ValueError("DarwinBoot e27fa7b entry source drift")
    shutil.copyfile(entry, app/"Entry.S")
shutil.copyfile(Path(__file__).with_name("load.inc"), app/"load.inc")
with (app/"Qemu.inf").open("a") as f:
    f.write("\n  gEfiSimpleFileSystemProtocolGuid ## CONSUMES\n")


def replace(file, before, after):
    path = app/file
    text = path.read_text()
    if text.count(before) != 1:
        raise ValueError("stage drift " + before)
    path.write_text(text.replace(before, after))


replace("probe.inc", '#include "Mode.h"', '#include "Mode.h"\n#include "load.inc"')
replace("probe.inc", 'return Numbers("RAM_ARMED",', 'return LoadGuest(C)&&Numbers("RAM_ARMED",')
replace("probe.inc", 'R[13]=C->FinalSp;', 'R[13]=C->FinalSp;R[14]=RESERVE_BASE;R[15]=RESERVE_BYTES;')
replace("probe.inc", 'R[5]=(UINT64)(UINTN)RamProbe;', 'R[5]=K_ENTRY;')
replace("probe.inc", 'DarwinEnter((UINT64)(UINTN)PROBE_ARGS(C),(UINT64)(UINTN)RamProbe,C->Allocation,B25_BYTES,0,0);',
        'DarwinEnter(K_ARGS,K_ENTRY,K_PA,K_BYTES,0,0);')
replace("Common.c", "QEMU_RAM_PROBE_ONLY", "QEMU_GUEST_IMAGE_ONLY")
replace("Common.c", "if(!ScreenImage(C))return;", "if(!ScreenImage(C)||!B22Cover(&C->Map,RESERVE_BASE,RESERVE_BYTES,2,FALSE))return;")
# Pinned QEMU TCG max MIDR, observed with MRS MIDR_EL1. The board check is untouched.
replace("../Library/Policy.c","return A->Midr==0x411fd070ULL;","return A->Midr==0x000f0510ULL;")
replace("Common.c"," if(!Arch(&A))return EFI_UNSUPPORTED;",''' A.El=A.Midr=A.Mmfr3=A.Sctlr=A.Tcr=0;
 if(!Arch(&A)){
  CONST UINT8 W[3]={16,16,16};
  UINT64 Ids[3]={A.El,A.Midr,A.Mmfr3},Controls[2]={A.Sctlr,A.Tcr};
  Numbers("CPU",Ids,W,3);Numbers("CTRL",Controls,W,2);
  return EFI_UNSUPPORTED;
 }''')
# Only for the two QEMU timing experiments. Pre-EBS values are printed before
# the final map query. After EBS the reserved witness contains raw MRS values.
replace("probe.inc", " R[1]=PROBE_NONCE;", """#if K_TIMING
 {
  UINT64 MP,F,T;
  CONST UINT8 Width[3]={16,16,16};
  REG(MP,MPIDR_EL1);REG(F,CNTFRQ_EL0);REG(T,CNTVCT_EL0);
  UINT64 Values[3]={MP,F,T};
  if(!Numbers("CLOCK",Values,Width,3))return FALSE;
 }
#endif
 R[1]=PROBE_NONCE;""")
replace("probe.inc"," Stage(R,4);","""#if K_TIMING
 REG(R[16],MPIDR_EL1);REG(R[17],CNTFRQ_EL0);REG(R[18],CNTVCT_EL0);
#endif
 Stage(R,4);""")
