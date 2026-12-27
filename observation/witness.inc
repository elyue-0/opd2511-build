/* ArmVirt virt only. One reserved page in B28's existing 48-page allocation.
 * The observer reads this page via QMP. No writes to any storage or firmware. */
#if B22_BOARD
#error "QEMU only"
#endif
#include "Mode.h"
#include "Observation.h"
STATIC BOOLEAN Publish(B22_CONTEXT *C,UINT64 Hash){
 volatile OBS *R=WIT(C);
 CONST UINT8 Width[]={16,8,16};
 UINT64 V[]={(UINTN)R,R->Id,R->FirstHash};
 R->PreRgb=Hash;
 if(!Sample(R,C->Arch.Midr))return FALSE;
 Commit(R,1);
 return Numbers("OBS",V,Width,3);
}
/* Independently resample system registers at the terminal PC for QMP. */
STATIC VOID Finish(volatile OBS *R,UINT64 State) __attribute__((noreturn));
STATIC VOID Finish(volatile OBS *R,UINT64 State){
 Commit(R,State);
 __asm__ __volatile__(
  "mov x0,%0\n mrs x1,MPIDR_EL1\n mrs x2,CNTFRQ_EL0\n mrs x3,MIDR_EL1\n"
  "isb\n mrs x4,CNTVCT_EL0\n mrs x5,CurrentEL\n mrs x6,SCTLR_EL1\n mrs x7,DAIF\n 1:wfe\n b 1b"
  ::"r"(R):"x0","x1","x2","x3","x4","x5","x6","x7","memory");
 __builtin_unreachable();
}
