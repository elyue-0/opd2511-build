#if B22_BOARD
#error "QEMU only"
#endif
#include "BootArgs.h"
#include "Mode.h"
#define ARG_OFFSET (B25_DATA - 4096)
#define RECORD_OFFSET (ARG_OFFSET + sizeof(DARWIN_BOOT_ARGS))
#define PROBE_ARGS(C) ((DARWIN_BOOT_ARGS *)(UINTN)((C)->Allocation + ARG_OFFSET))
#define RAM(C) ((volatile UINT64 *)(UINTN)((C)->Allocation + RECORD_OFFSET))
_Static_assert(sizeof(DARWIN_BOOT_ARGS)==0x480,"entry ABI");
_Static_assert(RECORD_OFFSET + 24*8 <= B25_DATA - 8,"stay inside owned data");
VOID EFIAPI DarwinEnter(UINT64,UINT64,UINT64,UINT64,UINT64,UINT64) __attribute__((noreturn));
VOID EFIAPI RamProbe(VOID);
STATIC VOID Stage(volatile UINT64 *R,UINT64 StageNumber){
 __asm__ __volatile__("dsb sy":::"memory");
 R[0]=StageNumber;
 __asm__ __volatile__("dsb sy":::"memory");
}
STATIC BOOLEAN ReserveProbe(B22_CONTEXT *C){
 volatile UINT64 *R=RAM(C);
 DARWIN_BOOT_ARGS *Args=PROBE_ARGS(C);
 UINT64 V[2]={(UINT64)(UINTN)Args,PROBE_NONCE};
 CONST UINT8 W[2]={16,16};
 UINT64 Base=C->ImageBase,End=Base+C->ImageBytes;
 if((UINT64)(UINTN)RamProbe<Base||(UINT64)(UINTN)RamProbe>=End||
    (UINT64)(UINTN)DarwinEnter<Base||(UINT64)(UINTN)DarwinEnter>=End)return FALSE;
 /* Synthetic receiver only. No OS memory window, ADT or framebuffer. */
 Args->Revision=2;Args->Version=2;
 Args->PhysicalBase=C->Allocation;
 Args->MemorySize=B25_BYTES;
 Args->TopOfKernelData=C->Allocation+B25_DATA;
 Args->MemorySizeActual=B25_BYTES;
 R[1]=PROBE_NONCE;
 R[2]=C->Allocation;
 R[3]=Base;
 R[4]=C->ImageBytes;
 R[5]=(UINT64)(UINTN)RamProbe;
 R[6]=PROBE_NEGATIVE;
 R[7]=MAX_UINT64;
 R[8]=C->Arch.Sctlr;
 R[9]=C->Arch.Tcr;
 Stage(R,1);
 return Numbers("RAM_ARMED",V,W,2);
}
STATIC VOID Post(B22_CONTEXT *C){
 volatile UINT64 *R=RAM(C);
 if(!SnapshotReady(C))Stop();
 R[13]=C->FinalSp;
 Stage(R,4);
 DarwinEnter((UINT64)(UINTN)PROBE_ARGS(C),(UINT64)(UINTN)RamProbe,C->Allocation,B25_BYTES,0,0);
}
