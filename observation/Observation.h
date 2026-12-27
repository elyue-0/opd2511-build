/* Include after B28 B22_CONTEXT and REG. Caller validates MIDR with Arch(),
 * binds the first successful GetMemoryMap to First, and defines OPD_TILE_ID. */
#ifndef OPD_OBSERVATION_H
#define OPD_OBSERVATION_H
#include "Tile.h"
#define WIT(C) ((volatile OBS *)(UINTN)((C)->Allocation+B25_DATA-4096))
typedef struct {
 UINT64 State,Id,Negative,Allocation,Image,ImageSize;
 UINT64 FirstRaw,FirstCount,FirstStride,FirstHash;
 UINT64 Midr,Mpidr,Hz,Time,El,Sctlr;
 UINT64 Fb,Bytes,Width,Height,Stride,Format;
 UINT64 FinalRaw,FinalCount,FinalStride,FinalHash;
 UINT64 Key,UsedKey,Status,Sp;
 UINT64 PreRgb,Stores,PostRgb;
 UINT64 PreDaif,PostDaif;
} OBS;
_Static_assert(sizeof(OBS)==35*8&&sizeof(OBS)<4096-8,"witness layout");
STATIC B22_MAP First;
STATIC VOID Commit(volatile OBS *R,UINT64 State){
 __asm__ __volatile__("dsb sy":::"memory");
 R->State=State;
 __asm__ __volatile__("dsb sy":::"memory");
}
STATIC BOOLEAN Sample(volatile OBS *R,UINT64 ExpectedMidr){
 UINT64 Id,Affinity,F,T,El,S;
 REG(Id,MIDR_EL1);REG(Affinity,MPIDR_EL1);REG(F,CNTFRQ_EL0);
 REG(El,CurrentEL);REG(S,SCTLR_EL1);
 __asm__ __volatile__("isb":::"memory");REG(T,CNTVCT_EL0);
 if(Affinity>>40||F<1000000ULL||F>1000000000ULL||!T||El!=4||Id!=ExpectedMidr)return FALSE;
 if(R->Time&&(R->Midr!=Id||R->Mpidr!=Affinity||R->Hz!=F||T<=R->Time||S!=R->Sctlr))return FALSE;
 R->Midr=Id;R->Mpidr=Affinity;R->Hz=F;R->Time=T;R->El=El;R->Sctlr=S;
 return TRUE;
}
STATIC BOOLEAN ArmRecord(B22_CONTEXT *C,BOOLEAN Negative){
 volatile OBS *R=WIT(C);
 R->Id=OPD_TILE_ID;R->Negative=Negative;
 R->Allocation=C->Allocation;R->Image=C->ImageBase;R->ImageSize=C->ImageBytes;
 R->FirstRaw=(UINTN)First.Raw;R->FirstCount=First.Count;R->FirstStride=First.Stride;
 R->FirstHash=OpdMapHash(First.Rows,First.Count);
 R->Fb=C->Frame.Base;R->Bytes=C->Frame.Bytes;R->Width=C->Frame.Width;
 R->Height=C->Frame.Height;R->Stride=C->Frame.Stride;R->Format=C->Frame.Format;
 R->Status=MAX_UINT64;
 if(!R->FirstHash||!Sample(R,C->Arch.Midr))return FALSE;
 REG(R->PreDaif,DAIF);
 return !(R->PreDaif&~0x3c0ULL);
}
/* Called only in the successful EBS path, after SnapshotReady and raw
 * retention checks. Keep PreDaif immutable for every old-pixel readback. */
STATIC BOOLEAN PostDaif(B22_CONTEXT *C){
 UINT64 D;
 REG(D,DAIF);
 if((D&~0x3c0ULL)||(D&0xc0ULL)!=0xc0ULL)return FALSE;
 WIT(C)->PostDaif=D;
 return TRUE;
}
STATIC UINT32 Color(CONST VOID *Ctx,UINTN X,UINTN Y,UINTN Stage){
 CONST volatile OBS *R=WIT((CONST B22_CONTEXT *)Ctx);
 return OpdTilePixel(X,Y,Stage,R->Mpidr,R->Hz,Stage==1?R->FirstHash:R->FinalHash,
                     Stage==1?R->PreDaif:R->PostDaif);
}
#endif
