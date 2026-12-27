/* Pre-MMU diagnostic only. Include Window.h after B28 Policy.c first.
 * Caller owns a checked allocation and validates application, mappings and
 * disjointness on the current map. Never service calls, cache ops or branches
 * into the payload here. Addresses are identity-mapped for the loader.
 */
#ifndef OPD_PRE_MMU_PAYLOAD_H
#define OPD_PRE_MMU_PAYLOAD_H
#ifndef OPD_ENTRY_WINDOW_H
#error "include Window.h first"
#endif
#include "BootArgs.h"
#include "PayloadOffsets.h"

STATIC_ASSERT (sizeof (UINTN)==8, "requires 64-bit loader");
STATIC_ASSERT (OPD_COUNT(OpdPayloadSegments)==OPD_SEGMENT_COUNT, "source layout");
STATIC_ASSERT (OPD_SEGMENT_COUNT>0 && OPD_SEGMENT_COUNT<=64, "segment count");
STATIC_ASSERT ((OPD_LINK_BASE&(OPD_ENTRY_BLOCK-1))==OPD_ENTRY_PREFIX, "identity bias");
STATIC_ASSERT (OPD_VM_SPAN<=OPD_ARGS_OFF && (OPD_ARGS_OFF&0x3fff)==0, "boot_args alignment");
STATIC_ASSERT (OPD_DIAG_OFF==OPD_ARGS_OFF+sizeof(DARWIN_BOOT_ARGS), "record start");
STATIC_ASSERT (OPD_DIAG_OFF+OPD_DIAG_CAP==OPD_TOP_OFF, "record bounds");
STATIC_ASSERT (OPD_TOP_OFF==OPD_ARGS_OFF+0x4000 && OPD_TOP_OFF<=OPD_XNU_BYTES-OPD_ENTRY_BLOCK,
               "initial mapping");
STATIC_ASSERT (OPD_TABLE_OFF+OPD_TABLE_BYTES<=OPD_VM_SPAN && OPD_ENTRY_OFF+4<=OPD_VM_SPAN,
               "linked offsets");

/* Also call this with the actual EFI_LOADED_IMAGE_PROTOCOL range. */
STATIC inline BOOLEAN OpdPayloadInImage(UINT64 Base,UINT64 Bytes){
 UINT64 Start=(UINTN)OpdPayloadSource,End=(UINTN)OpdPayloadSourceEnd;
 return Base && Bytes<=MAX_UINT64-Base && Start>=Base && End<=Base+Bytes &&
        End>Start && End-Start==OPD_SOURCE_BYTES;
}

STATIC inline BOOLEAN OpdPayloadOutside(CONST OPD_WINDOW *W,CONST VOID *P,UINTN N){
 UINTN A=(UINTN)P;
 return A && N<=MAX_UINT64-A && (A>=W->End || A+N<=W->Base);
}

STATIC inline VOID OpdPayloadArgs(CONST OPD_WINDOW *W,DARWIN_BOOT_ARGS *A){
 UINTN I;
 for(I=0;I<sizeof(*A);I++)((volatile UINT8 *)A)[I]=0;
 A->Revision=2;A->Version=2;
 A->VirtualBase=OPD_LINK_BASE;A->PhysicalBase=W->Kernel;
 A->MemorySize=OPD_XNU_BYTES;A->MemorySizeActual=OPD_XNU_BYTES;
 A->TopOfKernelData=W->Kernel+OPD_TOP_OFF;
 /* No tree, video, command line or release-kernel claim. */
}

/* Source-only pass before the first store, then complete source/destination
 * comparisons on readback. The per-segment FNV checks are drift detectors.
 * Source identity is bound at generation by audit + SHA-256 and at PE review. */
STATIC inline BOOLEAN OpdPayloadCheck(CONST OPD_WINDOW *W,CONST VOID *Record,UINTN RecordBytes,
                                       BOOLEAN ReadBack){
 UINTN I,J,Last=0,Packed=0;
 DARWIN_BOOT_ARGS A;
 CONST volatile UINT8 *K,*R=Record,*S=OpdPayloadSource;
 if(!W||!W->Base||(W->Base&(OPD_ENTRY_BLOCK-1))||
    W->Base>MAX_UINT64-OPD_WINDOW_BYTES||W->Kernel!=W->Base+OPD_ENTRY_PREFIX||
    W->End!=W->Base+OPD_WINDOW_BYTES||RecordBytes>OPD_DIAG_CAP||
    (RecordBytes?!OpdPayloadOutside(W,Record,RecordBytes):Record!=NULL)||
    !OpdPayloadOutside(W,W,sizeof(*W))||
    !OpdPayloadOutside(W,OpdPayloadSegments,sizeof(OpdPayloadSegments))||
    !OpdPayloadInImage((UINTN)OpdPayloadSource,OPD_SOURCE_BYTES)||
    !OpdPayloadOutside(W,OpdPayloadSource,OPD_SOURCE_BYTES))return FALSE;
 K=(CONST volatile UINT8 *)(UINTN)W->Kernel;
 if(ReadBack)for(J=0;J<OPD_ENTRY_PREFIX;J++)
  if(((CONST volatile UINT8 *)(UINTN)W->Base)[J])return FALSE;
 for(I=0;I<OPD_SEGMENT_COUNT;I++){
  CONST OPD_PAYLOAD_SEGMENT *D=&OpdPayloadSegments[I];
  UINT64 H=0xcbf29ce484222325ULL;
  if(!D->Size||D->Offset<Last||D->Offset>OPD_VM_SPAN||D->Size>OPD_VM_SPAN-D->Offset||
     D->Copy>D->Size||D->Packed!=Packed||D->Copy>OPD_SOURCE_BYTES-Packed)return FALSE;
  if(ReadBack)for(J=Last;J<D->Offset;J++)if(K[J])return FALSE;
  for(J=0;J<D->Copy;J++){
   UINT8 V=S[Packed+J];
   H=(H^V)*0x100000001b3ULL;
   if(ReadBack && K[D->Offset+J]!=V)return FALSE;
  }
  if(H!=D->Hash)return FALSE;
  if(ReadBack)for(J=D->Copy;J<D->Size;J++)if(K[D->Offset+J])return FALSE;
  Packed+=D->Copy;
  Last=D->Offset+D->Size;
 }
 if(Packed!=OPD_SOURCE_BYTES||Last!=OPD_VM_SPAN)return FALSE;
 if(!ReadBack)return TRUE;
 for(J=Last;J<OPD_ARGS_OFF;J++)if(K[J])return FALSE;
 OpdPayloadArgs(W,&A);
 for(J=0;J<sizeof(A);J++)if(K[OPD_ARGS_OFF+J]!=((CONST UINT8 *)&A)[J])return FALSE;
 for(J=0;J<RecordBytes;J++)if(K[OPD_DIAG_OFF+J]!=R[J])return FALSE;
 for(J=OPD_DIAG_OFF+RecordBytes;J<OPD_TOP_OFF;J++)if(K[J])return FALSE;
 return TRUE;
}

/* Record is an independent, stable template outside the owned allocation.
 * NULL is accepted only with size zero. No comparison touches the unused tail. */
STATIC inline BOOLEAN OpdPayloadVerify(CONST OPD_WINDOW *W,CONST VOID *Record,UINTN RecordBytes){
 return OpdPayloadCheck(W,Record,RecordBytes,TRUE);
}

STATIC inline BOOLEAN OpdPayloadLoad(CONST OPD_WINDOW *W,CONST VOID *Record,UINTN RecordBytes){
 UINTN I,J,Last=0;
 DARWIN_BOOT_ARGS A;
 volatile UINT8 *K;
 CONST volatile UINT8 *R=Record,*S=OpdPayloadSource;
 if(!OpdPayloadCheck(W,Record,RecordBytes,FALSE))return FALSE;
 K=(volatile UINT8 *)(UINTN)W->Kernel;
 for(J=0;J<OPD_ENTRY_PREFIX;J++)((volatile UINT8 *)(UINTN)W->Base)[J]=0;
 for(I=0;I<OPD_SEGMENT_COUNT;I++){
  CONST OPD_PAYLOAD_SEGMENT *D=&OpdPayloadSegments[I];
  for(J=Last;J<D->Offset;J++)K[J]=0;
  for(J=0;J<D->Copy;J++)K[D->Offset+J]=S[D->Packed+J];
  Last=D->Offset+D->Copy;
 }
 for(J=Last;J<OPD_ARGS_OFF;J++)K[J]=0;
 OpdPayloadArgs(W,&A);
 for(J=0;J<sizeof(A);J++)K[OPD_ARGS_OFF+J]=((CONST UINT8 *)&A)[J];
 for(J=0;J<RecordBytes;J++)K[OPD_DIAG_OFF+J]=R[J];
 for(J=OPD_DIAG_OFF+RecordBytes;J<OPD_TOP_OFF;J++)K[J]=0;
 return OpdPayloadVerify(W,Record,RecordBytes);
}
#endif
