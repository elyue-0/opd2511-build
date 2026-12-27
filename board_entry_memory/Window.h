/* OPD2511, M1 4 KiB, no slide. Include after the pinned B28 Policy.c.
 * Pure arithmetic on one current GetMemoryMap. No allocator calls or address
 * dereferences. A successful predicate cannot establish actual page ownership. */
#ifndef OPD_ENTRY_WINDOW_H
#define OPD_ENTRY_WINDOW_H
#ifndef B22_POLICY_H
#error "include B28 Policy.c first"
#endif

#define OPD_XNU_BYTES      (256ULL << 20)
#define OPD_ENTRY_BLOCK    (2ULL << 20)
#define OPD_ENTRY_PREFIX   0x4000ULL
#define OPD_WINDOW_BYTES   (OPD_XNU_BYTES + OPD_ENTRY_PREFIX)
#define OPD_WINDOW_PAGES   (OPD_WINDOW_BYTES / OPD_PAGE)
#define OPD_IDENTITY_LIMIT (1ULL << 39) /* T0SZ=25, tighter than PA or firmware VA */
typedef struct { UINT64 Base, Kernel, End; } OPD_WINDOW;

STATIC inline BOOLEAN OpdWindowExtras(CONST OPD_RANGE *Extra,UINTN Count){
 UINTN I;
 if(Count>OPD_MAX_RANGES||(Count&&!Extra))return FALSE;
 for(I=0;I<Count;I++)if(Extra[I].Start>=Extra[I].End)return FALSE;
 return TRUE;
}

STATIC inline BOOLEAN OpdWindowRow(CONST OPD_ROW *D,UINT32 Kind){
 /* EFI_MEMORY_WP (0x1000) is a cache capability in current UEFI.
    Require WB, reject RP, RO, XP, runtime and all non-cache attributes.
    Prove actual R/W and normal memory separately using B28 Pages(). */
 return D->Type==Kind&&(!D->Virtual||D->Virtual==D->Physical)&&
        (D->Attributes&8ULL)&&!(D->Attributes&~0x101fULL);
}

STATIC inline UINT64 OpdWindowConflict(UINT64 Base,CONST OPD_RANGE *Extra,UINTN Count){
 CONST OPD_RANGE *Lists[]={OpdAndroidReserved,B14BoardDeny,Extra};
 CONST UINTN Sizes[]={OPD_COUNT(OpdAndroidReserved),OPD_COUNT(B14BoardDeny),Count};
 UINTN I,J;
 UINT64 Next=Base;
 for(I=0;I<3;I++)for(J=0;J<Sizes[I];J++){
  CONST OPD_RANGE *D=&Lists[I][J];
  if(Base<D->End && D->Start<Base+OPD_WINDOW_BYTES && Next<D->End)Next=D->End;
 }
 return Next;
}

/* 7 before AllocateAddress. 2 after allocation and again at the final map.
 * The caller must compare the returned address to the selected Base, hold
 * that exact allocation, and never derive ownership from Type 2 alone. */
STATIC inline BOOLEAN OpdWindowCheck(CONST B22_MAP *M,CONST OPD_RANGE *Extra,UINTN Count,
                                     CONST OPD_WINDOW *W,UINT32 Kind){
 UINTN I;
 if(!W||!W->Base||(W->Base&(OPD_ENTRY_BLOCK-1))||
    W->Base>OPD_IDENTITY_LIMIT-OPD_WINDOW_BYTES||
    W->Kernel!=W->Base+OPD_ENTRY_PREFIX||W->End!=W->Base+OPD_WINDOW_BYTES||
    (Kind!=7&&Kind!=2)||!OpdWindowExtras(Extra,Count)||!B22MapOk(M))return FALSE;
 for(I=0;I<OPD_COUNT(OpdAndroidRam);I++)
  if(OpdAndroidRam[I].Start<=W->Base&&W->End<=OpdAndroidRam[I].End)break;
 if(I==OPD_COUNT(OpdAndroidRam)||OpdWindowConflict(W->Base,Extra,Count)!=W->Base)return FALSE;
 for(I=0;I<M->Count;I++){
  CONST OPD_ROW *D=&M->Rows[I];
  if(OpdWindowRow(D,Kind)&&D->Physical<=W->Base&&
     W->End<=D->Physical+D->Pages*OPD_PAGE)return TRUE;
 }
 return FALSE;
}

/* Lowest eligible intersection of one conventional descriptor with one
 * Android bank. Never concatenate adjacent firmware descriptors. Extra is
 * the caller's half-open list of currently occupied or excluded spans. */
STATIC inline BOOLEAN OpdWindowPick(CONST B22_MAP *M,CONST OPD_RANGE *Extra,UINTN Count,OPD_WINDOW *W){
 UINTN I,J;
 UINT64 Best=OPD_IDENTITY_LIMIT;
 if(!W)return FALSE;
 W->Base=W->Kernel=W->End=0;
 if(!OpdWindowExtras(Extra,Count)||!B22MapOk(M))return FALSE;
 for(I=0;I<M->Count;I++){
  CONST OPD_ROW *D=&M->Rows[I];
  if(!OpdWindowRow(D,7))continue;
  for(J=0;J<OPD_COUNT(OpdAndroidRam);J++){
   UINT64 P=D->Physical,Q=D->Physical+D->Pages*OPD_PAGE,Next;
   if(P<OpdAndroidRam[J].Start)P=OpdAndroidRam[J].Start;
   if(Q>OpdAndroidRam[J].End)Q=OpdAndroidRam[J].End;
   if(Q>OPD_IDENTITY_LIMIT)Q=OPD_IDENTITY_LIMIT;
   while(P<Best&&P<Q){
    P=(P+OPD_ENTRY_BLOCK-1)&~(OPD_ENTRY_BLOCK-1);
    if(!P||P>=Best||P+OPD_WINDOW_BYTES>Q)break;
    Next=OpdWindowConflict(P,Extra,Count);
    if(Next==P){Best=P;break;}
    P=Next;
   }
  }
 }
 if(Best==OPD_IDENTITY_LIMIT)return FALSE;
 W->Base=Best;W->Kernel=Best+OPD_ENTRY_PREFIX;W->End=Best+OPD_WINDOW_BYTES;
 return OpdWindowCheck(M,Extra,Count,W,7);
}
#endif
