/* Temporary cold-entry diagnostic only. Include after the takeover witness.
 * No storage, ADT fallback, kernel patching, protocol lookup or EBS retry. */
#if OPD_PRE_MMU_LOG != 1
#error "a separately audited cold-entry diagnostic kernel is required"
#endif
#define LOG_MAGIC 0x31524c45U
#define LOG_ID ((OPD_TILE_ID & 0x0fffffffU) | (B22_BOARD ? 0xb0000000U : 0x50000000U))
typedef struct {
 UINT32 Magic,Inverse,Tag,NotTag;
 UINT64 Center,RowBytes,Tables,Args,Kernel,Log;
} ENTRY_RECORD;
_Static_assert(sizeof(ENTRY_RECORD)==64 && OPD_DIAG_CAP>=64+25,"diagnostic record");
_Static_assert((OPD_TILE_ID>>28)==(B22_BOARD?13U:4U) && ((LOG_ID&0x0fffffffU)!=0),"target label");
_Static_assert(OPD_LOG_OFF<OPD_LOG_PARK_OFF && OPD_LOG_PARK_OFF<OPD_LOG_REJECT_OFF &&
               OPD_LOG_REJECT_OFF+4<=OPD_VM_SPAN,"terminal kernel log");
VOID EFIAPI DarwinEnter(UINT64,UINT64,UINT64,UINT64,UINT64,UINT64) __attribute__((noreturn));

STATIC BOOLEAN EntryProfile(CONST B22_CONTEXT *C){
 UINT64 Mp,Hz,Ctr;
 REG(Mp,MPIDR_EL1);REG(Hz,CNTFRQ_EL0);REG(Ctr,CTR_EL0);
 if(Mp!=0x80000000ULL||((Ctr>>16)&15U)<2||((Ctr>>16)&15U)>6||C->Frame.Format!=1)return FALSE;
#if B22_BOARD
 return C->Arch.Midr==0x512f0021ULL && Hz==19200000ULL &&
        C->Region.Address==0xfd6e99c0ULL && C->Frame.Stride==3392;
#else
 return C->Arch.Midr==0x000f0510ULL && Hz==62500000ULL &&
        (C->Region.Address==0x46d65380ULL||C->Region.Address==0x46d75380ULL) &&
        C->Frame.Stride==800 && C->Frame.Width==800 && C->Frame.Height==600;
#endif
}
STATIC BOOLEAN WindowMap(B22_CONTEXT *C,BOOLEAN Pick){
 OPD_RANGE Ex[]={{C->ImageBase,C->ImageBase+C->ImageBytes},
                 {C->Allocation,C->Allocation+B25_BYTES},
                 {C->Frame.Base,C->Frame.Base+C->Frame.Bytes}};
 OPD_WINDOW *W=&C->Window;
 if(!Pick && (C->OwnedBase!=W->Base||C->BaseInverse!=~C->OwnedBase))return FALSE;
#if B22_BOARD
 if(Pick)return OpdWindowPick(&C->Map,Ex,OPD_COUNT(Ex),W);
 return OpdWindowCheck(&C->Map,Ex,OPD_COUNT(Ex),W,2);
#else
 /* Fixed ArmVirt test slot. It is never eligible in a device build. */
 UINTN I;
 if(Pick){
  W->Base=0x48000000ULL;W->Kernel=W->Base+OPD_ENTRY_PREFIX;W->End=W->Base+OPD_WINDOW_BYTES;
 }
 if(W->Base!=0x48000000ULL||W->Kernel!=W->Base+OPD_ENTRY_PREFIX||
    W->End!=W->Base+OPD_WINDOW_BYTES||!OpdWindowExtras(Ex,OPD_COUNT(Ex)))return FALSE;
 for(I=0;I<OPD_COUNT(Ex);I++)if(W->Base<Ex[I].End && Ex[I].Start<W->End)return FALSE;
 return B22Cover(&C->Map,W->Base,OPD_WINDOW_BYTES,Pick?7:2,FALSE);
#endif
}
STATIC BOOLEAN EntryBytes(B22_CONTEXT *C,BOOLEAN Load){
 ENTRY_RECORD R;
 if(!EntryProfile(C)||!WindowMap(C,FALSE)||
    !Pages(C->Window.Base,OPD_WINDOW_BYTES,TRUE,FALSE,&C->Arch))return FALSE;
 R.Magic=LOG_MAGIC;R.Inverse=~LOG_MAGIC;R.Tag=LOG_ID;R.NotTag=~LOG_ID;
 R.Center=C->Region.Address;R.RowBytes=C->Frame.Stride*4;
 R.Kernel=C->Window.Kernel;R.Args=R.Kernel+OPD_ARGS_OFF;
 R.Tables=R.Kernel+OPD_TABLE_OFF;R.Log=R.Kernel+OPD_LOG_OFF;
 return Load?OpdPayloadLoad(&C->Window,&R,sizeof(R)):OpdPayloadVerify(&C->Window,&R,sizeof(R));
}
STATIC BOOLEAN PrepareEntry(B22_CONTEXT *C){
 EFI_PHYSICAL_ADDRESS Pa;
 CONST UINT8 Widths[]={16,16};
 UINT64 Vals[2];
 if(!Fresh(C)||!EntryProfile(C)||C->OwnedBase||C->BaseInverse||!WindowMap(C,TRUE))return FALSE;
 Pa=C->Window.Base;
 if(C->Bs->AllocatePages(AllocateAddress,EfiLoaderData,OPD_WINDOW_PAGES,&Pa)!=EFI_SUCCESS)return FALSE;
 if(Pa!=C->Window.Base)return FALSE;
 C->OwnedBase=Pa;C->BaseInverse=~Pa;
 if(!Fresh(C)||!EntryBytes(C,TRUE))return FALSE;
 Vals[0]=Pa;Vals[1]=C->Window.Kernel+OPD_ENTRY_OFF;
 return Numbers("XNU_READY",Vals,Widths,2);
}
/* Only the pre-attempt failure path can get here. A mismatched ownership
 * record is terminal. Never free memory at an inferred address. */
STATIC BOOLEAN ReleaseEntry(B22_CONTEXT *C){
 if(!C->OwnedBase)return !C->BaseInverse;
 return Capture(C->Bs,&C->Map)&&ScreenImage(C)&&WindowMap(C,FALSE)&&
        C->Bs->FreePages(C->OwnedBase,OPD_WINDOW_PAGES)==EFI_SUCCESS;
}
STATIC VOID EnterXnu(B22_CONTEXT *C) __attribute__((noreturn));
STATIC VOID EnterXnu(B22_CONTEXT *C){
 UINT64 Hash,Mask,K;
 if(!Trace("ORANGE_DWELL")||!PostDwell()||!SnapshotReady(C)||WIT(C)->State!=2||
    !EntryBytes(C,FALSE)||!RawMatches(C,C->Check,&Hash))PostHold("HOLD ENTRY_BYTES");
 REG(Mask,DAIF);
 if(Mask!=0x3c0ULL||!Trace("XNU_BRANCH"))PostHold("HOLD ENTRY_EDGE");
 K=C->Window.Kernel;
 /* Flush only the materialized interval. x4=x5=0 disables the historical
    DarwinBoot corner marker. Only the linked cold path paints yellow. */
 DarwinEnter(K+OPD_ARGS_OFF,K+OPD_ENTRY_OFF,C->OwnedBase,OPD_ENTRY_PREFIX+OPD_TOP_OFF,0,0);
}
