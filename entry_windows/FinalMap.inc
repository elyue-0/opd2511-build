/* The final service calls still use the UEFI AArch64 environment. Leave at
 * least 128 KiB below SP, plus 4 KiB for the checked call frames on the way
 * to GetMemoryMap. The linked frame bound is verified by the host audit. */
#define OPD_BS_STACK (128ULL * 1024)
#define OPD_BS_CALL_MARGIN 4096ULL
_Static_assert(B25_DATA == 40ULL * 4096 && B25_BYTES == 80ULL * 4096, "worker layout");
_Static_assert(B25_BYTES - B25_DATA >= OPD_BS_STACK + 2 * OPD_BS_CALL_MARGIN, "worker stack");

STATIC BOOLEAN OpdBsRoom(UINT64 Base,UINT64 Sp){
 if(!Base || (Base&4095U) || (Sp&15U) || Base>MAX_UINT64-B25_BYTES)return FALSE;
 return Sp>=Base+B25_DATA+OPD_BS_STACK+OPD_BS_CALL_MARGIN && Sp<Base+B25_BYTES;
}

/* Capture() validates the scratch map. Check the key AND every defined
 * descriptor field in order. Ignore undefined padding and descriptor slack.
 * A key of zero is legal. A new key with the same rows still goes to HOLD.
 * Neither the admitted map nor its optical hash is replaced on failure. */
STATIC BOOLEAN OpdSameMap(CONST B22_MAP *A,CONST B22_MAP *B){
 UINTN I;
 if(!A||!B||A==B||A->Key!=B->Key||A->Version!=1||B->Version!=1||
    !A->Count||A->Count>OPD_MAX_ROWS||A->Count!=B->Count||
    A->Stride<40||A->Stride>64||A->Stride%8||A->Stride!=B->Stride)return FALSE;
 for(I=0;I<A->Count;I++){
  CONST OPD_ROW *X=&A->Rows[I], *Y=&B->Rows[I];
  if(X->Type!=Y->Type||X->Physical!=Y->Physical||X->Virtual!=Y->Virtual||
     X->Pages!=Y->Pages||X->Attributes!=Y->Attributes)return FALSE;
 }
 return TRUE;
}

/* Initial is dead after the context allocation. Reuse its PE-backed storage,
 * never the worker stack or the optical witness. The old map has already
 * passed the full PE, worker, window, GOP, translation and readback checks. */
STATIC __attribute__((noinline)) BOOLEAN Revalidate(B22_CONTEXT *C){
 if(!Capture(C->Bs,&Initial)||!OpdSameMap(&C->Map,&Initial))return FALSE;
 return C->Magic==B22_MAGIC && C->Guard==B22_GUARD && C->EndGuard==~B22_GUARD &&
        C->Allocation==(UINTN)C &&
        *(CONST volatile UINT64 *)(UINTN)(C->Allocation+B25_DATA-8)==B22_GUARD;
}
