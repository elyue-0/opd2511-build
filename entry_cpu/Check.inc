extern CONST UINT32 OpdEntryFaultVectors[];
STATIC BOOLEAN EntryVectorsOk(CONST B22_CONTEXT *C){
 UINTN I;
 UINT64 V=(UINTN)OpdEntryFaultVectors;
 CONST volatile UINT32 *Code=(CONST volatile UINT32 *)(UINTN)V;
 if((V&2047U)||V<C->ImageBase||C->ImageBytes<2048||
    V-C->ImageBase>C->ImageBytes-2048||
    !Object(&C->Map,V,2048,TRUE,&C->Arch))return FALSE;
 for(I=0;I<16;I++)if(Code[I*32]!=0x14000000U)return FALSE;
 return TRUE;
}
