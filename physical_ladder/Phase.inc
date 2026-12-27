/* Interior data, corners, write count and guard order stay unchanged.
 * Each side repeats two phase bits and DAIF[9:6], MSB first. A one is
 * white then black. The top and bottom are read left to right, both
 * vertical sides top to bottom. The first/last samples are deliberately
 * distinct from the earlier green record and the later orange record. */
STATIC UINT32 PhaseColor(CONST B22_CONTEXT *C,UINTN X,UINTN Y,BOOLEAN PostExit){
 UINTN T=(Y<6||Y>=90?X:Y)/6;
 UINT32 Code;
 UINT64 D;
 if(T<1||T>12)return PostExit?LADDER_CYAN:LADDER_VIOLET;
 D=PostExit?WIT(C)->PostDaif:C->Arch.Daif;
 Code=(PostExit?32U:16U)|((UINT32)(D>>6)&15U);
 return (((Code>>(5-(T-1)/2))^(T-1))&1U)?0xffffffU:0U;
}
