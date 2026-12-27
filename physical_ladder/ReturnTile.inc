/* The long-lived orange edge contains the sample captured *before* the
 * OS entry instruction. The stage-2 payload keeps the later retention
 * sample. Both refer to the current run. The original 280 bytes are intact. */
_Static_assert(sizeof(OBS)==280 && sizeof(OBS)+sizeof(UINT64)<=4096-8,"observation page");
#define RETURN_DAIF(C) (*(volatile UINT64 *)(WIT(C)+1))

STATIC UINT32 __attribute__((noinline))
ReturnColor(CONST B22_CONTEXT *C,UINTN T){
 UINT64 D=RETURN_DAIF(C);
 UINT32 Code=48U|((UINT32)(D>>6)&15U);
 return (((Code>>(5-(T-1)/2))^(T-1))&1U)?0xffffffU:0U;
}
STATIC UINT32 Color(CONST VOID *Ctx,UINTN X,UINTN Y,UINTN Stage){
 if(Stage==2 && X<96 && Y<96 && (X<6||X>=90||Y<6||Y>=90)){
  UINTN T=(Y<6||Y>=90?X:Y)/6;
  if(T>=1 && T<=12)return ReturnColor((CONST B22_CONTEXT *)Ctx,T);
 }
 return PayloadColor(Ctx,X,Y,Stage);
}
