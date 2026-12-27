/* Include after the B28 DirectRead/DirectWrite definitions. Caller has
 * completed the final map/stack gate or the post-EBS retention gate.
 * Never retry a failed transition. The pre-EBS caller may still restore its
 * independent GOP backup. Post-EBS failure must be terminal. */
#define LADDER_VIOLET 0xb000ffU
#define LADDER_CYAN   0x00ffffU
#define LADDER_WRITES 2124U
_Static_assert(B25_N==96U,"16 by 16 optical grid at 6 pixels per module");

STATIC BOOLEAN LadderBorder(UINTN X,UINTN Y){
 return (X<6||Y<6||X>=90||Y>=90)&&!(X<6&&Y<6);
}
/* The final B27Rewrite must see the cyan frame and all initial data bits. */
STATIC UINT32 LadderSource(CONST VOID *Ctx,UINTN X,UINTN Y){
 return LadderBorder(X,Y)?LADDER_CYAN:Color(Ctx,X,Y,1);
}
STATIC BOOLEAN LadderReady(CONST B22_CONTEXT *C,BOOLEAN PostExit){
 UINT64 Sp;
 if(!C->Painted||C->FinalMask!=255||!C->MapHash)return FALSE;
 if(PostExit)return SnapshotReady(C);
 __asm__ __volatile__("mov %0, sp":"=r"(Sp));
 return Sp>=C->Allocation+B25_DATA&&Sp<C->Allocation+B25_BYTES&&!(Sp&15)&&
  B22MapOk(&C->Map)&&C->MapHash==OpdMapHash(C->Map.Rows,C->Map.Count)&&
  ScreenImage(C)&&SameGop(C)&&RegionPages(C);
}
STATIC BOOLEAN LadderMark(B22_CONTEXT *C,BOOLEAN PostExit,UINT64 *Stores){
 UINT64 H,A;
 UINTN X,Y,I;
 UINT32 Want,Old,Next,Target=PostExit?LADDER_CYAN:LADDER_VIOLET;
 EFI_GRAPHICS_OUTPUT_BLT_PIXEL *Pixel;
 if(!Stores)return FALSE;
 *Stores=0;
 if(!LadderReady(C,PostExit)||!RawMatches(C,C->Pattern,&H)||H!=C->FinalTileHash)return FALSE;
 /* Reject a stale Pattern even if it agrees with the current framebuffer. */
 for(Y=0;Y<B25_N;Y++)for(X=0;X<B25_N;X++){
  Pixel=&C->Pattern[Y*B25_N+X];
  Want=PostExit&&LadderBorder(X,Y)?LADDER_VIOLET:Color(C,X,Y,1);
  if(Pixel->Blue!=(UINT8)Want||Pixel->Green!=(UINT8)(Want>>8)||Pixel->Red!=(UINT8)(Want>>16))return FALSE;
 }
 for(Y=0;Y<B25_N;Y++)for(X=0;X<B25_N;X++){
  if(!LadderBorder(X,Y))continue;
  I=Y*B25_N+X;
  A=C->Region.Address+(Y*C->Frame.Stride+X)*4;
  Want=PostExit?LADDER_VIOLET:Color(C,X,Y,1);
  Old=DirectRead(NULL,A);
  if((Old&0xffffffU)!=B27PixelWord(Want,C->Frame.Format))return FALSE;
  Next=(Old&0xff000000U)|B27PixelWord(Target,C->Frame.Format);
  DirectWrite(NULL,A,Next);
  (*Stores)++;
  if(DirectRead(NULL,A)!=Next)return FALSE;
  Pixel=&C->Pattern[I];
  Pixel->Blue=(UINT8)Target;Pixel->Green=(UINT8)(Target>>8);Pixel->Red=(UINT8)(Target>>16);
 }
 if(*Stores!=LADDER_WRITES||!LadderReady(C,PostExit)||!RawMatches(C,C->Pattern,&H))return FALSE;
 C->FinalTileHash=H;
 return TRUE;
}
