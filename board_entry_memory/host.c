/* Host-only metadata simulation. The command reads descriptors on stdin.
 * No host address is constructed from an EFI physical address. */
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include "BoardAdmission.c"
#include "Policy.c"
#include "Window.h"

static B22_MAP Original,Test;
static OPD_RANGE Extra[OPD_MAX_RANGES];
static void Controls(OPD_WINDOW W) {
 OPD_WINDOW Changed=W,Selected;
 OPD_ROW D={7,W.Base,0,OPD_WINDOW_PAGES,0x100f};
 OPD_RANGE Deny;
 Test.Version=1;Test.Stride=48;Test.Count=1;Test.Rows[0]=D;
 assert(OpdWindowPick(&Test,NULL,0,&Selected) && !memcmp(&W,&Selected,sizeof(W)));
 assert(OpdWindowCheck(&Test,NULL,0,&W,7));
 assert(!OpdWindowCheck(&Test,NULL,0,&W,2));
 assert(!OpdWindowCheck(&Test,NULL,0,&W,1));
 Test.Rows[0].Type=2;
 assert(OpdWindowCheck(&Test,NULL,0,&W,2));
 assert(!OpdWindowPick(&Test,NULL,0,&Selected) && !Selected.Base);
 Test.Rows[0].Pages--;
 assert(!OpdWindowCheck(&Test,NULL,0,&W,2)); /* unmapped tail still owned */
 Test.Rows[0].Physical+=OPD_ENTRY_PREFIX;
 assert(!OpdWindowCheck(&Test,NULL,0,&W,2)); /* omitted prefix */
 Test.Rows[0]=D;
 Test.Rows[0].Virtual=W.Base+OPD_PAGE;
 assert(!OpdWindowPick(&Test,NULL,0,&Selected));
 Test.Rows[0]=D;
 const UINT64 bad[]={0,1,0x2008,0x4008,0x8008,0x20008,0x40008,OPD_RUNTIME|8};
 for(UINTN i=0;i<OPD_COUNT(bad);i++){
  Test.Rows[0].Attributes=bad[i];
  assert(!OpdWindowPick(&Test,NULL,0,&Selected));
 }
 Test.Rows[0]=D; Test.Count=2;Test.Rows[1]=D;
 assert(!OpdWindowPick(&Test,NULL,0,&Selected)); /* overlap */
 Test.Rows[0].Pages=1; Test.Rows[1].Pages--; Test.Rows[1].Physical+=OPD_PAGE;
 assert(!OpdWindowPick(&Test,NULL,0,&Selected)); /* joined descriptors */
 Test.Rows[0]=D; Test.Count=1;
 Deny=(OPD_RANGE){W.Base-1,W.Base};
 assert(OpdWindowCheck(&Test,&Deny,1,&W,7));
 Deny.End++;
 assert(!OpdWindowPick(&Test,&Deny,1,&Selected));
 Deny=(OPD_RANGE){W.End-1,W.End};
 assert(!OpdWindowCheck(&Test,&Deny,1,&W,7));
 Deny.Start++;
 assert(!OpdWindowCheck(&Test,&Deny,1,&W,7));
 assert(!OpdWindowPick(&Test,NULL,1,&Selected));
 Changed.Kernel-=OPD_PAGE;
 assert(!OpdWindowCheck(&Test,NULL,0,&Changed,7));
 Changed=W;Changed.End--;
 assert(!OpdWindowCheck(&Test,NULL,0,&Changed,7));
 Test.Rows[0].Pages=MAX_UINT64;
 assert(!OpdWindowPick(&Test,NULL,0,&Selected));
 Test.Rows[0]=D; Test.Stride=39;
 assert(!OpdWindowPick(&Test,NULL,0,&Selected));
 Test.Stride=48;Test.Version=2;
 assert(!OpdWindowPick(&Test,NULL,0,&Selected));
}

int main(void){
 UINTN Count;
 OPD_WINDOW W;
 while(scanf("%zu%zu",&Original.Count,&Count)==2){
  assert(Original.Count<=OPD_MAX_ROWS && Count<=OPD_MAX_RANGES);
  Original.Version=1;Original.Stride=48;
  for(UINTN i=0;i<Original.Count;i++){
   OPD_ROW *D=&Original.Rows[i];
   assert(scanf("%"SCNu32" %"SCNu64" %"SCNu64" %"SCNu64" %"SCNu64,
          &D->Type,&D->Physical,&D->Virtual,&D->Pages,&D->Attributes)==5);
  }
  for(UINTN i=0;i<Count;i++)
   assert(scanf("%"SCNu64" %"SCNu64,&Extra[i].Start,&Extra[i].End)==2);
  if(OpdWindowPick(&Original,Extra,Count,&W)){
   assert(OpdWindowCheck(&Original,Extra,Count,&W,7));
   Controls(W);
  }
  printf("%"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64"\n",
         OpdMapHash(Original.Rows,Original.Count),W.Base,W.Kernel,W.End);
 }
 return ferror(stdin);
}
