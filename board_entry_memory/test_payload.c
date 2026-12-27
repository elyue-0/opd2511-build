/* Native, unprivileged Linux test. No guest code is executed. Derive the
 * expected bytes from the original LC_SEGMENT_64, not the generated table. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "BoardAdmission.c"
#include "Policy.c"
#include "Window.h"
#include "Payload.h"

static const size_t Used=OPD_ENTRY_PREFIX+OPD_TOP_OFF;
static UINT8 Record[OPD_DIAG_CAP];

static void Expected(const char *Path,const OPD_WINDOW *W,UINT8 *Dest){
 UINT32 Head[8],Cmd[2];
 struct { char Name[16]; UINT64 Va,Size,Offset,Bytes; } Seg;
 UINTN Pos=sizeof(Head),Bytes=0,Count=0,Span=0;
 FILE *F=fopen(Path,"rb");
 assert(F && fread(Head,1,sizeof(Head),F)==sizeof(Head) && Head[0]==0xfeedfacf);
 for(UINTN I=0;I<Head[4];I++){
  assert(!fseek(F,Pos,SEEK_SET) && fread(Cmd,1,sizeof(Cmd),F)==sizeof(Cmd));
  Pos+=Cmd[1];
  if(Cmd[0]!=0x19)continue;
  assert(fread(&Seg,1,sizeof(Seg),F)==sizeof(Seg));
  if(!Seg.Size)continue;
  UINTN Off=Seg.Va-0xfffffff007004000ULL;
  assert(Off<=OPD_VM_SPAN && Seg.Size<=OPD_VM_SPAN-Off && Seg.Bytes<=Seg.Size);
  assert(!fseek(F,Seg.Offset,SEEK_SET));
  assert(fread(Dest+OPD_ENTRY_PREFIX+Off,1,Seg.Bytes,F)==Seg.Bytes);
  Bytes+=Seg.Bytes;
  Count++;
  if(Span<Off+Seg.Size)Span=Off+Seg.Size;
 }
 assert(!fclose(F) && Span==OPD_VM_SPAN && Count==OPD_SEGMENT_COUNT && Bytes==OPD_SOURCE_BYTES);
 UINT8 *A=Dest+OPD_ENTRY_PREFIX+OPD_ARGS_OFF;
 UINT64 Fields[]={0x20002ULL,0xfffffff007004000ULL,W->Kernel,256ULL<<20,W->Kernel+OPD_TOP_OFF};
 memcpy(A,Fields,sizeof(Fields));
 memcpy(A+0x478,&Fields[3],8);
}

int main(int argc,char **argv){
 /* The unused tail and the preceding page are PROT_NONE throughout. */
 const size_t N=OPD_ENTRY_BLOCK+OPD_WINDOW_BYTES+OPD_PAGE;
 void *Raw=mmap(NULL,N,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 assert(Raw!=MAP_FAILED);
 UINTN Base=((UINTN)Raw+OPD_ENTRY_BLOCK)&~(OPD_ENTRY_BLOCK-1);
 OPD_WINDOW W={Base,Base+0x4000,Base+OPD_WINDOW_BYTES};
 UINT8 *B=(UINT8 *)Base,*K=B+OPD_ENTRY_PREFIX;
 assert(!mprotect(B,Used,PROT_READ|PROT_WRITE));
 memset(B,0xa5,Used);
 for(UINTN I=0;I<sizeof(Record);I++)Record[I]=(UINT8)(1+I%255);
 UINTN S=(UINTN)OpdPayloadSource;
 assert(OpdPayloadInImage(S,OPD_SOURCE_BYTES));
 if(argc==1){
  /* Separately linked test image of the right size but wrong source bytes. */
  assert(!OpdPayloadLoad(&W,NULL,0));
  for(UINTN I=0;I<Used;I++)assert(B[I]==0xa5);
  assert(!munmap(Raw,N));
  puts("rejected altered embedded source before first store");
  return 0;
 }
 assert(argc==2);
 assert(OpdPayloadInImage(S-1,OPD_SOURCE_BYTES+1));
 assert(!OpdPayloadInImage(S,OPD_SOURCE_BYTES-1));
 assert(!OpdPayloadInImage(S+1,OPD_SOURCE_BYTES));
 assert(!OpdPayloadInImage(S,MAX_UINT64));
 OPD_WINDOW Bad=W;
 Bad.End--;
 assert(!OpdPayloadLoad(&Bad,NULL,0));
 Bad=W;Bad.Base++;
 assert(!OpdPayloadLoad(&Bad,NULL,0));
 Bad=W;Bad.Kernel--;
 assert(!OpdPayloadLoad(&Bad,NULL,0));
 assert(!OpdPayloadLoad(NULL,NULL,0));
 assert(!OpdPayloadLoad(&W,NULL,1));
 assert(!OpdPayloadLoad(&W,Record,0));
 assert(!OpdPayloadLoad(&W,Record,OPD_DIAG_CAP+1));
 assert(!OpdPayloadLoad(&W,K+OPD_DIAG_OFF,1));
 assert(!OpdPayloadLoad(&W,(VOID *)(W.End-1),1));
 assert(!OpdPayloadLoad(&W,(VOID *)(MAX_UINT64-1),3));
 for(UINTN I=0;I<Used;I++)assert(B[I]==0xa5);

 UINT8 *Expect=calloc(1,Used);
 assert(Expect);
 Expected(argv[1],&W,Expect);
 UINT8 *Diag=Expect+OPD_ENTRY_PREFIX+OPD_DIAG_OFF;
 const UINTN Sizes[]={0,OPD_DIAG_CAP,37};
 for(UINTN I=0;I<OPD_COUNT(Sizes);I++){
  UINTN Len=Sizes[I];
  CONST VOID *Template=Len?Record:NULL;
  memset(Diag,0,OPD_DIAG_CAP);
  memcpy(Diag,Record,Len);
  assert(OpdPayloadLoad(&W,Template,Len));
  assert(!mprotect(B,Used,PROT_READ));
  assert(OpdPayloadVerify(&W,Template,Len));
  assert(!memcmp(B,Expect,Used));
  assert(!mprotect(B,Used,PROT_READ|PROT_WRITE));
 }
 assert(!OpdPayloadVerify(&W,K+OPD_DIAG_OFF,37));
 assert(!OpdPayloadVerify(&W,Record,36));
 Record[0]^=1;
 assert(!OpdPayloadVerify(&W,Record,37));
 Record[0]^=1;
 const UINTN Pos[]={0,OPD_ENTRY_PREFIX-1,OPD_ENTRY_PREFIX,OPD_ENTRY_PREFIX+OPD_ENTRY_OFF,
   OPD_ENTRY_PREFIX+OPD_TABLE_OFF+OPD_TABLE_BYTES-1,OPD_ENTRY_PREFIX+OPD_VM_SPAN-1,
   OPD_ENTRY_PREFIX+OPD_ARGS_OFF,OPD_ENTRY_PREFIX+OPD_ARGS_OFF+0x28,
   OPD_ENTRY_PREFIX+OPD_ARGS_OFF+0x60,OPD_ENTRY_PREFIX+OPD_ARGS_OFF+0x478,
   OPD_ENTRY_PREFIX+OPD_DIAG_OFF+36,OPD_ENTRY_PREFIX+OPD_DIAG_OFF+37,Used-1};
 for(UINTN I=0;I<OPD_COUNT(Pos);I++){
  B[Pos[I]]^=1;
  assert(!OpdPayloadVerify(&W,Record,37));
  B[Pos[I]]^=1;
 }
 for(UINTN I=0;I<OPD_SEGMENT_COUNT;I++){
  CONST OPD_PAYLOAD_SEGMENT *D=&OpdPayloadSegments[I];
  UINTN At=D->Offset+(D->Copy<D->Size?D->Copy:D->Size-1);
  K[At]^=1;
  assert(!OpdPayloadVerify(&W,Record,37));
  K[At]^=1;
 }
 assert(OpdPayloadVerify(&W,Record,37) && !memcmp(B,Expect,Used));
 assert(!munmap(Raw,N));
 free(Expect);
 puts("host segment copy, protected tail, boot_args, record and corruption checks passed");
 return 0;
}
