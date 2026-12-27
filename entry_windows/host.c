/* Only data in this process. The staged map parser, comparison and stack
 * guards are compiled verbatim by test_boundary.py. This callback supplies
 * recorded descriptors or explicit failures, never an EFI implementation. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "fixture.h"
#define REQUIRE(x) do { if (!(x)) {fprintf(stderr,"line %d: %s\n",__LINE__,#x); exit(1);} } while(0)

static B22_MAP Sample;
static unsigned Calls;
static EFI_STATUS Response;

static EFI_STATUS RecordedMap(UINTN *size, EFI_MEMORY_DESCRIPTOR *dst, UINTN *key, UINTN *stride, UINT32 *rev) {
    Calls++;
    if (Response != EFI_SUCCESS) return Response;
    REQUIRE(*size == B22_RAW_BYTES);
    *key=Sample.Key; *stride=Sample.Stride; *rev=Sample.Version;
    *size=Sample.Count * Sample.Stride;
    REQUIRE(*size<=B22_RAW_BYTES);
    memcpy(dst,Sample.Raw,*size);
    return EFI_SUCCESS;
}

int main(int argc,char **argv) {
    REQUIRE(argc == 2);
    FILE *in = fopen(argv[1],"rb");
    REQUIRE(in && fread(&Sample,1,sizeof(Sample),in)==sizeof(Sample) && fgetc(in)==EOF);
    REQUIRE(fclose(in)==0);
    REQUIRE(B22MapOk(&Sample) && Sample.Count==77 && Sample.Stride==48);
    EFI_BOOT_SERVICES bs = {.GetMemoryMap=RecordedMap};
    B22_CONTEXT *c=aligned_alloc(4096,B25_BYTES);
    REQUIRE(c);
    memset(c,0,B25_BYTES);
    c->Magic=B22_MAGIC; c->Guard=B22_GUARD; c->EndGuard=~B22_GUARD;
    const UINT64 base=(UINTN)c;
    c->Allocation=base; c->Bs=&bs; c->Map=Sample;
    UINT64 *guard=(UINT64 *)(UINTN)(base+B25_DATA-8);
    *guard=B22_GUARD;
    const UINT64 min=base+B25_DATA+OPD_BS_STACK+OPD_BS_CALL_MARGIN;
    REQUIRE(!OpdBsRoom(0,min) && !OpdBsRoom(base+1,min) && !OpdBsRoom(base,min-16));
    REQUIRE(OpdBsRoom(base,min) && !OpdBsRoom(base,min+1));
    REQUIRE(OpdBsRoom(base,base+B25_BYTES-16) && !OpdBsRoom(base,base+B25_BYTES));
    REQUIRE(!OpdBsRoom(MAX_UINT64-4095,min));
    REQUIRE(Revalidate(c) && Calls==1 && !memcmp(&Sample,&c->Map,sizeof(Sample)));
    REQUIRE(!OpdSameMap(&c->Map,&c->Map) && !OpdSameMap(NULL,&c->Map));
    /* Firmware ABI padding and descriptor slack do not participate in the comparison. */
    ((UINT8*)Sample.Raw)[4]^=1;
    ((UINT8*)Sample.Raw)[47]^=1;
    REQUIRE(Revalidate(c));
    Sample=c->Map;
    for (UINTN i=0;i<Sample.Count;i++){
        const UINTN fields[]={0,8,16,24,32};
        for (UINTN j=0;j<OPD_COUNT(fields);j++){
            UINT8 *byte=(UINT8*)Sample.Raw+Sample.Stride*i+fields[j];
            *byte^=1;
            REQUIRE(!Revalidate(c));
            *byte^=1;
            REQUIRE(!memcmp(&Sample,&c->Map,sizeof(Sample)));
        }
    }
#define REJECT_CHANGE(field) do { field ^= 1; REQUIRE(!Revalidate(c)); field ^= 1; } while (0)
    REJECT_CHANGE(Sample.Key);
    REJECT_CHANGE(Sample.Version);
    REJECT_CHANGE(Sample.Stride);
    REJECT_CHANGE(Sample.Count);
    REJECT_CHANGE(c->Magic);
    REJECT_CHANGE(c->Guard);
    REJECT_CHANGE(c->Allocation);
    REJECT_CHANGE(c->EndGuard);
    REJECT_CHANGE(*guard);
    Response=EFI_BUFFER_TOO_SMALL;
    REQUIRE(!Revalidate(c));
    Response=EFI_DEVICE_ERROR;
    REQUIRE(!Revalidate(c));
    Response=EFI_SUCCESS;
    REQUIRE(Revalidate(c));
    REQUIRE(Calls==399);
    printf("Captured 77 rows, 385 descriptor mutations refused, %u map calls, stack and guard checks passed\n",Calls);
    free(c);
    return 0;
}
