// User-mode compatibility for the exact XNU SecureDT routines in the test.
// No declarations from this file are compiled into an XNU image.
#include <stdarg.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <assert.h>
#include <sys/types.h>
typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
#define __APPLE_API_PRIVATE 1
#define SECURITY_READ_ONLY_LATE(declaration) declaration
#define kalloc_type(type, flags) malloc(sizeof(type))
#define kfree_type(type, ptr) free(ptr)
static bool os_add3_overflow(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t *r) {
  uintptr_t x;
  return __builtin_add_overflow(a,b,&x) || __builtin_add_overflow(x,c,r);
}
_Noreturn static void panic(const char *fmt, ...) {
  va_list v;
  va_start(v,fmt);
  vfprintf(stderr,fmt,v);
  va_end(v);
  fputc('\n',stderr);
  exit(3);
}
#include "boot.h"
#include "device_tree.h"
#include "device_tree.c"
_Static_assert(sizeof(boot_args)==0x480 && offsetof(boot_args,deviceTreeP)==0x60 &&
               offsetof(boot_args,deviceTreeLength)==0x68 && offsetof(boot_args,bootFlags)==0x470,
               "boot_args offset");
static const void *get(DTEntry n,const char *key,size_t size){
  const void *p=NULL;
  unsigned len=0;
  if(SecureDTGetProperty(n,key,&p,&len)!=kSuccess || len!=size)panic("missing/wrong %s",key);
  return p;
}
static uint64_t num(DTEntry n,const char *key,size_t size){
  uint64_t v=0;
  memcpy(&v,get(n,key,size),size);
  return v;
}
static DTEntry lookup(const char *path) {
  DTEntry d;
  if(SecureDTLookupEntry(NULL,path,&d)!=kSuccess) panic("missing node %s",path);
  return d;
}
static void read_exact(const char *path,void *buf,size_t n){
  FILE *fp=fopen(path,"rb");
  if(!fp || fread(buf,1,n,fp)!=n || fgetc(fp)!=EOF)panic("wrong size %s",path);
  fclose(fp);
}
int main(int argc,char **argv){
  const int restore=(argc==6 && !strcmp(argv[5],"--restore-apfs"));
  const int ram=restore || (argc==6 && !strcmp(argv[5],"--blank-apfs"));
  if(argc!=4 && argc!=5 && !ram)return 1;
  const uint64_t dram_size=argc>=5 ? strtoull(argv[4],NULL,0) : 0x40000000ULL;
  if(dram_size!=0x40000000ULL && dram_size!=0x100000000ULL && dram_size!=(34ULL<<30))panic("unsupported RAM size");
  boot_args a;
  read_exact(argv[1],&a,sizeof(a));
  size_t length=a.deviceTreeLength;
  if(a.Revision!=2 || a.Version!=2 || !length || length>0x3000 ||
     a.memSize!=(restore?0x30000000:ram?0x20000000:0x10000000) || a.memSizeActual!=a.memSize ||
     (uintptr_t)a.deviceTreeP<a.virtBase || (uintptr_t)a.deviceTreeP-a.virtBase>=a.memSize ||
     (uintptr_t)a.deviceTreeP-a.virtBase+length+a.physBase>a.topOfKernelData ||
     a.topOfKernelData>a.physBase+a.memSize-0x200000)panic("boot args range");
  void *tree=malloc(length);
  read_exact(argv[2],tree,length);
  SecureDTInit(tree,length);
  DTEntry chosen=lookup("/chosen");
  DTEntry mapping=lookup("/chosen/memory-map");
  if(num(chosen,"darwinboot-memory-size",8)!=a.memSize)panic("window size");
  if(ram){
    uint64_t rd[2];
    memcpy(rd,get(mapping,"RAMDisk",sizeof(rd)),sizeof(rd));
    if(dram_size!=0x100000000ULL || a.physBase!=0x108004000ULL ||
       rd[0]!=0x110800000ULL || rd[1]!=(restore?0x17000000:0x8000000) ||
       a.topOfKernelData!=rd[0]+rd[1] ||
       (restore && (a.virtBase!=0xfffffff007004000ULL ||
                    (uintptr_t)a.deviceTreeP!=0xfffffff00f7fd000ULL || a.bootFlags)) ||
       a.deviceTreeLength!=10404 ||
       (uintptr_t)a.deviceTreeP-a.virtBase+length+a.physBase>rd[0])panic("RAMDisk range");
  }else{
    const void *b=NULL;
    unsigned n=0;
    if(SecureDTGetProperty(mapping,"RAMDisk",&b,&n)==kSuccess)panic("undeclared RAMDisk");
  }
  if(num(chosen,"dram-base",8)!=0x40000000 || num(chosen,"dram-size",8)!=dram_size ||
     a.physBase<0x40000000 || a.physBase>0x40000000ULL+dram_size-a.memSize)panic("DRAM");
  get(chosen,"random-seed",256);
  DTEntry cpus=lookup("/cpus"),cpu;
  OpaqueDTEntryIterator iter;
  if(SecureDTInitEntryIterator(cpus,&iter)!=kSuccess ||
     SecureDTIterateEntries(&iter,&cpu)!=kSuccess ||
     memcmp(get(cpu,"state",8),"running",8)!=0 || num(cpu,"reg",4)!=0 ||
     num(cpu,"timebase-frequency",4)!=strtoull(argv[3],NULL,0) ||
     !num(cpu,"bus-frequency",4) || SecureDTIterateEntries(&iter,&cpu)!=kIterationDone)panic("CPU");
  DTEntry io;
  if(SecureDTFindEntry("name","arm-io",&io)!=kSuccess ||
     memcmp(get(io,"device_type",10),"qemu-virt",10))panic("arm-io");
  uint64_t ranges[3],gic[4];
  memcpy(ranges,get(io,"ranges",sizeof(ranges)),sizeof(ranges));
  memcpy(gic,get(lookup("/arm-io/intc"),"reg",sizeof(gic)),sizeof(gic));
  if(ranges[0] || ranges[1]!=0x08000000 || ranges[2]!=0x1000000 ||
     gic[0]!=0 || gic[1]!=0x10000 || gic[2]!=0xa0000 || gic[3]!=0xf60000)panic("GICv3 ranges");
  printf("XNU_SECURE_DT_HOST_PASS length=%zu timebase=%s\n",length,argv[3]);
  free(tree);
  return 0;
}
