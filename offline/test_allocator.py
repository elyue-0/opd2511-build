#!/usr/bin/env python3
"""Run the patched XNU placement arithmetic on the host. No guests or source tree writes."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
PATCH = HERE.parent/"m1/stack-alignment.patch"
FILES = ("vm_kern.c","vm_map.c","vm_map_internal.h","vm_map_store.c","vm_map_store_internal.h")


def section(text,start,end):
    i=text.index(start)
    return text[i:text.index(end,i+len(start))]


def function(text,name):
    return section(text,"\n"+name+"(","\n}")+"\n}"


def verify(ok,message):
    if not ok:
        raise RuntimeError(message)


def run(source,temp):
    target=temp/"osfmk/vm"
    target.mkdir(parents=True)
    for name in FILES:
        shutil.copyfile(source/"osfmk/vm"/name,target/name)
    subprocess.run(["git","apply","--no-index","--whitespace=error",str(PATCH)],cwd=temp,check=True)
    kern=(target/"vm_kern.c").read_text()
    store=(target/"vm_map_store.c").read_text()
    vm=(target/"vm_map.c").read_text()
    flags=(source/"osfmk/vm/vm_kern_xnu.h").read_text()
    helper="static inline vm_map_offset_t"+function(kern,"kmem_stack_align_offset")
    forward=function(store,"vm_map_store_lookup_hole_forwards")
    backward=function(store,"vm_map_store_lookup_hole_backwards")
    guard=function(store,"vm_guard_object_find_space_anywhere_aligned")
    original=(source/"osfmk/vm/vm_map_store.c").read_text()
    for symbol in ("vmgo_chunk_reserve_slot","vmgo_chunk_select_random_slot","vm_guard_object_should_fallback"):
        verify(function(store,symbol)==function(original,symbol),"changed selection or fallback "+symbol)
    for name,patched,file in (("vm_map_locate_space_anywhere",vm,"vm_map.c"),
                              ("vm_map_store_find_space",store,"vm_map_store.c"),
                              ("vm_guard_object_find_space_anywhere",store,"vm_map_store.c")):
        old=(source/"osfmk/vm"/file).read_text()
        verify(function(old,name).partition("\n{")[0]==function(patched,name).partition("\n{")[0],
               "entry signature changed "+name)
    for snippet,text in (
        ("kmem_stack_align_offset(flags, mask, fill_start, VM_MAP_PAGE_SIZE(map))",kern),
        ("vmk_flags, stack_offset, &rsv",kern),
        ("size, mask, guard_offset, rsv",vm),("mask, guard_offset, rsv",vm),
        ("vmgo_chunk_select_random_slot(chunk)",guard),("vmsr_make(addr - guard_offset, chunk)",guard)):
        verify(snippet in text,"missing propagation "+snippet)
    verify(store.count("guard_offset, size, mask, rsv);")==2,"hole paths")
    macros=""
    for k in ("KSTACK","GUARD_STACK","GUARD_FIRST","GUARD_LAST"):
        value=re.search(r"\bKMEM_"+k+r"\s*=\s*(0x[0-9a-fA-F]+),",flags).group(1)
        macros+=f"#define KMA_{k} {value}U\n"
    # Compile exact source slices. Only the tree search, candidate slot source and
    # reservation wrapper are outside this test. The oracle enumerates feasible starts.
    parts={
        "FLAGS":macros,"HELPER":helper,
        "FWD_INIT":section(forward,"if (align_offset != 0)", " else if (map->disable_vmentry_reuse)"),
        "FWD_CALC":section(forward,"if (os_add3_overflow(range.min_address,", "if (end <= range.max_address"),
        "FWD_END":section(forward,"if (align_offset != 0) {\n\t\trange.min_address -=", "*rsv = vmsr_make"),
        "BWD_INIT":section(backward,"if (align_offset != 0)", "vms_path_scan(path, range.max_address"),
        "BWD_CALC":section(backward,"if (os_sub_overflow(range.max_address,", "if (start >= range.min_address"),
        "GO_INIT":section(guard,"if (guard_offset != 0)", "if (__improbable(vm_guard_object_should_fallback"),
        "GO_CALC":section(guard,"addr = (addr + guard_offset", "*rsv = vmsr_make"),
    }
    code=TEST
    for name,body in parts.items():
        verify("@"+name+"@" in code,name)
        code=code.replace("@"+name+"@",body)
    (temp/"placement.c").write_text(code)
    subprocess.run([os.environ.get("CC","clang-22"),"-std=c11","-O2","-Wall","-Wextra","-Werror",
                    "-fsanitize=undefined","-fno-sanitize-recover=undefined","placement.c","-o","placement"],
                   cwd=temp,env={**os.environ,"TMPDIR":str(temp)},check=True)
    subprocess.run([str(temp/"placement")],cwd=temp,check=True)


TEST=r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
typedef uint64_t vm_map_offset_t,vm_map_size_t,u64;
typedef unsigned kma_flags_t;
#define KERN_NO_SPACE UINT64_MAX
#define os_add_overflow __builtin_add_overflow
#define os_sub_overflow __builtin_sub_overflow
#define os_add3_overflow(a,b,c,d) (__builtin_add_overflow((a),(b),(d)) || __builtin_add_overflow(*(d),(c),(d)))
@FLAGS@
@HELPER@
struct bounds { u64 min_address, max_address; };
static u64 first(struct bounds range,u64 size,u64 mask,u64 align_offset){
    u64 guard_offset=0, end;
    @FWD_INIT@
    @FWD_CALC@
    if(end>range.max_address) return KERN_NO_SPACE;
    @FWD_END@
    return range.min_address;
}
static u64 last(struct bounds range,u64 size,u64 mask,u64 align_offset){
    u64 guard_offset=0,start;
    @BWD_INIT@
    @BWD_CALC@
    return start<range.min_address?KERN_NO_SPACE:start;
}
static u64 slot(u64 addr,u64 mask,u64 guard_offset,u64 *pad){
    u64 delta=0;
    @GO_INIT@
    *pad=delta;
    @GO_CALC@
    return addr-guard_offset;
}
int main(void) {
    unsigned count=0,slots=0;
    const unsigned stack=KMA_GUARD_FIRST|KMA_GUARD_LAST|KMA_GUARD_STACK|KMA_KSTACK;
    const unsigned cases[]={0,KMA_GUARD_FIRST,KMA_GUARD_FIRST|KMA_GUARD_LAST,
        KMA_GUARD_FIRST|KMA_GUARD_LAST|KMA_KSTACK,
        KMA_GUARD_FIRST|KMA_GUARD_LAST|KMA_GUARD_STACK,stack};
    for (u64 page=4096;page<=16384;page*=4) {
        for (u64 align=page;align<=65536;align*=2) {
            u64 mask=align-1;
            for (unsigned c=0;c<sizeof(cases)/sizeof(cases[0]);c++) {
                unsigned flags=cases[c];
                u64 low=(flags&KMA_GUARD_FIRST)?page:0;
                u64 fill=low+((flags&KMA_GUARD_STACK)?page:0);
                u64 high=(flags&KMA_GUARD_LAST)?page:0;
                u64 override=kmem_stack_align_offset(flags,mask,fill,page);
                u64 offset=override?override:low;
                u64 actual=c==5?fill:low;
                assert(override==((c==5 && align>page)?2*page:0));
                for (u64 n=1;n<=8;n++) {
                    u64 size=fill+n*page+high;
                    for (u64 j=0;j<16;j++) {
                        u64 lo=UINT64_C(0xfffffff400000000)+j*page;
                        for(u64 capacity=1;capacity<=32;capacity++){
                            u64 hi=lo+capacity*page;
                            struct bounds b={lo,hi};
                            u64 a=KERN_NO_SPACE,z=KERN_NO_SPACE;
                            for(u64 x=lo;x+size<=hi;x+=page){
                                if ((x+actual)%align) continue;
                                if(a==KERN_NO_SPACE) a=x;
                                z=x;
                            }
                            assert(first(b,size,mask,offset)==a);
                            assert(last(b,size,mask,offset)==z);
                            count++;
                        }
                        u64 base=UINT64_C(0xfffffff400000000)+j*(UINT64_C(1)<<20);
                        u64 pad;
                        u64 start=slot(base,mask,offset,&pad);
                        assert(start>=base && start+size<=base+size+pad);
                        assert((start+actual)%align==0 && start-base<align);
                        assert(start+fill+n*page+high==start+size);
                        slots++;
                    }
                }
            }
        }
    }
    u64 pad,old=slot(0x100000,16383,4096,&pad);
    assert((old+8192)%16384==4096);
    assert((slot(0x100000,16383,8192,&pad)+8192)%16384==0);
    struct bounds end={UINT64_MAX-0xfff,UINT64_MAX},zero={0,4096};
    assert(first(end,28672,16383,8192)==KERN_NO_SPACE);
    assert(last(zero,28672,16383,8192)==KERN_NO_SPACE);
    printf("PASS forward/backward ranges=%u slot cases=%u baseline=4096 patched=0\n",count,slots);
}
'''

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source",type=Path,help="Pinned XNU source tree, read only")
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        run(args.source.resolve(),Path(tmp))
