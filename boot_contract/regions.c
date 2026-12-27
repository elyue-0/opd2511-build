/* Host fragments only. Boot addresses are integers and never dereferenced.
 * SecureDT reads RAM copies. The XNU exclusion table has a dedicated array. */
#include "dram-reader.h"
#include <limits.h>
#include <sys/param.h>
#include "BootArgs.h"
_Static_assert(sizeof(boot_args) == sizeof(DARWIN_BOOT_ARGS), "argument size");
#define EFI_PAGE_SIZE 4096U
static uint64_t ReadUnaligned64(const void *p) {
    uint64_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}
static void WriteUnaligned64(void *p, uint64_t value) {
    memcpy(p, &value, sizeof(value));
}
#include "MemoryWindow.h"
#include "describe.inc"

typedef uint64_t pmap_paddr_t;
typedef uint64_t vm_map_address_t;
typedef int boolean_t;
#define __unused __attribute__((unused))
static boot_args input;
static char *PE_boot_args(void) { return input.CommandLine; }
#pragma push_macro("__x86_64__")
#undef __x86_64__
#include "bootarg.inc"
#pragma pop_macro("__x86_64__")

static uint64_t avail_start, gPhysBase, mem_size;
#include "memory_types.inc"
static const int PAGE_SHIFT_CONST = ARM_PGSHIFT; /* Fixed 4 KiB profile checked by pages.c. */
static arm_vm_excluded_range_t table[4096];
static void *phystokv(uint64_t addr) {
    if (addr != input.topOfKernelData) panic("unexpected host table location");
    return table;
}
#include "memory_parser.inc"

typedef struct { EFI_MEMORY_DESCRIPTOR d; uint64_t padding; } row;
_Static_assert(sizeof(row) == 48, "descriptor stride");
#define READ(ptr, n) do { if (fread(ptr, 1, n, stdin) != (n)) return 2; } while (0)
static _Alignas(8) uint8_t adt[16384];
static uint8_t *slot(unsigned int offset, unsigned int count) {
    if (!count || count > 64 || offset % 4 || offset < 36 ||
        offset > input.deviceTreeLength || input.deviceTreeLength - offset < count*16) panic("bad slot");
    uint32_t len;
    memcpy(&len, adt+offset-4, 4);
    if (len != count*16) panic("table size");
    for (unsigned int i = 0; i < len; ++i) if (adt[offset+i]) panic("nonempty slot");
    return adt+offset;
}
int main(void) {
    struct { uint32_t count, ex, nex, out, nout; } h;
    row map[32];
    READ(&h, sizeof(h));
    READ(&input, sizeof(input));
    if (h.count > 32 || !input.deviceTreeLength || input.deviceTreeLength > sizeof(adt) ||
        input.memSize < (256ULL<<20) || input.memSize > (16ULL<<30) || input.physBase >= (1ULL<<39) ||
        input.topOfKernelData <= input.physBase || input.topOfKernelData % 16384 ||
        input.topOfKernelData >= input.physBase + input.memSize || input.CommandLine[1023]) return 2;
    READ(adt, input.deviceTreeLength);
    READ(map, h.count*sizeof(row));
    if (fgetc(stdin) != EOF || ferror(stdin)) return 2;
    gPhysBase = input.physBase;
    mem_size = input.memSize;
    avail_start = input.topOfKernelData;
    uint64_t reserve = DARWIN_WINDOW_RESERVE(mem_size);
    if (reserve != ARM_VM_EXCLUDED_RESERVE(mem_size)) return 4;
    uint64_t outside_bytes = 0;
    UINTN excluded_count = 0;
    if (h.count) {
        DARWIN_BOOT_ARGS args;
        memcpy(&args, &input, sizeof(args));
        if (!DescribeWindow(map, h.count*sizeof(row), sizeof(row), gPhysBase, mem_size,
                            avail_start-gPhysBase+reserve, slot(h.ex, h.nex), h.nex,
                            &args, &excluded_count)) return 5;
        memcpy(&input, &args, sizeof(args));
        if (h.nout) DarwinOutsideRanges(map, h.count*sizeof(row), sizeof(row), gPhysBase, mem_size,
                                       65536, 1U<<20, slot(h.out, h.nout), h.nout, &outside_bytes);
    }
    SecureDTInit(adt, input.deviceTreeLength);
    read_dram();
    arm_vm_outside_init();
    arm_vm_excluded_init(&input);
    if (excluded_count != arm_vm_excluded_count || input.memSizeActual != mem_size-arm_vm_excluded_size)
        return 6;
    uint64_t outside = 0, ex = 0, from, to;
    for (unsigned i = 0; arm_vm_outside_range(i, &from, &to); ++i) {
        if (to <= from || from < arm_vm_outside_base || to > arm_vm_outside_end) return 7;
        outside += to-from;
    }
    to = gPhysBase;
    for (unsigned i = 0; i < excluded_count; ++i) {
        uint64_t previous = to;
        if (!arm_vm_excluded_range(previous, &from, &to) || from < previous || to <= from ||
            from < input.topOfKernelData+reserve || to > gPhysBase+mem_size) return 8;
        ex += to-from;
    }
    if (ex != arm_vm_excluded_size || arm_vm_excluded_range(to, &from, &to)) return 9;
    printf("%lu %lu %lu %lu %lu %lu %u %lu\n", reserve, excluded_count, ex, avail_start-input.topOfKernelData,
           (uint64_t)input.memSizeActual, outside_bytes, arm_vm_outside_count, outside);
    return 0;
}
