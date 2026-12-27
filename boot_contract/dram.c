/* Host branch executes only SecureDT and the pinned arm_init DRAM reads.
 * Freestanding mode checks code generation for arm64e using the same declarations. */
#ifdef FREESTANDING
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
#define __APPLE_API_PRIVATE 1
#include "device_tree.h"
extern _Noreturn void panic(const char *fmt, ...);
#define memcpy __builtin_memcpy
#else
#include "secure_dt_host.inc"
#endif

uint64_t gDramBase, gDramSize;
typedef uint32_t ppnum_t;
ppnum_t pmap_first_pnum;
#define atop(addr) ((addr) >> 12)

void read_dram(void) {
    DTEntry chosen = NULL;
    unsigned int dt_entry_size = 0;
#include "dram.inc"
}

#ifndef FREESTANDING
int main(void) {
    _Alignas(8) uint8_t tree[16384];
    size_t size = fread(tree, 1, sizeof(tree), stdin);
    if (!size || size >= sizeof(tree) || ferror(stdin)) return 2;
    SecureDTInit(tree, size);
    read_dram();
    DTEntry chosen;
    void const *base, *length;
    unsigned int n;
    if (SecureDTLookupEntry(NULL, "/chosen", &chosen) != kSuccess ||
        SecureDTGetProperty(chosen, "dram-base", &base, &n) != kSuccess || n != 8 ||
        SecureDTGetProperty(chosen, "dram-size", &length, &n) != kSuccess || n != 8) return 4;
    printf("%llu %llu %u %zu %zu\n", (unsigned long long)gDramBase, (unsigned long long)gDramSize,
           pmap_first_pnum, (size_t)((uint8_t const *)base-tree), (size_t)((uint8_t const *)length-tree));
    return 0;
}
#endif
