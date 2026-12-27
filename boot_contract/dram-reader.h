/* Host branch executes only SecureDT and the pinned arm_init DRAM reads.
 * Freestanding mode checks code generation for arm64e using the same declarations. */
#if defined(OPD_ALIGN_TCG)
#include "secure_dt_arm64e.inc"
#elif defined(FREESTANDING)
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

__attribute__((noinline)) void read_dram(void) {
    DTEntry chosen = NULL;
    unsigned int dt_entry_size = 0;
#include "dram.inc"
}
