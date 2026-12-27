/* Disposable EL1h function caller for the diskless ArmVirt alignment control. */
#define OPD_ALIGN_TCG 1
#include "dram-reader.h"

volatile uint64_t observed[4] = {1, 2, 3, 4};
void opd_dram_call(const void *tree, size_t length, uintptr_t guard) {
    __stack_chk_guard = guard;
    uint64_t current;
    __asm__ volatile("mrs %0, sctlr_el1" : "=r"(current));
    __asm__ volatile("msr sctlr_el1, %0\n isb" :: "r"(current | 2) : "memory");
    SecureDTInit(tree, length);
    read_dram();
    observed[0] = gDramBase;
    observed[1] = gDramSize;
    observed[2] = pmap_first_pnum;
    observed[3] = guard;
}
