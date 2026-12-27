/* Freestanding ABI probe. Generated includes contain only pinned XNU excerpts. */
#include <pexpert/arm64/board_config.h>
#include <arm64/proc_reg.h>
#include <mach/arm/vm_param.h>
#include <libkern/section_keywords.h>
#include <stdint.h>
#include "boot.inc"
#include "pool.inc"

#define offsetof(T, m) __builtin_offsetof(T, m)
#define DECLARE(name, expr) ((unsigned long long)(expr)),
__attribute__((used,section("__DATA,__abi")))
const unsigned long long abi[] = {
    sizeof(struct boot_args), ARM_PGBYTES, ARM_PGSHIFT, BOOTSTRAP_TABLE_SIZE,
    TTE_SHIFT, TTE_PGENTRIES, ARM_TT_L1_SHIFT, ARM_TT_L2_SHIFT, ARM_TT_L3_SHIFT,
    VM_KERNEL_LINK_ADDRESS, TCR_EL1_BOOT,
#ifdef TCR_EL1_USER
    TCR_EL1_USER,
#else
    0,
#endif
    KERNEL_STACK_SIZE, INTSTACK_SIZE, EXCEPSTACK_SIZE, __builtin_ctz(KERNEL_STACK_SIZE),
#include "declare.inc"
};

/* Use the original arm_init selector and two local variables.
 * The optimizer can fold the result without evaluating any target code. */
unsigned selected_shifts(const boot_args *args)
{
    int PAGE_SHIFT_CONST, page_shift_user32;
#include "selector.inc"
    return ((unsigned)page_shift_user32 << 16) | (unsigned)PAGE_SHIFT_CONST;
}
