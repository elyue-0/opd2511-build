/* Test-only EL1 and EL0 share one flat, MMU-off image and a relocated commpage.
 * The kernel and library code is drawn from hash-pinned sources at build time. */
#include "secure.inc"
#include "clock_info.h"
#include "constants.inc"

typedef int boolean_t;
typedef int kern_return_t;
#define TRUE 1
#define FALSE 0
#define __unused __attribute__((unused))
#define __probable(x) (x)
#define os_compiler_barrier() __asm__ volatile("" ::: "memory")
#define os_atomic_store_wide(p, x, order) __atomic_store_n(p, x, __ATOMIC_RELAXED)
#define os_atomic_load(p, order) __atomic_load_n(p, __ATOMIC_RELAXED)
#define os_atomic_inc(p, order) __atomic_fetch_add(p, 1, __ATOMIC_RELAXED)
#define MAX_CPUS 1
#define _COMM_PAGE_RW_OFFSET 0
#define commPagePtr _COMM_PAGE_START_ADDRESS
static uint64_t rtclock_base_abstime;
static struct { volatile uint64_t cpu_base_timebase; } cpu;
#define getCpuDatap() (&cpu)
static unsigned cpu_number(void) {
    unsigned n = __builtin_arm_rsr64("MPIDR_EL1") & 0xff;
    if (n >= MAX_CPUS) panic("unexpected CPU number");
    return n;
}

static char *arguments;
static char *PE_boot_args(void) { return arguments; }
#include "args.inc"
clock_frequency_info_t gPEClockFrequencyInfo;
vm_offset_t pe_arm_get_soc_base_phys(void);
#include "identify.inc"

/* The EL0 C wrapper calls the separately assembled libsyscall function. */
extern uint64_t mach_absolute_time(void);
#include "continuous.inc"

/* The EL1 implementation needs a distinct symbol in the combined test image. */
#define mach_absolute_time kernel_absolute_time
#include "routines.inc"
#include "absolute.inc"
typedef struct { uint64_t x[1]; } arm_saved_state_t;
#define saved_state64(s) (s)
#include "trap.inc"
static void dispatch(int32_t trap_no, arm_saved_state_t *state) {
    switch (trap_no) {
#include "case.inc"
    default:
        panic("unexpected SVC number");
    }
}

volatile uint64_t opd_trap_count;
uint64_t opd_kernel_time(uint64_t esr, uint64_t trap) {
    if (esr != (0x56000000 | SWI_SYSCALL)) panic("unexpected synchronous exception");
    arm_saved_state_t frame;
    dispatch((int32_t)trap, &frame);
    opd_trap_count = native_timebase_trap_total();
    return frame.x[0];
}

#include "commpage.inc"
extern const char opd_vectors[], user_start[];
__attribute__((noreturn))
void opd_start(const void *tree, size_t length, char *cmd, uintptr_t guard,
               uint64_t offset, uint64_t asleep) {
    __stack_chk_guard = guard;
    __builtin_arm_wsr64("SCTLR_EL1", __builtin_arm_rsr64("SCTLR_EL1") | 2u);
    __builtin_arm_isb(ISB_SY);
    arguments = cmd;
    SecureDTInit(tree, length);
    pe_identify_machine(NULL);
    rtclock_base_abstime = cpu.cpu_base_timebase = offset;
    commpage_update_timebase();
    commpage_update_mach_continuous_time(asleep);
#include "publish.inc"
    uint64_t cntkctl = __builtin_arm_rsr64(KERNEL_CNTKCTL_EL1);
#include "cntkctl.inc"
    __builtin_arm_wsr64("VBAR_EL1", (uintptr_t)opd_vectors);
    __builtin_arm_wsr64("SP_EL0", OPD_SP0);
    __builtin_arm_wsr64("ELR_EL1", (uintptr_t)user_start);
    __builtin_arm_wsr64("SPSR_EL1", 0x3c0);  /* EL0t, asynchronous exceptions masked. */
    __asm__ volatile("isb\n eret" ::: "memory");
    __builtin_unreachable();
}
