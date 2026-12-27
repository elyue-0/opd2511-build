// No OS context. An EL1h virtual timer IRQ vector for this diskless test only.
#include <stdint.h>

extern "C" {
volatile uint32_t armcpu_gic_ready, armcpu_gic_boot[8], armcpu_gic_typer_probe[2];
volatile uint64_t witness[8] = {UINT64_MAX};
extern const char vectors[];
[[noreturn]] __attribute__((noinline)) void panic(const char *) {
    for (;;) __asm__ volatile("wfe");
}
}

static uint64_t gRedistStride, gBootAffinity;
static volatile uint32_t gGicShared;
static bool gRemoteGic;
struct ArmCpu {
    uintptr_t dist, redist, affinity, redistBase;
    uint64_t redistSize;
    bool secondary;
    bool initDistributor();
    bool wakeRedistributor(bool);
    void enableGic();
    void enableCPUTimeBase(bool);
};
#include "driver.inc"
#ifdef OPD_LINKED_DEADLINE
#include "deadline_arm64e.hpp"
#endif
#ifdef OPD_LINKED_IDLE
#include "linked.inc"
extern "C" {
int m1_control(int, int);
void m1_probe(uint64_t *);
void m1_timer(ArmCpu *, bool);
void m1_idle();
alignas(16) uint64_t sgi_samples[12] = {UINT64_MAX};
volatile uint64_t resume_samples[4];
}
#endif

#ifdef OPD_LINKED_DISPATCH
#include "dispatch_arm64e.hpp"
#endif

// All unexpected exceptions stop in their own vector slot. Only the current EL
// SPx IRQ handler acknowledges an interrupt. Preserve every GPR it uses.
__asm__(
    ".text\n"
    ".p2align 11\n"
    ".globl _vectors\n"
    "_vectors:\n"
    ".rept 5\n b .\n .space 124\n .endr\n"
#ifdef OPD_LINKED_DISPATCH
    "b _timer_dispatch\n"
#else
    "stp x0, x1, [sp, #-16]!\n"
    "adrp x1, _witness@PAGE\n add x1, x1, _witness@PAGEOFF\n"
    "mrs x0, spsr_el1\n str x0, [x1, #16]\n"
    "mrs x0, elr_el1\n str x0, [x1, #24]\n"
    "mrs x0, cntv_ctl_el0\n str x0, [x1, #32]\n"
    "mrs x0, cntvct_el0\n str x0, [x1, #40]\n"
    "mrs x0, icc_iar1_el1\n str x0, [x1]\n"
    "msr cntv_ctl_el0, xzr\n isb\n"
    "msr icc_eoir1_el1, x0\n isb\n"
    "ldr x0, [x1, #8]\n add x0, x0, #1\n str x0, [x1, #8]\n"
    "ldp x0, x1, [sp], #16\n"
#endif
    ".globl _irq_eret\n _irq_eret:\n eret\n"
    ".p2align 7\n"
    ".rept 10\n b .\n .space 124\n .endr\n");

extern "C" int opd_delivery(uintptr_t gd, uintptr_t rd, uint64_t size) {
    ArmCpu cpu{gd, 0, 0, rd, size, false};
    __asm__ volatile("msr daifset, #15\n msr vbar_el1, %0\n isb" :: "r"(vectors) : "memory");
    if (((read32(gd, 0xffe8) >> 4) & 15) != 3) return 1;
    if (!cpu.wakeRedistributor(true)) return 2;
    cpu.enableGic();
#ifdef OPD_LINKED_IDLE
    m1_timer(&cpu, false);
    if (m1_control(0, 0) != -1) return 5;
    // The linked selfprobe uses SIMD stores to initialize its ten output words.
    uint64_t cpacr;
    __asm__ volatile("mrs %0, cpacr_el1" : "=r"(cpacr));
    __asm__ volatile("msr cpacr_el1, %0\n isb" :: "r"(cpacr | (3ULL << 20)) : "memory");
    sgi_samples[11] = UINT64_MAX;
    m1_probe(&sgi_samples[1]);
    __asm__ volatile("msr cpacr_el1, %0\n isb" :: "r"(cpacr) : "memory");
#elif !defined(OPD_LINKED_DEADLINE)
    cpu.enableCPUTimeBase(false);
#endif
    uint64_t hz;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(hz));
#ifdef OPD_LINKED_DEADLINE
    const uint64_t start = counter();
    run_deadlines(&cpu);
#else
    const uint64_t start = counter(), deadline = start + hz / 100;
    witness[6] = deadline;
    __asm__ volatile("msr cntv_cval_el0, %0\n isb" :: "r"(deadline) : "memory");
#ifdef OPD_LINKED_IDLE
    m1_timer(&cpu, true);
    m1_idle();
    resume_samples[0] = counter();
    uint64_t pending, ctl, mask;
    __asm__ volatile("mrs %0, icc_hppir1_el1\n mrs %1, cntv_ctl_el0\n mrs %2, daif"
                     : "=r"(pending), "=r"(ctl), "=r"(mask));
    resume_samples[1] = pending;
    resume_samples[2] = ctl;
    resume_samples[3] = mask;
    __asm__ volatile(".globl _resume_done\n_resume_done:" ::: "memory");
    if (witness[1] || pending != kVirtualTimerPpi || ctl != 5 || !(mask & 0x80)) return 6;
#else
    cpu.enableCPUTimeBase(true);
#endif
#endif
    __asm__ volatile("msr daifclr, #2\n isb" ::: "memory");
    while (witness[1] == 0) {
        if (counter() - start > hz) return 3;
    }
    __asm__ volatile("msr daifset, #2\n isb" ::: "memory");
    witness[7] = counter();
    return witness[0] == kVirtualTimerPpi && witness[1] == 1 ? 0 : 4;
}
