/* Test-side state only. The loaded M1 prefix and its internal calls are unchanged.
 * Only the fields addressed by this pair of hash-pinned builds are modeled. */
#include "m1_calls.inc"
extern "C" {
void linked_pe(uint32_t, uintptr_t);
uint64_t linked_absolute();
int linked_pop(uint64_t);
int linked_idle_pop();
void linked_clear(int);
int linked_pending();
uint32_t linked_read();
void linked_timer(ArmCpu *, bool);
alignas(64) uint64_t test_thread[128];
#ifdef OPD_LINKED_DISPATCH
alignas(64) volatile uint64_t test_percpu[0x3400 / 8];
alignas(64) volatile uint64_t test_armcpu[64], test_context[64];
#define test_cpu (test_percpu + 0x3000 / 8)
void linked_queue_init(volatile uint64_t *);
void linked_queue_deadline(uint64_t);
#else
alignas(64) volatile uint64_t test_cpu[64];
#endif
volatile uint64_t deadline_log[20];
}
static inline uint64_t compare_tick() {
    __asm__ volatile("isb" ::: "memory");
    return __builtin_arm_rsr64("CNTV_CVAL_EL0");
}

#ifdef OPD_LINKED_DISPATCH
__attribute__((noinline)) static void wait_for_queue(uint64_t target) {
    while (linked_absolute() < target) {}
}
#endif

static void run_deadlines(ArmCpu *cpu) {
    linked_timer(cpu, false);
    test_thread[0x238 / 8] = (uintptr_t)test_cpu;
    test_cpu[0x58 / 8] = 0x1000000abcdefULL;
    __builtin_arm_wsr64("TPIDR_EL1", (uintptr_t)test_thread);
    const uint64_t cpacr = __builtin_arm_rsr64("CPACR_EL1");
    __builtin_arm_wsr64("CPACR_EL1", cpacr | (3u << 20));
    __builtin_arm_isb(15);
    linked_pe(0, OPD_ARGS);
#ifdef OPD_LINKED_DISPATCH
    linked_queue_init(&test_cpu[0x118 / 8]);
    test_cpu[0x150 / 8] = UINT64_MAX;
#endif
    __builtin_arm_wsr64("CPACR_EL1", cpacr);
    __builtin_arm_isb(15);
    __asm__ volatile(".globl _pe_done\n_pe_done:" ::: "memory");
    // Establish min and max clipping with the timer masked. Enable only the
    // far-future setting while sampling a strictly positive decrementer.
    deadline_log[0] = linked_pop(0);
    deadline_log[1] = linked_pop(UINT64_MAX);
    linked_timer(cpu, true);
    deadline_log[2] = linked_read();
    linked_timer(cpu, false);

    // The 100 ms lead and 10 ms synthetic idle cost are test inputs in
    // exposed timebase ticks. Neither is an OPD2511 latency estimate.
    uint64_t hz = *(volatile uint64_t *)(OPD_CLOCK_INFO + 9 * 8);
    deadline_log[3] = linked_absolute() + hz / 10;
    deadline_log[4] = linked_pop(deadline_log[3]);
    deadline_log[5] = compare_tick();
#ifdef OPD_LINKED_DISPATCH
    linked_queue_deadline(deadline_log[3]);
#endif
    deadline_log[6] = linked_idle_pop();
    deadline_log[7] = compare_tick();
    test_cpu[0xa8 / 8] = hz / 100;
    deadline_log[8] = linked_idle_pop();
    deadline_log[9] = compare_tick();
    deadline_log[10] = test_cpu[0xb0 / 8];
    deadline_log[11] = test_cpu[0x110 / 8];
    witness[6] = deadline_log[9];
    linked_timer(cpu, true);
    deadline_log[12] = linked_pending();
    __asm__ volatile(".globl _wait_for_timer\n_wait_for_timer:\n dsb sy\n wfi\n"
                     ".globl _timer_awake\n_timer_awake:" ::: "memory");
    deadline_log[13] = linked_pending();
    deadline_log[14] = linked_read();
    linked_clear(1);
    deadline_log[15] = test_cpu[0xb0 / 8];
    deadline_log[16] = compare_tick();
    deadline_log[17] = linked_pending();
    deadline_log[18] = test_cpu[0x110 / 8];
#ifdef OPD_LINKED_DISPATCH
    // Hold the masked wake until the original empty-queue deadline is due.
    wait_for_queue(deadline_log[3]);
#endif
    deadline_log[19] = linked_absolute();
    __asm__ volatile(".globl _deadline_done\n_deadline_done:" ::: "memory");
}
