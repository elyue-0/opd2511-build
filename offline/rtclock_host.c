// User mode only. Clock arithmetic is from the pinned M1 tree. The hardware
// counter, register sink, per-CPU storage and boot-argument query are modeled.
#include <assert.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "clock_info.h"

clock_frequency_info_t gPEClockFrequencyInfo;
static uint32_t target, rtclock_sec_divisor, rtclock_usec_divisor;
static struct { uint32_t numer, denom; } rtclock_timebase_const;
static uint64_t counter, tval, stores;

static bool PE_parse_boot_argn(const char *name, void *value, size_t len) {
    assert(!strcmp(name, "timebase-hz") && len == sizeof(target));
    memcpy(value, &target, len);
    return target != 0;
}

typedef struct {
    uint64_t rtcPop;
    uint32_t cpu_decrementer;
    void (*cpu_set_decrementer_func)(uint32_t);
} cpu_data_t;
static cpu_data_t cpu;
static cpu_data_t *getCpuDatap(void) { return &cpu; }
static void capture(const char *name, uint64_t ticks) {
    assert(!strcmp(name, "CNTV_TVAL_EL0"));
    stores++;
    tval = ticks;
}
#define __builtin_arm_wsr64 capture
#define ml_get_interrupts_enabled() false
#define FALSE false
#define __probable(x) (x)
#define panic(...) abort()
#define NSEC_PER_SEC 1000000000ULL
#define USEC_PER_SEC 1000000ULL

#include "counter.inc"
static uint64_t mach_absolute_time(void) { return timebase_from_counter(counter); }
#include "rtc.inc"

static uint64_t check_pop(uint64_t requested) {
    const uint64_t before = stores, now = mach_absolute_time();
    uint64_t clamped = requested < DECREMENTER_MIN ? DECREMENTER_MIN : requested;
    if (clamped > DECREMENTER_MAX) clamped = DECREMENTER_MAX;
    const uint64_t n = ml_timebase_scale_num, d = ml_timebase_scale_den;
    uint64_t ticks = (clamped * d + n - 1) / n;
    assert(ticks <= DECREMENTER_MAX);
    int delay = setPop(now + requested);
    assert((uint64_t)delay == clamped && cpu.rtcPop == now + clamped);
    assert(stores == before + 1 && cpu.cpu_decrementer == clamped && tval == ticks);
    // A rounded-up hardware deadline must not expire before the Mach deadline.
    assert(timebase_from_counter(counter + ticks) >= cpu.rtcPop);
    return tval;
}

int main(int argc, char **argv) {
    if (argc != 4) return 2;
    const uint64_t physical = strtoul(argv[1], NULL, 10);
    gPEClockFrequencyInfo.timebase_frequency_hz = strtoul(argv[2], NULL, 10);
    target = strtoul(argv[3], NULL, 10);
    native_virtual_timebase();
    PE_register_timebase_callback(timebase_callback);
    assert(physical && physical <= 62500000 && rtclock_sec_divisor >= 1000000);
    const uint64_t n = ml_timebase_scale_num, d = ml_timebase_scale_den;
    uint64_t last_us = 0, bad = 0, backwards = 0;
    clock_sec_t sec;
    clock_usec_t usec;
    // Visit every physical tick in the first second, including the wrap
    // of the fractional seconds field and every phase of the 5:4 scaling.
    for (counter = 0; counter <= physical; counter++) {
        uint64_t mach = mach_absolute_time();
        assert(mach == counter * n / d);
        absolutetime_to_microtime(mach, &sec, &usec);
        bad += usec >= USEC_PER_SEC;
        uint64_t us = sec * USEC_PER_SEC + usec;
        backwards += us < last_us;
        if (n == 5 && d == 4) assert(us == counter * USEC_PER_SEC / physical);
        last_us = us;
    }
    uint64_t ns, interval;
    absolutetime_to_nanoseconds(timebase_from_counter(physical), &ns);
    nanoseconds_to_absolutetime(NSEC_PER_SEC, &interval);
    assert(interval == rtclock_sec_divisor);
    absolutetime_to_microtime(timebase_from_counter(physical - 1), &sec, &usec);
    uint64_t cases[] = {0, 1, 9, 10, 11, 12, 13, 14, 15, 24000, 0x7ffffffe,
                        0x7fffffff, 0x80000000, 0xffffffff};
    for (counter = 0; counter < 4; counter++)
        for (size_t j = 0; j < sizeof(cases)/sizeof(*cases); j++)
            check_pop(cases[j]);
    counter = (1ULL << 55) + 3;
    assert(mach_absolute_time() == (uint64_t)((__uint128_t)counter * n / d));
    uint64_t one_second = check_pop(interval);
    printf("%u %" PRIu64 " %" PRIu64 " %u %u %u %u %" PRIu64 " %" PRIu64 " %" PRIu64
           " %" PRIu64 " %" PRIu64 "\n", rtclock_sec_divisor, n, d,
           rtclock_timebase_const.numer, rtclock_timebase_const.denom, rtclock_usec_divisor,
           usec, bad, backwards, ns, one_second, stores);
}
