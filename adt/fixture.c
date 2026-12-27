// Offline ABI probe, no kernel, no emulator devices. The two Kdebug functions
// and kd_buf declarations come from a local pinned XNU checkout.
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdarg.h>
#include "events.h"
_Static_assert(sizeof(kd_buf)==64 && offsetof(kd_buf,debugid)==48,"unexpected arm64 ABI");
#define TRACE_INFO_STRING 0x07020010
#define KD_EARLY_EVENT_COUNT (16384 / sizeof(kd_buf))
kd_buf kd_early_buffer[KD_EARLY_EVENT_COUNT] __attribute__((aligned(16384)));
unsigned int kd_early_index;
bool kd_early_done, kd_early_overflow;
int boot_cpu_id;
volatile uint64_t fixture_kputc, fixture_sum;
static inline uint64_t mach_absolute_time(void) {
    uint64_t ticks;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(ticks));
    return ticks;
}
static inline int cpu_number(void) {
    uint64_t v;
    __asm__ volatile("mrs %0, mpidr_el1" : "=r"(v));
    return (int)(v & 255);
}
static char *strncpy(char *dest,const char *src,size_t n) {
    for (size_t i=0; i<n; ++i) {
        dest[i]=*src;
        if (*src) ++src;
    }
    return dest;
}
// This probe exclusively tests the temporary, single-CPU branch.
#define KDBG_RELEASE(...) __builtin_trap()
#define KERNEL_DEBUG_EARLY(x,a,b,c,d) kernel_debug_early((x),(a),(b),(c),(d))
#include "events.inc"
__attribute__((noinline)) void fixture_checkpoint(void) {
    fixture_sum = kd_early_index;
}
__attribute__((noinline)) void fixture_log(const char *fmt,...) {
    va_list args;
    va_start(args,fmt);
    const char *message=va_arg(args,const char *);
    while (*fmt) fixture_sum += *fmt++;
    while (*message) fixture_sum += *message++;
    va_end(args);
}
__attribute__((noinline)) void fixture_trap(const char *text) {
    char buffer[256];
    strncpy(buffer,text,sizeof(buffer));
    fixture_log("panic: %s\n",buffer);
    __builtin_trap();
}
void fixture_run(void) {
    kernel_debug_string_early("fixture early record");
    kernel_debug_string_early("0123456789abcdef0123456789abcdefABC");
    fixture_checkpoint();
    fixture_trap("fixture stack text");
}
