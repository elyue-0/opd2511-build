// Freestanding test adapter. Nothing here is linked into an XNU or EFI image.
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
#define __APPLE_API_PRIVATE 1
#define SECURITY_READ_ONLY_LATE(declaration) declaration

__attribute__((noinline, noreturn))
void panic(const char *reason, ...) {
    (void)reason;
    __asm__ volatile ("1: b 1b" ::: "memory");
    __builtin_unreachable();
}
// The test supplies a fresh stack guard before entering the SecureDT path.
uintptr_t __stack_chk_guard;
__attribute__((noreturn)) void __stack_chk_fail(void) {
    __asm__ volatile ("1: wfe\n b 1b" ::: "memory");
    __builtin_unreachable();
}
// SecureDT's allocating iterator routines are outside this probe.
#define kalloc_type(type, flags) (panic("unexpected allocation"), (type *)0)
#define kfree_type(type, ptr) panic("unexpected free")
static bool os_add3_overflow(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t *r) {
    uintptr_t x;
    return __builtin_add_overflow(a, b, &x) || __builtin_add_overflow(x, c, r);
}

static size_t strlen(const char *s) {
    size_t i = 0;
    while (s[i]) i++;
    return i;
}
static int strncmp(const char *a, const char *b, size_t n) {
    while (n && *a && *a == *b) { a++; b++; n--; }
    return n ? (unsigned char)*a - (unsigned char)*b : 0;
}
static int strcmp(const char *a, const char *b) { return strncmp(a, b, SIZE_MAX); }
static int memcmp(const void *aa, const void *bb, size_t n) {
    const uint8_t *a = aa, *b = bb;
    while (n && *a == *b) { a++; b++; n--; }
    return n ? *a - *b : 0;
}
void *memcpy(void *dest, const void *src, size_t n) {
    uint8_t *d = dest;
    const uint8_t *s = src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dest;
}
static size_t strlcpy(char *dest, const char *src, size_t n) {
    size_t length = strlen(src);
    if (n) {
        size_t count = length < n ? length : n - 1;
        memcpy(dest, src, count);
        dest[count] = 0;
    }
    return length;
}
void bzero(void *dst, size_t n) {
    uint8_t *p = dst;
    for (size_t i = 0; i < n; i++) p[i] = 0;
}

#include "boot.h"
#include "device_tree.h"
#include "device_tree.c"
#include "clock_info.h"
#include "pe_target.inc"
#define __probable(x) (x)
#include "conversions.inc"

volatile uint64_t opd_ticks[13][2];

void opd_clock_call(const void *tree, size_t length, uint32_t target, uintptr_t guard) {
    __stack_chk_guard = guard;
    timebase_argument = target;
    SecureDTInit(tree, length);
    pe_identify_machine(NULL);
    const uint64_t tests[] = {0, 1, 2, 3, 4, 5, 19, 19200000, 24000000, 0x7fffffff,
                              0x80000000, 0xffffffff, (1ULL << 55) + 3};
    for (unsigned i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        opd_ticks[i][0] = timebase_from_counter(tests[i]);
        opd_ticks[i][1] = timebase_decrementer_to_counter((uint32_t)tests[i]);
    }
}
