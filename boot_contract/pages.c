/* Evaluate the pinned page-selection expressions only, on a Linux host.
 * The byte array represents four commpage fields. No CPU or guest is run. */
#include <stdint.h>
#include <stdio.h>
#include "boot.h"
#include "sizes.inc"
#define _COMM_PAGE_RW_OFFSET 0
#define _COMM_PAGE_RO_OFFSET 0
#define _COMM_PAGE_USER_PAGE_SHIFT_32_LEGACY (&shifts[0])
#define _COMM_PAGE_USER_PAGE_SHIFT_32 (&shifts[1])
#define _COMM_PAGE_USER_PAGE_SHIFT_64_LEGACY (&shifts[2])
#define _COMM_PAGE_USER_PAGE_SHIFT_64 (&shifts[3])

static void inspect(const boot_args *args) {
    int PAGE_SHIFT_CONST = 0;
    unsigned int page_shift_user32 = 0;
    uint8_t shifts[4] = {0};
    const struct { int is_64bit_addr; } task = {1}, *result = &task;
    int is_64bit __attribute__((unused)) = result->is_64bit_addr;
    int loader_shift, region_shift;
    #include "arm_init.inc"
    #include "commpage.inc"
    {
        #include "mach_loader.inc"
        loader_shift = vm_map_pageshift;
    }
    {
        #include "shared_region.inc"
        region_shift = vm_map_pageshift;
    }
    if (shifts[0] != shifts[1] || shifts[2] != shifts[3]) return;
    printf("%d %d %d %u %u %d %d\n", ARM_PGSHIFT, PAGE_SHIFT, PAGE_RATIO,
           shifts[1], shifts[3], loader_shift, region_shift);
}

int main(void) {
    boot_args args;
    for (;;) {
        size_t n = fread(&args, 1, sizeof(args), stdin);
        if (!n && feof(stdin)) return 0;
        if (n != sizeof(args)) return 2;
        inspect(&args);
    }
}
