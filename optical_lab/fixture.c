/* Test process only. Output is a text matrix, never a video or device stream. */
#include "lab.h"
#include <assert.h>
#include <stdio.h>

int main(void)
{
    struct lab_tile t;
    assert(!lab_fixture(0, 0, &t) && !lab_fixture(1, LAB_TILES, &t) && !lab_fixture(1, 0, NULL));
    for (unsigned run = 1; run <= 2; ++run)
        for (unsigned k = 0; k < LAB_TILES; ++k) {
            assert(lab_fixture(run, k, &t));
            printf("SYNTHETIC %u %u ", run, k);
            for (unsigned y = 0; y < LAB_SIDE; ++y)
                for (unsigned x = 0; x < LAB_SIDE; ++x) {
                    assert(t.bit[y][x] < 2);
                    putchar('0' + t.bit[y][x]);
                }
            putchar('\n');
        }
}
