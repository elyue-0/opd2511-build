#ifndef OPD_SYNTHETIC_OPTICAL_LAB_H
#define OPD_SYNTHETIC_OPTICAL_LAB_H
#include <stdint.h>

/* Simulator interface only. No input source, framebuffer address or I/O. */
enum { LAB_SIDE = 12, LAB_CELL = 8, LAB_TILES = 10 };
struct lab_tile { uint8_t bit[LAB_SIDE][LAB_SIDE]; };

/* Generate one synthetic record fragment. No actual boot data is accepted. */
int lab_fixture(uint32_t simulated_run, unsigned ordinal, struct lab_tile *tile);
#endif
