// Freestanding selector. Probe words are normal guest RAM, initialized to sentinels.
#include <stdint.h>
volatile uint32_t armcpu_gic_typer_probe[2] = {UINT32_MAX, UINT32_MAX};
#include "accessors.inc"
#include "select.inc"

extern "C" uintptr_t opd_find(uintptr_t base, uint64_t size, uint64_t stride, uint64_t affinity) {
    return armcpuFindFrame(base, size, stride, affinity);
}
