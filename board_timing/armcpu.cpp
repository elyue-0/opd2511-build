// Host projections of the property predicates. Do not import any MMIO or IOService methods.
#include <stdint.h>
#include <stdio.h>
#include <string.h>

struct View {
    const void *data;
    unsigned size;
    const void *getBytesNoCopy() const { return data; }
    unsigned getLength() const { return size; }
};

#include "constants.inc"

static const View *cpu_id(const View *type, const View *reg, uint32_t &observed) {
#include "cpu_id.inc"
    observed = id;
    return reg;
}

static bool ranges_ok(const View *ranges, const View *reg, const View *compatible,
                      const View *strideProperty) {
    uint64_t gRedistStride = 0;
    uint32_t armcpu_gic_stride;
#include "ranges.inc"
    for (int i = 0; i < 4; i += 2) {
        printf("%llu %llu ", (unsigned long long)(bus[1] + regions[i] - bus[0]),
               (unsigned long long)regions[i + 1]);
    }
    printf("%u ", armcpu_gic_stride);
    return true;
}

static bool timer_id(uint64_t id) {
#include "interrupt_if.inc"
        return true;
    }
    return false;
}

extern "C" int armcpu(const void *const *data, const unsigned *length, uint64_t affinity) {
    View props[6];
    const View *v[6];
    for (unsigned i = 0; i < 6; ++i) {
        props[i] = {data[i], length[i]};
        v[i] = data[i] ? &props[i] : nullptr;
    }
    uint32_t id = 0;
    if (!cpu_id(v[0], v[1], id)) return 4;
    if (!ranges_ok(v[2], v[3], v[4], v[5])) return 5;
#include "affinity.inc"
    for (unsigned i = 16; i < 32; ++i) {
        if (timer_id(i) != (i == kVirtualTimerPpi)) return 6;
    }
    printf("%u %u %u %u\n", id, target, kVirtualTimerPpi, kSgiPpiEnable);
    return 0;
}
