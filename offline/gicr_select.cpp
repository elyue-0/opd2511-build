// Only the pinned ArmCpu revision test, affinity conversion and TYPER scan.
// Synthetic integer keys index an in-memory array. There is no write path.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include "gic_constants.inc"

static constexpr uintptr_t frames = 1ULL << 32, dist = 1;
static constexpr unsigned step = 0x20000;
static uint64_t slots[16], gRedistStride, redist;
static uint32_t armcpu_gic_typer_probe[2], pidr2, probes;

static uint32_t read32(uintptr_t key, unsigned offset) {
    assert(key == dist && offset == 0xffe8);
    return pidr2;
}

static uint64_t read64(uintptr_t key, unsigned offset) {
    assert(key >= frames && offset == 8 && (key-frames) % step == 0);
    size_t i = (key-frames)/step;
    assert(i < 16);
    probes++;
    return slots[i];
}

static bool revision() {
#include "gic_revision.inc"
    return true;
}

static bool select_frame(uint64_t affinity, uint64_t redistSize) {
    probes = 0;
#include "gic_selection.inc"
    return true;
}

int main(int argc, char **argv) {
    assert(argc == 4);
    uint64_t mpidr = strtoull(argv[1], nullptr, 10);
    uint64_t stride = strtoull(argv[2], nullptr, 10);
    uint64_t bytes = strtoull(argv[3], nullptr, 10);
    assert(mpidr == 0x80000000 && stride == 2*step && bytes == sizeof(slots)/8*step);
    assert(kVirtualTimerPpi == 27 && kSgiPpiEnable == (1U | (1U << kVirtualTimerPpi)));
    for (unsigned rev = 0; rev < 16; rev++) {
        pidr2 = rev << 4;
        assert(revision() == (rev == 3));
    }
    // The selector alone accepts all-zero TYPER for affinity 0. That single
    // observation cannot establish register access or a live redistributor.
    gRedistStride = stride;
    assert(select_frame(mpidr, bytes) && redist == frames && probes == 1);
    // A synthetic permutation places affinity zero in the last frame. With
    // VLPIS clear, skipping the explicit stride visits an unused slot.
    for (uint64_t i = 0; i < 8; i++) slots[2*i] = (7-i) << 32;
    slots[14] |= 16;
    assert(select_frame(mpidr, bytes) && redist == frames + 7*stride && probes == 8);
    assert(!select_frame(mpidr, 7*stride + step - 1) && probes == 7);
    assert(!select_frame(mpidr | 0x10000, bytes) && probes == 8);
    slots[4] |= 16;
    assert(!select_frame(mpidr, bytes) && probes == 3);
    slots[4] &= ~16ULL;
    gRedistStride = 0;
    assert(select_frame(mpidr, bytes) && redist == frames + step && probes == 2);
    for (unsigned i = 0; i < 8; i++) slots[2*i] |= 2;
    assert(select_frame(mpidr, bytes) && redist == frames + 7*stride && probes == 8);
    printf("%u %u %u\n", kVirtualTimerPpi, kSgiPpiEnable, probes);
}
