// Stop at the first potential controller modification. No MMIO or IOService.
#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include "evidence.inc"

struct View {
    const void *data;
    unsigned size;
    const void *getBytesNoCopy() const { return data; }
    unsigned getLength() const { return size; }
};

uint64_t gRedistStride;
uint32_t armcpu_gic_stride;
volatile uint32_t armcpu_gic_typer_probe[2];
constexpr uintptr_t frames = 0x1000000, dist = 0x2000000;  // keys only
struct Frame { uint32_t pid; uint64_t typer; };
std::array<Frame, 8> rows;
unsigned pidReads, typeReads, distReads, stopped, rejected;
uint64_t spacing = step;
uint32_t distPid = 0x30;

// Each frame must be checked for the correct revision before touching TYPER.
uint32_t read32(uintptr_t addr, unsigned reg) {
    assert(reg == 0xffe8);
    if (addr == dist) {
        ++distReads;
        return distPid;
    }
    assert(pidReads == typeReads && addr == frames + pidReads * spacing);
    return rows.at(pidReads++).pid;
}
uint64_t read64(uintptr_t addr, unsigned reg) {
    assert(reg == 8 && pidReads == typeReads + 1 && addr == frames + typeReads * spacing);
    return rows.at(typeReads++).typer;
}
#include "select.inc"

bool properties(const View *ranges, const View *reg, const View *compatible,
                const void *strideValue, const View *strideProperty) {
#include "region.inc"
    return true;
}

enum Stop { Distributor, Redistributor };
struct Model {
    uint64_t bus[3], reg[4], stride = step;
    View strideData{&stride, sizeof(stride)};
    const void *rawStride = &strideData;
    const View *strideProperty = &strideData;
    bool secondary = false;
    unsigned gGicShared = 0;
    uintptr_t redistBase = frames, redist = 0;
    uint64_t redistSize = regCells[3], affinity = 0;

    Model() {
        std::memcpy(bus, busCells, sizeof(bus));
        std::memcpy(reg, regCells, sizeof(reg));
    }
    bool mapGic() {
        View ranges{bus, sizeof(bus)}, registers{reg, sizeof(reg)}, compat{"arm,gic-v3", 11};
        if (!properties(&ranges, &registers, &compat, rawStride, strideProperty)) return false;
#include "pidr.inc"
        return true;
    }
    [[noreturn]] bool initDistributor() { throw Distributor; }
    bool wakeRedistributor(bool local) {
#include "wake.inc"
        throw Redistributor;
    }
    bool prepare() {
#include "cold.inc"
        std::abort();  // A controller write boundary should have stopped the model.
    }
};

static void reset() {
    typeReads = pidReads = distReads = 0;
    spacing = step;
    distPid = 0x30;
    gRedistStride = step;
    rows.fill({0x30, 0x11});
}

static void deny(Model &m, unsigned pd, unsigned pr, unsigned tr) {
    assert(!m.prepare() && distReads == pd && pidReads == pr && typeReads == tr);
    ++rejected;
    reset();
}

static void positive(Model &m, bool local, Stop expected) {
    try {
        if (m.secondary) m.wakeRedistributor(local);
        else m.prepare();
        std::abort();
    } catch (Stop actual) {
        assert(expected == actual && m.redist == frames && pidReads == 1 && typeReads == 1);
        ++stopped;
    }
    reset();
}

int main() {
    reset();
    std::array<unsigned, 8> order{0,1,2,3,4,5,6,7};
    unsigned calls = 0;
    do {
        for (unsigned i = 0; i < 8; ++i)
            rows[i] = {0x30, (cpu[order[i]] << 32) | (i << 8) | (i == 7 ? 0x11U : 1U)};
        for (unsigned i = 0; i < 8; ++i) {
            pidReads = typeReads = 0;
            const uint64_t key = cpu[order[i]];
            assert(armcpuFindFrame(frames, regCells[3], step, key ? key : mpidr) == frames + i * step);
            assert(pidReads == i + 1 && typeReads == i + 1);
            assert(armcpu_gic_typer_probe[0] == i * step && armcpu_gic_typer_probe[1] == uint32_t(rows[i].typer));
            ++calls;
        }
    } while (std::next_permutation(order.begin(), order.end()));

    reset();
    Model m;
    positive(m, true, Distributor);
    assert(armcpu_gic_stride == step);
    for (bool local : {true, false}) {
        Model other;
        other.secondary = true;
        assert(!other.wakeRedistributor(local) && !pidReads);
        ++rejected;
        other.gGicShared = 1;
        positive(other, local, Redistributor);
    }
    assert(!m.wakeRedistributor(false) && !pidReads);
    ++rejected;
    { Model a; a.secondary = true; deny(a, 0, 0, 0); }
    { Model a; a.gGicShared = 1; deny(a, 0, 0, 0); }
    { Model a; a.strideData.size = 4; deny(a, 0, 0, 0); }
    { Model a; a.strideProperty = nullptr; deny(a, 0, 0, 0); }
    { Model a; a.strideProperty = nullptr; a.rawStride = nullptr;
      assert(a.mapGic() && !gRedistStride && !armcpu_gic_stride); reset(); }
    for (uint64_t value : {0, 1, 0x10000, 0x21000, 0x50000}) {
        Model a; a.stride = value; deny(a, 0, 0, 0);
    }
    { Model a; a.bus[2]--; deny(a, 0, 0, 0); }
    { Model a; a.bus[1]++; deny(a, 0, 0, 0); }
    { Model a; a.bus[1] = UINT64_MAX - 0xffff; deny(a, 0, 0, 0); }
    { Model a; a.bus[1] = UINT64_MAX - a.reg[2] - 0xffff; deny(a, 0, 0, 0); }
    { Model a; a.reg[2] = a.reg[0]; deny(a, 0, 0, 0); }
    { Model a; a.reg[0] = a.reg[2] + 0x10000; deny(a, 0, 0, 0); }
    { Model a; a.reg[3] = 0x1ffff; deny(a, 0, 0, 0); }
    { Model a; a.reg[1] = 0xffff; deny(a, 0, 0, 0); }
    { Model a; a.reg[3] = 1ULL << 32; a.bus[2] = UINT64_MAX; deny(a, 0, 0, 0); }
    for (uint32_t n = 0; n < 16; ++n) if (n != 3) {
        distPid = n << 4; deny(m, 1, 0, 0);
        rows[0].pid = n << 4; deny(m, 1, 1, 0);
    }
    rows[0].typer = 0; deny(m, 1, 1, 1);
    rows[0].typer = UINT64_MAX; deny(m, 1, 1, 1);
    rows[0].typer = (1ULL << 32) | 16; deny(m, 1, 1, 1);
    rows.fill({0x30, 1ULL << 32}); deny(m, 1, 8, 8);
    rows[0].typer = 1ULL << 32; rows[1].pid = 0; deny(m, 1, 2, 1);
    { Model a; a.redistBase = 0; deny(a, 1, 0, 0); }
    { Model a; a.redistBase++; deny(a, 1, 0, 0); }
    { Model a; a.redistBase = UINTPTR_MAX - 7; deny(a, 1, 0, 0); }
    { Model a; a.redistSize = 0x1ffff; deny(a, 1, 0, 0); }
    { Model a; a.redistSize = step + 0x1ffff; rows[0].typer = 1ULL << 32; deny(a, 1, 1, 1); }
    for (uint64_t s : {0x20000, 0x30000, 0x40000}) {
        for (bool inferred : {true, false}) {
            if (inferred && s == 0x30000) continue;
            spacing = s;
            rows[0].typer = (1ULL << 32) | (s == 0x40000 ? 2 : 0);
            rows[1].typer = 0x73aabbcc00000011ULL;
            assert(armcpuFindFrame(frames, s + 0x20000, inferred ? 0 : s, 0x7380aabbccULL) == frames + s);
            assert(pidReads == 2 && typeReads == 2);
            reset();
        }
    }
    std::printf("%u %u %u\n", calls, rejected, stopped);
}
