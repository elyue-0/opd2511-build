// Host-only table selection. Keep the unqualified FDT identifier out of IR3.
#include "freedreno_dev_info.h"
#include "air_to_nir/air_to_nir_cabi.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>

// Only the prefix referenced by the unmodified source slice. No compiler is built.
struct NmAirCompiler {
    uint32_t chip_id;
    fd_dev_id dev_id;
};

#define NM_AIR_HAS_MESA 1
static NmAirStatus upstream(uint32_t chip_id, NmAirCompiler **out_compiler, unsigned &actual) {
#include "upstream.inc"
    actual = gen;
    std::free(ctx);
    return NM_AIR_OK;
}
static NmAirStatus strict(uint32_t chip_id, NmAirCompiler **out_compiler, unsigned &actual) {
#include "strict.inc"
    actual = gen;
    std::free(ctx);
    return NM_AIR_OK;
}

int main() {
    struct Trial { uint32_t id; unsigned original, checked; };
    constexpr Trial trials[] = {
        {NM_AIR_CHIP_ADRENO_740, 7, 7}, {NM_AIR_CHIP_ADRENO_750, 7, 7},
        {NM_AIR_CHIP_ADRENO_840, 7, 0}, {0x44050a11, 7, 0}, {0x44050a21, 7, 0},
        {0x44050a31, 8, 8}, {0x44050a32, 7, 0}, {0x44050aff, 7, 0}, {0, 0, 0},
    };
    for (auto [id, before, after] : trials) {
        NmAirCompiler *ignored = nullptr;
        unsigned a = 0, b = 0;
        assert(upstream(id, &ignored, a) == (before ? NM_AIR_OK : NM_AIR_ERR_UNSUPPORTED_CHIP));
        assert(strict(id, &ignored, b) == (after ? NM_AIR_OK : NM_AIR_ERR_UNSUPPORTED_CHIP));
        assert(a == before && b == after);
        std::printf("0x%08x original_gen=%u checked_gen=%u\n", id, a, b);
    }
    const fd_dev_id raw{0, NM_AIR_CHIP_ADRENO_840}, three_slices{0, 0x44050a31};
    assert(!fd_dev_info_raw(&raw));
    const auto *profile = fd_dev_info_raw(&three_slices);
    assert(profile && profile->chip == 8 && profile->num_slices == 3 && profile->num_ccu == 6);
}
