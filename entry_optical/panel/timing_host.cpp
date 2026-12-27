// Synthetic arithmetic only. Include no hardware accesses, timeouts or IO abstractions.
#include <array>
#include <cassert>
#include <cstdio>
#include "timing.h"

using sample = std::array<uint32_t, OPD_TIMING_WORDS>;
struct mode {
    uint32_t hz, hact, hpw, hbp, hfp, vact, vpw, vbp, vfp;
};

static const mode modes[] = {
#include "dt_modes.inc"
};

static sample synthesize(mode m)
{
    auto [hz, hact, hpw, hbp, hfp, vact, vpw, vbp, vfp] = m;
    (void)hz;
#include "upstream_arithmetic.inc"
    return {dActH, dActV, dTotal, dHsync, dVsync, iHsync, iVperiod, iVpulse,
            iDvStart, iDvEnd, iDhctl, pfStart};
}

static unsigned label(const sample &left, const sample &right)
{
    return opd2511_nominal_hz(left.data(), right.data());
}

int main()
{
    unsigned combinations = 0, flips = 0;
    for (const mode &a : modes) {
        const sample first = synthesize(a);
        assert(!label(first, first));
        assert(!opd2511_nominal_hz(nullptr, first.data()));
        assert(!opd2511_nominal_hz(first.data(), nullptr));
        for (const mode &b : modes) {
            const sample second = synthesize(b);
            assert(label(first, second) == (a.hz == b.hz ? a.hz : 0u));
            ++combinations;
        }
        for (unsigned i = 0; i < OPD_TIMING_WORDS; ++i) {
            for (unsigned bit = 0; bit < 32; ++bit) {
                sample bad = first;
                bad[i] ^= 1u << bit;
                sample duplicate = bad;
                assert(!label(first, bad) && !label(bad, first) && !label(duplicate, bad));
                flips += 3;
            }
        }
        for (bool shift_active : {true, false}) {
            mode changed = a;
            if (shift_active) changed.hact = 566;
            else ++changed.vfp;
            const sample bad = synthesize(changed), duplicate = bad;
            assert(!label(bad, duplicate));
        }
    }
    sample invalid{}, second{};
    assert(!label(invalid, second));
    invalid.fill(UINT32_MAX);
    second.fill(UINT32_MAX);
    assert(!label(invalid, second));
    std::printf("PASS %u link combinations and %u one-bit faults, compressed width and unknown porch rejected\n",
                combinations, flips);
}
