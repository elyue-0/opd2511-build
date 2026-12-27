// Device-tree family and the one A840 topology in the pinned Mesa table.
// The low eight bits are a slice mask in the reference KMD. No default
// topology is available on read failure or on a different part.
#pragma once
#include <stdint.h>

constexpr uint32_t opd2511_slice_id(uint32_t family, uint32_t mask, bool valid) {
    if (!valid || family != 0x44050a01u || (mask & ~0xffu) != 0) return 0;
    const auto slices = static_cast<uint32_t>(__builtin_popcount(mask));
    if (slices != 3) return 0;
    return family | (slices << 4);
}
static_assert(opd2511_slice_id(0x44050a01u, 7, true) == 0x44050a31u);
static_assert(opd2511_slice_id(0x44050a01u, 7, false) == 0);
static_assert(opd2511_slice_id(0x44050a01u, 0, true) == 0);
static_assert(opd2511_slice_id(0x44050a01u, 3, true) == 0);
static_assert(opd2511_slice_id(0x44050a01u, 15, true) == 0);
static_assert(opd2511_slice_id(0x44050a01u, 0x107, true) == 0);
static_assert(opd2511_slice_id(0x44050001u, 7, true) == 0);

// The pinned context implements ID2.UBS/OAS codes 0..5 and caps PA output at
// 40 bits. A 32-bit GPU VA ends where the 4 GiB client base would start.
// These are driver limits, not a measurement of OPD2511's address widths.
constexpr bool opd2511_aperture(uint32_t id2, unsigned input, unsigned output) {
    constexpr unsigned widths[] = {32, 36, 40, 42, 44, 48};
    const auto ubs = (id2 >> 8) & 15u;
    const auto oas = (id2 >> 4) & 15u;
    return ubs > 0 && ubs < 6 && oas < 6 && widths[ubs] == input
        && (oas > 2 ? 40u : widths[oas]) == output;
}
static_assert(opd2511_aperture(0x110, 36, 36));
static_assert(opd2511_aperture(0x550, 48, 40));
static_assert(!opd2511_aperture(0x550, 48, 0));
static_assert(!opd2511_aperture(0x550, 40, 40));
static_assert(!opd2511_aperture(0x550, 48, 48));
static_assert(!opd2511_aperture(0x650, 48, 40));
static_assert(!opd2511_aperture(0x560, 48, 40));
static_assert(!opd2511_aperture(0x020, 32, 40));
