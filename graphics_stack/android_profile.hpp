// Offline compatibility check only. The arguments are independently observed
// KGSL metadata, never a default mask, guessed GMEM size or raw hardware word.
#pragma once
#include "slice_id.hpp"

constexpr uint32_t opd2511_gen821_compiler_key(uint32_t reported_id, uint32_t active_mask,
                                              uint32_t gmem_bytes, bool observed) {
    // GET_SLICE_MASK(3, value) is GENMASK(3, 0) in OPPO's gen8.2.1 source.
    // Reject out-of-field input. The legacy low-byte count alone is ambiguous.
    if (!observed || (active_mask & ~0x0fu)) return 0;
    const uint32_t key = opd2511_slice_id(0x44050a01u, active_mask, observed);
    if (!key || reported_id != key) return 0;
    const unsigned slices = __builtin_popcount(active_mask);
    return gmem_bytes == slices * (6u << 20) ? key : 0;
}
