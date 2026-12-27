// Cross-check upstream and fixed fast-path spans against real immutable layouts.
// These byte vectors are synthetic host data. Nothing is sent to a GPU.
#include "mip_copy.hpp"
#include <algorithm>
#include <cassert>
#include <cstdio>
#include <vector>

extern "C" void check_plan(uint16_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t,
                           uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint64_t,
                           uint64_t, uint64_t, uint64_t, uint32_t);
struct Format { uint32_t id, bw, bh, bytes; };

static void verify_memory(Span span, size_t total, uint32_t next, bool patched) {
    // A single nonzero marker at the first byte of mip 1 must survive.
    std::vector<uint8_t> src(total, 0xac), dst(total, 0x39);
    assert(span.src + span.length <= total && span.dst + span.length <= total);
    const auto first = dst.begin() + span.dst;
    first[next] = 0x77;
    std::copy_n(src.begin() + span.src, span.length, first);
    const auto filled = [](uint8_t b) { return b == 0xac; };
    const auto untouched = [](uint8_t b) { return b == 0x39; };
    assert(std::all_of(dst.begin(), first, untouched));
    assert(std::all_of(first, first + next, filled));
    assert(first[next] == (patched ? 0x77 : 0xac));
    assert(std::all_of(first + (patched ? next + 1 : span.length), dst.end(), untouched));
}

static void probe(Format f, uint32_t w, uint32_t h, uint32_t levels, bool padded) {
    constexpr uint32_t layers = 4;
    const uint32_t tight = (w + f.bw - 1) / f.bw * f.bytes;
    const uint32_t pitch = ((tight + 63) & ~63u) + (padded ? 64 : 0);
    const uint32_t pitch_override = padded ? pitch : 0;
    const uint32_t end = pitch * ((h + f.bh - 1) / f.bh);
    NmA740LinearMipLayout m{};
    assert(nm_a740_compute_linear_mip_layout_ex(w, h, f.id, levels, layers,
                                                 pitch_override, &m) == NM_EMIT_OK);
    const uint32_t stride = m.layer_size_bytes;
    assert(m.level_pitch[0] == pitch && m.total_bo_bytes == uint64_t(layers) * stride);
    if (levels > 1)
        assert(m.level_size[0] == end && m.level_offset[1] == end && end < stride);
    NMV2Texture src{{w, h}, {m.total_bo_bytes}, stride, pitch, m}, dst = src;
    for (uint32_t si = 0; si < layers; ++si) {
        const uint32_t di = layers - 1 - si;
        const auto before = observe(false, &src, &dst, f.id, f.id, si, di);
        const auto after = observe(true, &src, &dst, f.id, f.id, si, di);
        assert(before.length == stride);
        assert(after.length == (levels > 1 ? end : stride));
        for (auto span : {before, after}) {
            assert(span.src == uint64_t(si) * stride && span.dst == uint64_t(di) * stride);
            check_plan(f.id, f.bw, f.bh, f.bytes, w, h, levels, layers, pitch_override,
                       pitch, stride, m.total_bo_bytes, span.src, span.dst, span.length, end);
        }
        if (levels > 1 && si == 1) {
            verify_memory(before, m.total_bo_bytes, end, false);
            verify_memory(after, m.total_bo_bytes, end, true);
        }
        std::printf("%u %u %u %u %u %u %u %u %u %llu %llu %llu %llu\n",
                    f.id, w, h, levels, pitch_override, pitch, end, si, di,
                    (unsigned long long)after.src, (unsigned long long)after.dst,
                    (unsigned long long)before.length, (unsigned long long)after.length);
    }
    if (levels > 1) {
        // A multi-slice child view starts at absolute mip 1. The original UMD
        // rebases its resource and keeps the parent layer stride. The final
        // shortened slice remains outside this method's full-stride guard.
        auto view = src;
        view._desc.width = std::max(1u, w >> 1);
        view._desc.height = std::max(1u, h >> 1);
        view._baseMipLevel = 1;
        view._res.size_bytes -= m.level_offset[1];
        view._bytesPerRow = m.level_pitch[1];
        const auto own = m.level_pitch[1] * ((view._desc.height + f.bh - 1) / f.bh);
        assert(levels >= 3 && own == m.level_offset[2] - m.level_offset[1]);
        auto target = view;
        for (bool patched : {false, true}) {
            auto span = observe(patched, &view, &target, f.id, f.id, 0, 2);
            assert(!span.src && span.dst == 2ULL * stride);
            assert(span.length == (patched ? own : stride));
            assert(!observe(patched, &view, &target, f.id, f.id, 0, 3).length);
        }
        // The 3D allocator has a different definition of layer size.
        auto volume = dst;
        volume._desc.textureType = MTLTextureType3D;
        assert(observe(true, &volume, &volume, f.id, f.id, 0, 1).length == stride);
    }
    // Rejections mean no entry into this fast path, not a conclusion about
    // the separate slow paths of the complete Objective-C++ method.
    for (bool patched : {false, true}) {
        auto test = [&](NMV2Texture *d) { return observe(patched, &src, d, f.id, f.id, 1, 3); };
        auto bad = dst;
        bad._gpuReadOnly = true;
        assert(!test(&bad).length);
        bad = dst;
        --bad._res.size_bytes;
        assert(!test(&bad).length);
        bad = dst;
        ++bad._bytesPerRow;
        assert(!test(&bad).length);
        assert(!observe(patched, &src, &dst, f.id, f.id, 1, 3, 1).length);
        assert(!observe(patched, &src, &dst, f.id, f.id, 1, 3, 0, {1, 0, 0}).length);
        assert(!observe(patched, &src, &dst, f.id, f.id == 152 ? 153 : 152, 1, 3).length);
        if (levels > 1) {
            bad = dst;
            --bad._mipLayout.level_size[0];
            assert((!test(&bad).length) == patched);
            bad = dst;
            bad._baseMipLevel = levels;
            assert((!test(&bad).length) == patched);
            bad = dst;
            bad._mipLayout.level_pitch[0] += 64;
            assert((!test(&bad).length) == patched);
        }
    }
}

int main() {
    std::FILE *in = std::fopen("formats.txt", "r");
    assert(in);
    Format f{};
    int count = 0;
    while (std::fscanf(in, "%u %u %u %u", &f.id, &f.bw, &f.bh, &f.bytes) == 4) {
        ++count;
        for (bool padded : {false, true}) {
            probe(f, 1, 1, 1, padded);
            probe(f, 33, 13, 1, padded);
            probe(f, 5, 7, 3, padded);
            probe(f, 17, 13, 4, padded);
            probe(f, 257, 129, 8, padded);
            probe(f, 9 * f.bw + 1, 5 * f.bh - 1, 4, padded);
            probe(f, 8 * f.bw, 5 * f.bh, 4, padded);
            probe(f, 8 * f.bw - 1, 5 * f.bh + 1, 4, padded);
        }
        if (f.id == NM_FMT_BC7_RGBA_UNORM) probe(f, 4080, 240, 10, false);
        if (f.id == NM_FMT_ASTC_10X5_LDR) probe(f, 3392, 2400, 10, false);
    }
    assert(std::feof(in) && count == 66);
    std::fclose(in);
}
