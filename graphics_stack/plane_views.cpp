// Compile the pure view-range calculation from NativeAdrenoMetalV2.mm twice.
// These are host inputs, with no Metal objects, IOKit calls or command buffers.
#include "pm4_a740/descriptors_a740.h"
#include "pm4_a740/ubwc_a740.h"
#include "air_to_nir/air_to_nir_cabi.h"
#include "freedreno_dev_info.h"
#include "slice_id.hpp"

#include <cassert>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>

// Values from the pinned C ABI's metadata reflection contract.
enum MTLTextureType : uint32_t {
    MTLTextureType1D, MTLTextureType1DArray, MTLTextureType2D, MTLTextureType2DArray,
    MTLTextureType2DMultisample, MTLTextureTypeCube, MTLTextureTypeCubeArray,
    MTLTextureType3D, MTLTextureType2DMultisampleArray, MTLTextureTypeTextureBuffer
};
#include "reflect.inc"

using BOOL = bool;
struct Range { uint64_t location, length; };
struct Resource { uint64_t gpu_va, size_bytes; };
struct Span { uint64_t offset, bytes; uint32_t pitch; };
struct Surface {
    Resource parentRes;
    uint32_t viewW, viewH, samples, pitch, _layerSizeBytes;
    uint16_t parentFmt;
    uint32_t parentSlices;
    std::optional<Span> view(uint16_t viewFmt, Range sliceRange, bool patched) const {
        const bool isD32PlaneView = parentFmt == NM_FMT_DEPTH32_FLOAT_STENCIL8 && viewFmt == NM_FMT_DEPTH32_FLOAT;
        const bool isX32Stencil8View = parentFmt == NM_FMT_DEPTH32_FLOAT_STENCIL8 && viewFmt == NM_FMT_STENCIL8;
        const Resource &_res = parentRes;
        constexpr Range levelRange{0, 1};
        constexpr unsigned parentMips = 1;
        uint32_t hwStride = pitch;
        uint64_t viewOffset = 0, viewBytes = parentRes.size_bytes;
#define nil std::nullopt
#include "bounds.inc"
        if (patched) {
#include "patched.inc"
        } else {
#include "original.inc"
        }
#undef nil
        return Span{viewOffset, viewBytes, hwStride};
    }
};

constexpr uint32_t chip = opd2511_slice_id(NM_AIR_CHIP_ADRENO_840, 7, true);
static_assert(chip == 0x44050a31); // synthetic topology for this test
static constexpr uint64_t base = 0x180100000;

static void pack(const Surface &root, const Span &span, uint16_t fmt, uint32_t count) {
    const bool depth = fmt == NM_FMT_DEPTH32_FLOAT;
    std::string type = depth ? "depth2d" : "texture2d";
    if (root.samples > 1) type += "_ms";
    if (count > 1) type += "_array";
    type += depth ? "<float>" : "<uint>";
    NmAirReflArgument ref{};
    parse_tex_info_from_name(type, ref.texture_type, ref.texture_data_type,
                             ref.is_depth_texture, ref.is_multisampled);
    assert(ref.is_depth_texture == depth && ref.is_multisampled == (root.samples > 1));
    assert(ref.texture_data_type == (depth ? 3u : 33u));
    NmA740TextureDescParams p{};
    p.gpu_va = root.parentRes.gpu_va + span.offset;
    p.width = root.viewW;
    p.height = root.viewH;
    p.depth_or_layers = count;
    p.array_pitch_bytes = root._layerSizeBytes;
    p.stride_bytes = span.pitch;
    p.mip_levels = 1;
    p.sample_count = root.samples;
    p.pixel_format = fmt;
    p.layout = NM_LAYOUT_TILED_6_3;
    p.tex_type = nm_v2_map_tex_type(static_cast<MTLTextureType>(ref.texture_type));
    assert(p.tex_type == (count > 1 ? NM_A740_TEX_2D_ARRAY :
                          root.samples > 1 ? NM_A740_TEX_2D_MS : NM_A740_TEX_2D));
    uint32_t words[16]{};
    assert(nm_pm4_pack_texture_descriptor_ex(chip, &p, nullptr, 0.0f, words) == NM_EMIT_OK);
    for (auto word : words) std::printf(" %08x", word);
}

int main() {
    const fd_dev_id raw{0, NM_AIR_CHIP_ADRENO_840}, qualified{0, chip};
    assert(!fd_dev_info_raw(&raw));
    const auto *info = fd_dev_info_raw(&qualified);
    assert(info && info->chip == 8 && info->num_slices == 3 && info->num_ccu == 6);
    assert(info->tile_align_w == 96 && info->tile_align_h == 32);
    assert(info->cs_shared_mem_size == 32768 && info->props.has_dual_wave_dispatch);
    assert(!info->props.supports_double_threadsize);
    std::FILE *file = std::fopen("planner.txt", "r");
    assert(file);
    unsigned w, h, samples, dp, db, sp, sb, step;
    unsigned rows = 0;
    const Range ranges[] = {{0,1}, {3,1}, {0,4}, {1,2}, {1,3}};
    while (std::fscanf(file, "%u %u %u %u %u %u %u %u", &w, &h, &samples, &dp, &db, &sp, &sb, &step) == 8) {
        ++rows;
        const Surface root{{base, 4ULL * step}, w, h, samples, dp, step, NM_FMT_DEPTH32_FLOAT_STENCIL8, 4};
        NmA740Tiled63Layout combined{}, stencil{};
        uint64_t offset = 0;
        assert(nm_a740_validate_tiled63_surface(base, 4ULL * step, 1, w, h, dp, root.parentFmt,
                                               samples, 4, &combined) == NM_EMIT_OK);
        assert(combined.layer_size == step && combined.total_bo_bytes == root.parentRes.size_bytes);
        assert(nm_a740_compute_d32s8_stencil_plane(w, h, dp, samples, &offset, &stencil) == NM_EMIT_OK);
        assert(offset == db && stencil.pixel_pitch == sp && stencil.layer_size == sb && db + sb == step);
        NmA740Ubwc4Layout u{};
        assert(nm_a740_compute_ubwc4_layout(w, h, root.parentFmt, samples, 1, 1, &u) ==
               NM_EMIT_ERR_UNSUPPORTED_FEATURE);
        for (const uint16_t fmt : {NM_FMT_DEPTH32_FLOAT, NM_FMT_STENCIL8}) {
            const bool depth = fmt == NM_FMT_DEPTH32_FLOAT;
            for (bool fixed : {false, true}) {
                assert(!root.view(fmt, {0,0}, fixed));
                assert(!root.view(fmt, {3,2}, fixed));
            }
            for (const auto invalid : {0u, step - 4096u, step + 1u}) {
                auto inconsistent = root;
                inconsistent._layerSizeBytes = invalid;
                assert(!inconsistent.view(fmt, {0,4}, true));
            }
            // Standalone one-plane arrays retain their existing range behavior.
            const uint32_t one = depth ? db : sb;
            const Surface single{{base, 4ULL * one}, w, h, samples, depth ? dp : sp, one, fmt, 4};
            for (const auto r : ranges) {
                for (bool fixed : {false, true}) {
                    const auto plain = single.view(fmt, r, fixed);
                    assert(plain && plain->offset == r.location * one && plain->bytes == r.length * one);
                    assert(plain->pitch == single.pitch);
                }
                const auto old = root.view(fmt, r, false);
                const auto now = root.view(fmt, r, true);
                assert(old && now);
                const uint64_t final_plane = depth ? db : sb;
                assert(now->offset == r.location * step + (depth ? 0 : db));
                assert(now->bytes == (r.length - 1) * step + final_plane);
                assert(now->pitch == (depth ? dp : sp));
                assert(now->bytes <= root.parentRes.size_bytes - now->offset);
                auto last = [&](const Span &v, bool patched) {
                    const Surface child{{base + v.offset, v.bytes}, w, h, samples, v.pitch,
                                        step, fmt, uint32_t(r.length)};
                    return child.view(fmt, {r.length - 1,1}, patched);
                };
                const auto nested = last(*now, true);
                assert(nested && nested->bytes == final_plane && nested->pitch == now->pitch);
                assert(nested->offset == (r.length - 1) * step);
                assert(nested->offset + nested->bytes == now->bytes);
                if (r.length > 1) {
                    auto short_view = *now;
                    --short_view.bytes;
                    assert(!last(short_view, true));
                }
                auto short_parent = root;
                short_parent.parentRes.size_bytes = now->offset + now->bytes - 1;
                assert(!short_parent.view(fmt, r, true));
                std::printf("%u %u %u %u %u %u %u %u %llu %llu %u %u %llu %llu",
                    w, h, samples, fmt, step, unsigned(r.location), unsigned(r.length), now->pitch,
                    (unsigned long long)old->offset, (unsigned long long)old->bytes,
                    old->pitch, last(*old, false).has_value() ? 1u : 0u,
                    (unsigned long long)now->offset, (unsigned long long)now->bytes);
                std::printf(" %u %llu %llu", dp, (unsigned long long)nested->offset,
                            (unsigned long long)nested->bytes);
                pack(root, *old, fmt, uint32_t(r.length));
                pack(root, *now, fmt, uint32_t(r.length));
                std::puts("");
            }
        }
    }
    assert(rows == 18 && std::feof(file));
    std::fclose(file);
}
