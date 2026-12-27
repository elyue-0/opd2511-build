// Use the original CRC builder and synthetic resource factory. No device I/O.
#define main upstream_main
#include "cpp/pm4-a740/tests/pm4_a740_test.cpp"
#undef main
#include <fstream>
#include <iterator>
#include <map>

namespace {
using Bytes = std::vector<uint8_t>;
constexpr uint64_t src_va = 0x1a4000000, dst_va = 0x1a4200000, epoch = 13;
constexpr uint32_t a840 = 0x44050a31; // synthetic, not a probed chip
unsigned accepted, rejected;

struct Copy {
    std::vector<NmResourceDescriptor> r;
    std::vector<NmRelocEntry> rel;
    NmCommandRecord c{};
    Bytes payload;

    Copy(uint16_t src = NM_FMT_BC7_RGBA_UNORM, uint16_t dst = NM_FMT_BC7_RGBA_UNORM_SRGB,
         uint32_t w = 4080, uint32_t h = 240, uint32_t sp = 16320, uint32_t dp = 16320) {
        r = {make_res(1, NM_RES_TEXTURE_2D, src_va, 1 << 20, epoch, src, w, h, sp),
             make_res(2, NM_RES_TEXTURE_2D, dst_va, 1 << 20, epoch, dst, w, h, dp)};
        c.opcode = NM_CMD_BLIT_COPY_TEXTURE;
        c.flags = NM_CMD_FLAG_SAFE_SPLIT_POINT;
        c.resource_count = 2;
        c.inline_args[0] = src_va;
        c.inline_args[1] = dst_va;
        c.inline_args[2] = w | (uint64_t(h) << 32);
        c.inline_args[3] = sp | (uint64_t(dp) << 32);
        c.inline_args[4] = src | (uint64_t(dst) << 16);
    }
    void relocate() {
        c.resource_count = 0;
        rel = {{0, 0, 0, src_va, 1, 0}, {0, 1, 0, dst_va, 2, 0}};
    }
    Bytes bytes() const { return build_batch(epoch, {c}, r, rel, {}, payload); }
};

template <auto Gen>
void inspect_blit(const std::map<uint32_t, uint32_t> &regs, const Copy &copy, bool narrow) {
    const auto &src = copy.r[0], &dst = copy.r[1];
    const uint32_t cols = (src.width + 3) / 4, rows = (src.height + 3) / 4;
    const auto fmt = narrow ? FMT6_32_32_UINT : FMT6_32_32_32_32_UINT;
    auto check = [&](auto field) { assert(regs.at(field.reg) == field.value); };
    const auto source = TPL1_A2D_SRC_TEXTURE_INFO(Gen, .color_format = fmt,
        .tile_mode = TILE6_LINEAR, .color_swap = WZYX, .unk20 = true, .unk22 = true);
    const auto dest = A6XX_RB_A2D_DEST_BUFFER_INFO(
        .color_format = fmt, .tile_mode = TILE6_LINEAR, .color_swap = WZYX);
    check(source);
    check(dest);
    check(TPL1_A2D_SRC_TEXTURE_SIZE(Gen, .width = cols, .height = rows));
    check(TPL1_A2D_SRC_TEXTURE_PITCH(Gen, .pitch = src.stride_bytes));
    check(A6XX_RB_A2D_DEST_BUFFER_PITCH(.rb_a2d_dest_buffer_pitch = dst.stride_bytes));
    check(GRAS_A2D_DEST_TL(Gen, .x = 0, .y = 0));
    check(GRAS_A2D_DEST_BR(Gen, .x = cols - 1, .y = rows - 1));
    check(GRAS_A2D_SRC_XMAX(Gen, .gras_a2d_src_xmax = int32_t(cols - 1)));
    check(GRAS_A2D_SRC_YMAX(Gen, .gras_a2d_src_ymax = int32_t(rows - 1)));
    auto base = [&](uint32_t reg) {
        return uint64_t(regs.at(reg + 1)) << 32 | regs.at(reg);
    };
    assert(base(source.reg + 2) == src_va && base(dest.reg + 1) == dst_va);
}

void check_copy(Bytes bytes, const Copy &copy, uint32_t chip, bool narrow, bool rust) {
    NmPm4EmitConfig cfg{};
    cfg.chip_id = chip;
    cfg.max_dwords_per_ib = 4096;
    NmPm4SegmentedResult result{};
    auto emit = [&](uint64_t gen) {
        return nm_pm4_a740_emit_batch(bytes.data(), bytes.size(), gen, &cfg, &result);
    };
    if (rust) {
        assert(emit(epoch + 1) == NM_EMIT_ERR_ADDRESS_SPACE_GEN_MISMATCH);
        bytes.back() ^= 1;
        assert(emit(epoch) == NM_EMIT_ERR_CHECKSUM_MISMATCH);
        bytes.back() ^= 1;
    }
    const auto status = emit(epoch);
    if (status != NM_EMIT_OK) std::fprintf(stderr, "BC emit status=%d\n", int(status));
    assert(status == NM_EMIT_OK);
    assert(result.segment_count == 1 && result.words && result.word_count);
    assert(result.segments[0].flags & NM_IB_SEG_CONTAINS_BLIT);
    assert(result.bo_ref_count == 2 && result.bo_refs[0].id == 1 && result.bo_refs[1].id == 2);
    std::map<uint32_t, uint32_t> regs;
    unsigned blits = 0;
    for (uint32_t i = 0; i < result.word_count;) {
        const uint32_t header = result.words[i++];
        const bool reg = pkt_is_type4(header);
        assert(reg || pkt_is_type7(header));
        const uint32_t count = reg ? type4_pkt_size(header) : type7_pkt_size(header);
        assert(count <= result.word_count - i);
        if (reg) {
            for (uint32_t j = 0; j < count; ++j)
                regs[type4_pkt_offset(header) + j] = result.words[i + j];
        } else if (cp_type7_opcode(header) == CP_BLIT) {
            assert(count == 1 && result.words[i] == CP_BLIT_0(.op = BLIT_OP_SCALE).value);
            if (chip == a840) inspect_blit<A8XX>(regs, copy, narrow);
            else inspect_blit<A7XX>(regs, copy, narrow);
            ++blits;
        }
        i += count;
    }
    assert(blits == 1);
    if (rust) assert(std::fwrite(result.words, 4, result.word_count, stdout) == result.word_count);
    nm_pm4_a740_result_free(&result);
    ++accepted;
}

void reject(const Copy &copy) {
    const auto bytes = copy.bytes();
    NmPm4EmitConfig cfg{};
    cfg.chip_id = a840;
    NmPm4SegmentedResult result{};
    const auto status = nm_pm4_a740_emit_batch(bytes.data(), bytes.size(), epoch, &cfg, &result);
    assert(status == NM_EMIT_ERR_UNSUPPORTED_FEATURE || status == NM_EMIT_ERR_INVALID_ARGUMENT ||
           status == NM_EMIT_ERR_BOUNDS_OVERFLOW);
    assert(!result.word_count && !result.words);
    ++rejected;
}

void negative_tests() {
    reject(Copy(NM_FMT_BC2_RGBA, NM_FMT_BC3_RGBA));
    reject(Copy(NM_FMT_BC1_RGBA, NM_FMT_BC4_R_SNORM));
    reject(Copy(NM_FMT_BC5_RG_UNORM, NM_FMT_BC5_RG_SNORM));
    reject(Copy(NM_FMT_BC6H_RGB_FLOAT, NM_FMT_BC6H_RGB_UFLOAT));
    reject(Copy(NM_FMT_RGBA32_UINT, NM_FMT_BC7_RGBA_UNORM));
    reject(Copy(NM_FMT_BC7_RGBA_UNORM, NM_FMT_RGBA32_UINT));
    auto bad = [](auto change) { Copy c; change(c); reject(c); };
    bad([](Copy &x) { x.r[0].gpu_addr.size_bytes = 979199; });
    bad([](Copy &x) { x.r[1].gpu_addr.size_bytes = 979199; });
    bad([](Copy &x) { x.r[0].width++; });
    bad([](Copy &x) { x.r[1].height--; });
    bad([](Copy &x) { x.r[1].gpu_addr.size_bytes = UINT64_MAX; });
    bad([](Copy &x) { x.r[1].gpu_addr.va = x.c.inline_args[1] = src_va + 4096; });
    bad([](Copy &x) { x.r[1].stride_bytes += 64; });
    bad([](Copy &x) { x.r[1].pixel_format = NM_FMT_BC2_RGBA; });
    bad([](Copy &x) { x.r[0].token.kind = NM_RES_BUFFER; });
    bad([](Copy &x) { x.r[1].visibility.gpu_access_mask = 1; });
    bad([](Copy &x) { x.r[0].visibility.gpu_access_mask = 2; });
    bad([](Copy &x) { x.c.resource_count = 0; });
    bad([](Copy &x) { x.relocate(); x.rel.back().access_flags = 1; });
    bad([](Copy &x) { x.relocate(); x.rel.pop_back(); });
    bad([](Copy &x) { x.relocate(); x.c.resource_count = 2; });
    bad([](Copy &x) { x.c.inline_args[4] |= uint64_t(NM_LAYOUT_TILED_6_3) << 32; });
    bad([](Copy &x) { x.c.inline_args[4] |= uint64_t(NM_LAYOUT_UBWC_4) << 48; });
    bad([](Copy &x) { x.c.payload_bytes = 8; x.payload.resize(8); });
    bad([](Copy &x) { x.r[1].token.id = x.r[0].token.id; });
    bad([](Copy &x) { x.r[1].visibility.gpu_access_mask = 0; });
    bad([](Copy &x) { x.c.inline_args[2] -= 4; });
    bad([](Copy &x) { x.r[1].gpu_addr.va = x.c.inline_args[1] = src_va; });
    bad([](Copy &x) { x.relocate(); x.rel[0].access_flags = 2; });
    bad([](Copy &x) {
        NmTextureCopyRegionPayload region{};
        region.src_va = src_va;
        region.dst_va = dst_va;
        region.src_size_bytes = region.dst_size_bytes = 1 << 20;
        region.src_width = region.dst_width = 4080;
        region.src_height = region.dst_height = 240;
        region.copy_width = region.copy_height = 4;
        x.c.payload_bytes = sizeof(region);
        x.payload.resize(sizeof(region));
        std::memcpy(x.payload.data(), &region, sizeof(region));
    });
    constexpr auto f = NM_FMT_BC7_RGBA_UNORM;
    reject(Copy(f, f, 4080, 240, 16256, 16320));
    reject(Copy(f, f, 4080, 240, 16320, 16256));
    reject(Copy(f, f, 4, 4, 1 << 21, 64));
    reject(Copy(f, f, 4, 4, 64, 1 << 22));
    reject(Copy(f, f, UINT32_MAX, 4, 64, 64));
    reject(Copy(f, f, 4, UINT32_MAX, 64, 64));
}
} // namespace

int main() {
    std::ifstream file("bc.batch", std::ios::binary);
    const Bytes rust(std::istreambuf_iterator<char>(file), {});
    assert(rust.size() == 400);
    check_copy(rust, Copy(), a840, false, true);
    for (uint32_t chip : {NM_ADRENO740_CHIP_ID, NM_ADRENO750_CHIP_ID, a840}) {
        for (auto fmt : {NM_FMT_BC1_RGBA, NM_FMT_BC1_RGBA_SRGB, NM_FMT_BC2_RGBA,
                         NM_FMT_BC2_RGBA_SRGB, NM_FMT_BC3_RGBA, NM_FMT_BC3_RGBA_SRGB,
                         NM_FMT_BC4_R_UNORM, NM_FMT_BC4_R_SNORM, NM_FMT_BC5_RG_UNORM,
                         NM_FMT_BC5_RG_SNORM, NM_FMT_BC6H_RGB_FLOAT, NM_FMT_BC6H_RGB_UFLOAT,
                         NM_FMT_BC7_RGBA_UNORM, NM_FMT_BC7_RGBA_UNORM_SRGB}) {
            const bool narrow = fmt == NM_FMT_BC1_RGBA || fmt == NM_FMT_BC1_RGBA_SRGB ||
                fmt == NM_FMT_BC4_R_UNORM || fmt == NM_FMT_BC4_R_SNORM;
            for (uint32_t w : {1u, 4u, 5u, 17u}) {
                Copy copy(fmt, fmt, w, w + 2, 128, 192);
                check_copy(copy.bytes(), copy, chip, narrow, false);
            }
        }
        Copy exact;
        for (auto &r : exact.r) r.gpu_addr.size_bytes = 979200;
        check_copy(exact.bytes(), exact, chip, false, false);
    }
    negative_tests();
    std::fprintf(stderr, "accepted=%u rejected=%u\n", accepted, rejected);
}
