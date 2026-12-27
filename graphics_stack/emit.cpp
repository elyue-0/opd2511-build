// In-memory Rust CommandBatch -> PM4. No IOKit or Linux device access.
#include "pm4_a740/descriptors_a740.h"
#include "pm4_a740/mesa_a740_regs.hpp"
#include "pm4_a740/pm4_a740_cabi.h"
#include "slice_id.hpp"
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <vector>

namespace {
constexpr uint64_t va = 0x180100000;
constexpr uint32_t width = 3392, height = 2400, stride = width * 4;
constexpr uint32_t target_id = opd2511_slice_id(NM_ADRENO840_CHIP_ID, 7, true); // fixture only
static_assert(target_id == 0x44050a31 && NM_IS_ADRENO840_CHIP_ID(target_id));
using Words = std::array<uint32_t, 16>;

Words check_descriptor() {
    NmA740TextureDescParams p{};
    p.gpu_va = va;
    p.width = width;
    p.height = height;
    p.depth_or_layers = p.sample_count = p.mip_levels = 1;
    p.stride_bytes = stride;
    p.pixel_format = NM_FMT_BGRA8_UNORM;
    p.layout = NM_LAYOUT_LINEAR;
    p.tex_type = NM_A740_TEX_2D;
    Words target{}, direct{}, older{};
    assert(nm_pm4_pack_texture_descriptor(target_id, &p, target.data()) == NM_EMIT_OK);
    assert(nm_a840_pack_texture_descriptor(&p, direct.data()) == NM_EMIT_OK && direct == target);
    assert(nm_pm4_pack_texture_descriptor(NM_ADRENO750_CHIP_ID, &p, older.data()) == NM_EMIT_OK);
    assert(older != target);
    p.stride_bytes--;
    assert(nm_pm4_pack_texture_descriptor(target_id, &p, direct.data()) == NM_EMIT_ERR_INVALID_ALIGNMENT);
    return target;
}

// Read PM4 Type 4 and Type 7 packets using Mesa's pinned helpers. Verify the
// emitted coordinate registers against A8XX definitions before CP_BLIT.
unsigned inspect(const NmPm4SegmentedResult &s) {
    assert(s.segment_count == 1 && s.word_count && s.words);
    assert(s.segments && s.segments[0].word_count == s.word_count && !s.segments[0].word_offset);
    assert(s.segments[0].flags & NM_IB_SEG_CONTAINS_BLIT);
    assert(s.segments[0].flags & NM_IB_SEG_HAS_POST_BARRIER);
    assert(s.bo_ref_count == 1 && s.bo_refs[0].id == 10);
    assert(!s.ib2_word_count && !s.ib2_patch_count);
    unsigned packets = 0, blits = 0, idle_after_blit = 0;
    bool clean = false, resolve = false, waited = false;
    std::map<uint32_t, uint32_t> state;
    for (size_t i = 0; i < s.word_count; ++packets) {
        const uint32_t hdr = s.words[i++];
        assert(pkt_is_type4(hdr) || pkt_is_type7(hdr));
        const bool reg = pkt_is_type4(hdr);
        const uint32_t n = reg ? type4_pkt_size(hdr) : type7_pkt_size(hdr);
        assert(n <= s.word_count - i);
        if (reg) {
            assert(n);
            for (uint32_t j = 0; j < n; ++j) state[type4_pkt_offset(hdr) + j] = s.words[i + j];
        } else if (cp_type7_opcode(hdr) == CP_BLIT) {
            ++blits;
            assert(n == 1 && s.words[i] == CP_BLIT_0(.op = BLIT_OP_SCALE).value);
            const auto ctl = TPL1_A2D_BLT_CNTL(A8XX, .type = A6XX_TEX_2D);
            assert(state.at(ctl.reg) == ctl.value);
            const auto info = A6XX_RB_A2D_DEST_BUFFER_INFO(
                .color_format = FMT6_8_8_8_8_UNORM, .tile_mode = TILE6_LINEAR,
                .color_swap = WXYZ, .flags = false, .srgb = false, .samples = MSAA_ONE);
            assert(state.at(info.reg) == info.value);
            constexpr uint32_t color[] = {0x34u, 0x56u, 0x78u, 0xffu};
            for (unsigned j = 0; j < 4; ++j)
                assert(state.at(REG_A6XX_RB_A2D_CLEAR_COLOR_DW0 + j) == color[j]);
            const auto br = GRAS_A2D_DEST_BR(A8XX, .x = width - 1, .y = height - 1);
            const auto tl = GRAS_A2D_DEST_TL(A8XX, .x = 0, .y = 0);
            const auto clip = GRAS_A2D_SCISSOR_BR(A8XX, .x = width - 1, .y = height - 1);
            assert(state.at(br.reg) == br.value && state.at(tl.reg) == tl.value);
            assert(state.at(clip.reg) == clip.value);
            const auto base = REG_A6XX_RB_A2D_DEST_BUFFER_BASE;
            const auto pitch = A6XX_RB_A2D_DEST_BUFFER_PITCH(.rb_a2d_dest_buffer_pitch = stride);
            assert((uint64_t(state.at(base + 1)) << 32 | state.at(base)) == va);
            assert(state.at(pitch.reg) == pitch.value);
            assert(!(state.at(REG_A6XX_RB_A2D_DEST_BUFFER_INFO) & A6XX_RB_A2D_DEST_BUFFER_INFO_FLAGS));
        } else if (blits && cp_type7_opcode(hdr) == CP_EVENT_WRITE7) {
            assert(n);
            const auto event = s.words[i] & 0xffu;
            if (event == CCU_CLEAN_COLOR) clean = true;
            if (event == CCU_RESOLVE_CLEAN) resolve = true;
        } else if (blits && cp_type7_opcode(hdr) == CP_WAIT_MEM_WRITES) {
            assert(clean && resolve);
            waited = true;
        } else if (blits && cp_type7_opcode(hdr) == CP_WAIT_FOR_IDLE) {
            assert(waited);
            ++idle_after_blit;
        }
        i += n;
    }
    assert(blits == 1 && idle_after_blit > 0);
    return packets;
}
} // namespace

int main() {
    const auto desc = check_descriptor();
    std::ifstream in("command.batch", std::ios::binary);
    std::vector<uint8_t> bytes(std::istreambuf_iterator<char>{in}, {});
    assert(bytes.size() >= sizeof(NmCommandBatchHeader));
    assert(nm_command_batch_validate(bytes.data(), bytes.size(), 13) == NM_EMIT_OK);
    NmCommandBatchHeader h{};
    std::memcpy(&h, bytes.data(), sizeof h);
    assert(h.backend_kind == NM_BACKEND_XNU_ADRENO && h.resource_count == 1 && h.command_count == 3);
    NmCommandRecord commands[3]{};
    assert(h.commands_bytes == sizeof commands);
    std::memcpy(commands, bytes.data() + h.commands_offset, sizeof commands);
    assert(commands[0].opcode == NM_CMD_BLIT_CLEAR_TEXTURE && commands[0].inline_args[0] == va);
    assert(commands[1].opcode == NM_CMD_BARRIER);
    assert(commands[1].inline_args[0] == NM_STAGE_BLIT);
    assert(commands[1].inline_args[1] == NM_STAGE_ALL_COMMANDS);
    NmRelocEntry relocs[2]{};
    assert(h.reloc_count == 2 && h.relocs_bytes == sizeof relocs);
    std::memcpy(relocs, bytes.data() + h.relocs_offset, sizeof relocs);
    for (const auto &reloc : relocs)
        assert(reloc.resource_index == 0 && !reloc.offset_in_resource && reloc.expected_va == va);
    assert(relocs[0].command_index == 0 && relocs[0].access_flags == 2);
    assert(relocs[1].command_index == 2 && relocs[1].access_flags == 1);
    const auto &final = commands[2];
    assert(final.opcode == NM_CMD_PRESENT_SCANOUT && final.inline_args[0] == va);
    assert(final.inline_args[1] == width && final.inline_args[2] == height && final.inline_args[3] == stride);
    assert(final.inline_args[4] == NM_FMT_BGRA8_UNORM);
    NmPm4EmitConfig cfg{};
    cfg.chip_id = target_id;
    cfg.max_dwords_per_ib = 4096;
    NmPm4SegmentedResult result{};
    auto emit = [&](uint64_t epoch) {
        return nm_pm4_a740_emit_batch(bytes.data(), bytes.size(), epoch, &cfg, &result);
    };
    assert(emit(14) == NM_EMIT_ERR_ADDRESS_SPACE_GEN_MISMATCH);
    bytes.back() ^= 1;
    assert(emit(13) == NM_EMIT_ERR_CHECKSUM_MISMATCH);
    bytes.back() ^= 1;
    assert(emit(13) == NM_EMIT_OK);
    const auto packets = inspect(result);
    // Local verifier hashes the transient words. This does not submit a GPU job.
    const uint32_t meta[] = {h.command_count, packets, result.word_count};
    assert(std::fwrite(meta, sizeof(meta), 1, stdout) == 1);
    assert(std::fwrite(desc.data(), sizeof(desc), 1, stdout) == 1);
    assert(std::fwrite(result.words, sizeof(uint32_t), result.word_count, stdout) == result.word_count);
    nm_pm4_a740_result_free(&result);
}
