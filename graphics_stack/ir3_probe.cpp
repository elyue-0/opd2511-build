// Pure compiler client. Inputs are hand-written LLVM fixtures with AIR metadata.
// No GPU runtime, command stream, window system or platform service is involved.
#include "air_to_nir/air_to_nir_cabi.h"
#include "air_to_nir/air_cache_cabi.h"
#include "freedreno/common/freedreno_dev_info.h"
#include "freedreno/ir3/ir3_compiler.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

// Keep these checks live even when the headers require a release Mesa ABI.
static void check(bool ok, const char *what) {
    if (!ok) {
        std::fprintf(stderr, "compiler test failed at %s\n", what);
        std::exit(1);
    }
}

static constexpr uint32_t synthetic_id = 0x44050a31;
static std::vector<uint8_t> read_input(const char *path) {
    std::ifstream in(path, std::ios::binary);
    std::vector<uint8_t> data(std::istreambuf_iterator<char>{in}, {});
    check(!data.empty(), path);
    return data;
}

static void save(const std::string &path, const void *data, size_t count) {
    check(data && count, path.c_str());
    std::ofstream stream(path, std::ios::binary);
    stream.write(static_cast<const char *>(data), count);
    stream.close();
    check(bool(stream), path.c_str());
}

struct Output {
    NmAirCompiledShader shader{};
    Output() = default;
    Output(const Output &) = delete;
    ~Output() { nm_air_shader_free(&shader); }
};

static void cache_roundtrip(NmAirCompiler *compiler, NmAirCompileRequest req,
                            const std::string &label, const NmAirCompiledShader &original) {
    req.flags &= ~(NM_AIR_FLAG_CAPTURE_DISASM | NM_AIR_FLAG_CAPTURE_NIR);
    NmAirCacheKey key{};
    check(nm_air_cache_compute_key(synthetic_id, &req, &key) == NM_AIR_OK, "shader key");
    const std::string dir = "shader-cache/" + label;
    for (int expected : {0, 1}) {
        Output fresh;
        int hit = -1;
        auto status = nm_air_compile_cached(compiler, dir.c_str(), &req, &fresh.shader, &hit);
        check(status == NM_AIR_OK && hit == expected, "cold and warm shader cache");
        const auto &loaded = fresh.shader;
        const auto &before = original.reflection, &after = loaded.reflection;
        check(loaded.ir3_bytes && loaded.ir3_byte_count == original.ir3_byte_count &&
              !std::memcmp(loaded.ir3_bytes, original.ir3_bytes, loaded.ir3_byte_count) &&
              !std::memcmp(after.binary_sha256, before.binary_sha256, 32), "cached shader bytes");
        check(before.imm_word_count == after.imm_word_count &&
              before.imm_const_offset_vec4 == after.imm_const_offset_vec4 &&
              (!before.imm_word_count ||
               (before.imm_words && after.imm_words &&
                std::memcmp(before.imm_words, after.imm_words, before.imm_word_count * sizeof(uint32_t)) == 0)),
              "cached immediate constants");
        check(before.chip_id == after.chip_id && before.stage == after.stage &&
              before.flags == after.flags && before.input_count == after.input_count &&
              before.output_count == after.output_count && before.binding_count == after.binding_count &&
              before.fs_mrt_written_mask == after.fs_mrt_written_mask &&
              !std::memcmp(before.local_size, after.local_size, sizeof(before.local_size)),
              "cached reflection");
    }
    std::printf("cache %s %s\n", label.c_str(), key.hex);
}

static void compile(NmAirCompiler *compiler, const std::vector<uint8_t> &bytes,
                    const char *entry, uint32_t stage, const std::string &label, Output &out,
                    bool wrapped = false, NmAirStatus expected = NM_AIR_OK, uint32_t tile = 0) {
    NmAirCompileRequest req{};
    req.function_name = entry;
    if (tile) {
        req.local_size_override[0] = req.local_size_override[1] = tile;
        req.local_size_override[2] = 1;
    }
    req.flags = NM_AIR_FLAG_CAPTURE_NIR | NM_AIR_FLAG_CAPTURE_DISASM | NM_AIR_FLAG_BINDLESS |
                NM_AIR_FLAG_ALLOW_FP16 | NM_AIR_FLAG_VERIFY_MTLB_SHA;
    if (wrapped) {
        req.metallib_bytes = bytes.data();
        req.metallib_size = bytes.size();
    } else {
        req.bitcode_bytes = bytes.data();
        req.bitcode_size = bytes.size();
    }
    auto &s = out.shader;
    const auto status = nm_air_compile(compiler, &req, &s);
    if (status != expected) {
        std::fprintf(stderr, "%s expected %d, got %d (%s)\n", entry, expected, status,
                     s.error_detail_utf8 ? s.error_detail_utf8 : "no detail");
        std::exit(1);
    }
    if (expected != NM_AIR_OK) {
        check(!s.ir3_bytes && !s.ir3_byte_count, "failure returned code");
        std::printf("reject %s %d\n", label.c_str(), status);
        return;
    }
    const auto &r = s.reflection;
    check(r.stage == stage && r.chip_id == synthetic_id, "stage / chip");
    check(r.binary_bytes == s.ir3_byte_count && r.sizedwords && r.instrlen_blocks &&
          r.sizedwords * 4ULL <= r.binary_bytes, "IR3 lengths");
    save(label + ".ir3", s.ir3_bytes, s.ir3_byte_count);
    save(label + ".asm", s.disasm_utf8, s.disasm_bytes);
    save(label + ".nir", s.nir_utf8, s.nir_bytes);
    std::printf("shader %s %u %zu %u %u %u %u %u %u %u ", label.c_str(), stage, s.ir3_byte_count,
                r.sizedwords, r.instrlen_blocks, r.full_reg_footprint, r.half_reg_footprint,
                r.input_count, r.output_count, r.binding_count);
    for (uint8_t b : r.binary_sha256) std::printf("%02x", b);
    std::puts("");
    cache_roundtrip(compiler, req, label, s);
}

int main(int argc, char **argv) {
    check(argc == 1 || (argc == 2 && !std::strcmp(argv[1], "--apple")), "probe arguments");
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    // A family ID does not establish the active slice count.
    for (uint32_t chip : {0x44050a01u, 0x44050a11u, 0x44050a21u, 0x44050001u}) {
        NmAirCompiler *bad = nullptr;
        const auto status = nm_air_compiler_create(chip, &bad);
        check(status == NM_AIR_ERR_UNSUPPORTED_CHIP && !bad, "chip rejection");
        std::printf("reject %08x %d\n", chip, status);
    }
    fd_dev_id id{};
    id.chip_id = synthetic_id;
    const auto *info = fd_dev_info_raw(&id);
    check(info && fd_dev_gen(&id) == 8 && info->num_slices == 3 && info->num_ccu == 6,
          "Mesa device profile");
    check(info == fd_dev_info_raw_by_name("Adreno (TM) 840"), "Mesa profile name");
    std::printf("profile %08x %u %u %u\n", synthetic_id, fd_dev_gen(&id), info->num_slices,
                info->num_ccu);
    ir3_compiler_options opts{};
    opts.disable_cache = true;
    auto *mesa = ir3_compiler_create(nullptr, &id, info, &opts);
    check(mesa != nullptr, "Mesa limits");
    const auto &limits = mesa->nir_options;
    std::printf("limits %u %u %u %u\n", limits.max_workgroup_count[0], limits.max_workgroup_count[1],
                limits.max_workgroup_count[2], limits.max_workgroup_invocations);
    ir3_compiler_destroy(mesa);
    NmAirCompiler *compiler = nullptr;
    check(nm_air_compiler_create(synthetic_id, &compiler) == NM_AIR_OK && compiler &&
          nm_air_compiler_has_mesa_backend(compiler), "IR3 compiler creation");
    std::printf("revision %s\n", nm_air_compiler_revision());
    {
        auto ramp = read_input("ramp.bc");
        auto changed = read_input("changed.bc");
        auto fill = read_input("fill.bc");
        auto mtlb = read_input("fill.mtlb");
        Output unknown, broken, vs, fs, vs2, fs2, cs, cs2;
        compile(compiler, ramp, "absent", 0, "missing-entry", unknown, false,
                NM_AIR_ERR_FUNCTION_NOT_FOUND);
        auto bad_hash = mtlb;
        bad_hash.back() ^= 1;
        compile(compiler, bad_hash, "opd_fill", 2, "module-hash", broken, true, NM_AIR_ERR_INVALID_MTLB);
        compile(compiler, ramp, "opd_vertex", NM_AIR_STAGE_VERTEX, "vertex", vs);
        compile(compiler, ramp, "opd_fragment", NM_AIR_STAGE_FRAGMENT, "fragment", fs);
        compile(compiler, changed, "opd_vertex", NM_AIR_STAGE_VERTEX, "vertex2", vs2);
        compile(compiler, changed, "opd_fragment", NM_AIR_STAGE_FRAGMENT, "fragment2", fs2);
        const auto &v = vs.shader.reflection;
        const auto &f = fs.shader.reflection;
        check(v.vs_pos_regid != 0xfc && v.vs_vertex_id_regid != 0xfc, "vertex position / ID");
        check(f.fs_mrt_written_mask == 1 && f.fs_mrt_regid[0] != 0xfc, "single color output");
        NmAirVsFsLinkage linkage{};
        check(nm_air_link_vs_fs(&v, &f, &linkage) == NM_AIR_OK, "VS-FS linkage");
        std::printf("link %u %u %u %u %u %u %u\n", linkage.num_nonpos_var, linkage.pos_loc,
                    linkage.stride_in_vpc, linkage.vs_out_count, f.total_in, f.fs_mrt_written_mask,
                    f.fs_mrt_half_mask);
        check(linkage.num_nonpos_var == 2 && linkage.vs_out_count == 2 &&
              linkage.pos_loc != 0xff && linkage.stride_in_vpc >= 6, "varying pair");
        compile(compiler, fill, "opd_fill", NM_AIR_STAGE_COMPUTE, "compute", cs);
        compile(compiler, mtlb, "opd_fill", NM_AIR_STAGE_COMPUTE, "wrapped", cs2, true);
        const auto &c = cs.shader.reflection;
        check(c.local_size[0] == 64 && c.local_size[1] == 1 && c.local_size[2] == 1, "workgroup");
        check(c.binding_count == 1 && c.bindings && c.bindings[0].kind == NM_AIR_BIND_BUFFER_DEVICE,
              "compute buffer");
        std::printf("compute %u %u %u %u %u %u\n", c.local_size[0], c.local_size[1], c.local_size[2],
                    c.bindings[0].desc_set, c.bindings[0].desc_slot, c.bindings[0].access);
        for (const std::string label : {"grid", "crop"}) {
            Output image;
            auto bytes = read_input((label + ".bc").c_str());
            compile(compiler, bytes, "opd_grid", NM_AIR_STAGE_COMPUTE, label, image);
            const auto &g = image.shader.reflection;
            check(g.local_size[0] == 16 && g.local_size[1] == 16 && g.local_size[2] == 1 &&
                  g.binding_count == 1 && g.bindings && g.bindings[0].kind == NM_AIR_BIND_BUFFER_DEVICE &&
                  g.bindings[0].desc_set == 0 && g.bindings[0].desc_slot == 0 &&
                  g.bindings[0].access == 2, "image reflection");
            check(g.imm_words && g.imm_word_count == 4, "grid immediate payload");
            std::printf("imm-%s %u %u %u %u %u\n", label.c_str(), g.imm_const_offset_vec4,
                        g.imm_words[0], g.imm_words[1], g.imm_words[2], g.imm_words[3]);
            std::printf("layout-%s %u %u %u\n", label.c_str(), g.local_size[0], g.local_size[1],
                        g.local_size[2]);
        }
    }
    if (argc == 2) {
        const auto lib = read_input("apple.mtlb");
        const auto raw = read_input("apple.bc");
        auto damaged = lib;
        check(lib.size() == 4004, "Apple fixture size");
        damaged[318 + 512] ^= 1;
        Output invalid;
        compile(compiler, damaged, "opd_grid", NM_AIR_STAGE_COMPUTE, "apple-hash", invalid, true,
                NM_AIR_ERR_INVALID_MTLB, 16);
        for (const std::string name : {"apple", "air", "apple8"}) {
            Output image;
            const unsigned tile = name == "apple8" ? 8 : 16;
            compile(compiler, name == "air" ? raw : lib, "opd_grid", NM_AIR_STAGE_COMPUTE, name,
                    image, name != "air", NM_AIR_OK, tile);
            const auto &r = image.shader.reflection;
            check(r.binding_count == 1 && r.bindings && r.bindings[0].kind == NM_AIR_BIND_BUFFER_DEVICE,
                  "Apple buffer binding");
            std::printf("layout-%s %u %u %u %u %u %u\n", name.c_str(), r.local_size[0],
                        r.local_size[1], r.local_size[2], r.bindings[0].desc_set,
                        r.bindings[0].desc_slot, r.bindings[0].access);
            std::printf("imm-%s %u", name.c_str(), r.imm_const_offset_vec4);
            check(r.imm_words && r.imm_word_count <= 16, "Apple constants");
            for (uint32_t i = 0; i < r.imm_word_count; ++i) std::printf(" %u", r.imm_words[i]);
            std::puts("");
        }
    }
    nm_air_compiler_destroy(compiler);
}
