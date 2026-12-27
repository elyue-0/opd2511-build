// Run NativeMetal's MTLB, LLVM bitcode and AIR metadata readers on original LLVM IR.
#include "air_to_nir/bitcode_reader.hpp"
#include "air_to_nir/mtlb_parser.hpp"
#include <cassert>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <vector>

int main() {
    using namespace nm::air;
    std::ifstream in("fixture.mtlb", std::ios::binary);
    std::vector<uint8_t> bytes(std::istreambuf_iterator<char>{in}, {});
    MtlbArchive lib{};
    AirModule mod{};
    std::string err;
    if (!parse_mtlb(bytes.data(), bytes.size(), true, lib, err)) {
        std::fprintf(stderr, "%s\n", err.c_str());
        return 1;
    }
    assert(lib.functions.size() == 1);
    const auto *entry = lib.find_function("opd_fill");
    assert(entry && entry->type == 2 && entry->has_bitcode);
    assert(!lib.find_function("missing"));
    if (!parse_air_bitcode(entry->bitcode_ptr, entry->bitcode_size, mod, err)
        || !parse_air_metadata(mod, err)) {
        std::fprintf(stderr, "%s\n", err.c_str());
        return 1;
    }
    assert(mod.air_version[0] == 2 && mod.air_version[1] == 6);
    assert(mod.lang_version[0] == 3 && mod.lang_version[1] == 1);
    assert(mod.entries.size() == 1);
    const auto &ep = mod.entries.front();
    assert(ep.func_name == entry->name && ep.stage == AirStage::Compute);
    assert(ep.inputs.size() == 2 && ep.outputs.empty());
    assert(ep.reqd_workgroup_size[0] == 64 && ep.reqd_workgroup_size[1] == 1
           && ep.reqd_workgroup_size[2] == 1);
    const auto &out = ep.inputs.front();
    assert(out.kind == AirArgKind::Buffer && out.arg_index == 0 && out.address_space == 1);
    assert(out.has_location_index && !out.location_index && out.access == 2 && out.type_size == 4);
    assert(ep.inputs[1].kind == AirArgKind::ThreadPosInGrid && ep.inputs[1].arg_index == 1);
    const auto *fn = mod.lookup_function(ep.func_val_id);
    assert(fn && !fn->is_declaration && fn->blocks.size() == 3);
    const auto &store = fn->blocks.at(1).insts;
    assert(store.at(0).kind == InstKind::Gep && store.at(1).kind == InstKind::Store);
    assert(fn->blocks.back().insts.back().kind == InstKind::Ret);

    bytes.back() ^= 1;
    assert(!parse_mtlb(bytes.data(), bytes.size(), true, lib, err));
    assert(err.find("SHA-256 verification failed") != std::string::npos);
    bytes.pop_back();
    assert(!parse_mtlb(bytes.data(), bytes.size(), true, lib, err));
    assert(err.find("size out of bounds") != std::string::npos);
}
