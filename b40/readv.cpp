#include "readv.h"
// Diagnostic implementation of the public RamBlock scatter-read interface.
// The existing board reader retains ownership, serialization and media bounds.
// No writes; no claim of atomic completion of a vector after an I/O failure.
extern "C" int native_ufs_store_readv(const NativeUfsStoreRun *runs, uint32_t count)
{
    if (!runs || !count) return 0;
    for (uint32_t i=0; i<count; ++i) {
        const auto &r = runs[i];
        if (!r.dst || !r.blocks || r.rel > UINT64_MAX - (r.blocks - 1u)) return 0;
    }
    for (uint32_t i=0; i<count; ++i) {
        const auto &r = runs[i];
        if (!native_ufs_store_read(r.rel, r.blocks, r.dst)) return 0;
    }
    return 1;
}
