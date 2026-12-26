#pragma once
#include <stdint.h>
#include <stddef.h>
struct NativeUfsStoreRun {
    uint64_t rel;
    uint32_t blocks;
    void *dst;
};
static_assert(offsetof(NativeUfsStoreRun, rel)==0 &&
              offsetof(NativeUfsStoreRun, blocks)==8 &&
              offsetof(NativeUfsStoreRun, dst)==16 &&
              sizeof(NativeUfsStoreRun)==24, "arm64e interface layout");
extern "C" int native_ufs_store_read(uint64_t rel, uint32_t blocks, void *dst);
extern "C" int native_ufs_store_readv(const NativeUfsStoreRun *runs, uint32_t count);
