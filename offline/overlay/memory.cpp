// Host memory spy only. No platform driver is linked or called.
#include "readv.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include "PersistOverlay.h"

static uint64_t g_unixnu_first_lba = 1024;
static uint8_t backing[10][4096];
static unsigned locks, reads, writes, fua, syncs, fail_read, fail_write;
void iceland_ufs_io_lock() { assert(locks == 0); ++locks; }
void iceland_ufs_io_unlock() { assert(locks == 1); --locks; }
int opd_ufs_unixnu_read(uint64_t, uint32_t, void *);
int opd_ufs_unixnu_write(uint64_t, uint32_t, const void *, unsigned);
int opd_ufs_unixnu_sync() { assert(locks == 1); ++syncs; return 0; }
template<class... Args> void IOLog(const char *, Args...) { std::puts("store opened in test memory"); }
#include "provider.h"

static uint8_t *address(uint64_t rel, uint32_t blocks) {
    assert(locks == 1 && rel >= g_data_store_rel_lba);
    auto index = rel - g_data_store_rel_lba;
    assert(index < 10 && blocks > 0 && blocks <= 10-index);
    return backing[index];
}
int opd_ufs_unixnu_read(uint64_t rel, uint32_t count, void *dst) {
    auto p = address(rel, count);
    if (++reads == fail_read) return -1;
    std::memcpy(dst, p, count*4096u);
    return 0;
}
int opd_ufs_unixnu_write(uint64_t rel, uint32_t count, const void *src, unsigned force) {
    auto p = address(rel, count);
    if (++writes == fail_write) return -1;
    std::memcpy(p, src, count*4096u);
    fua += force;
    return 0;
}
int main() {
    unsigned char page[8192] = {};
    const char *why = nullptr;
    uint64_t first = 0;
    uint64_t reserved = persist::windowBlocks(128ull*1024*1024*1024/4096);
    assert(reserved == 33555457);
    assert(!native_ufs_store_open(4, &first, &why));
    g_data_store_rel_lba = 128;
    g_data_store_sectors = 10;
    assert(!native_ufs_store_read(0, 1, page));
    assert(!native_ufs_store_write(0, 1, page));
    assert(!native_ufs_store_write_cached(0, 1, page));
    assert(!native_ufs_store_sync() && !locks && !syncs && !reads && !writes);
    assert(!native_ufs_store_open(11, nullptr, nullptr));
    assert(!native_ufs_store_open(0, nullptr, nullptr));
#if FIX
    assert(reserved == kMaxOverlayBlocks);
    g_data_store_sectors = reserved + 50000;
    assert(!native_ufs_store_open(reserved + 1, &first, &why));
    g_data_store_sectors = 10;
#endif
    assert(native_ufs_store_open(4, &first, &why));
    assert(first == g_data_store_rel_lba + g_unixnu_first_lba);
    backing[3][4095] = 42;
    NativeUfsStoreRun f[] = {{0,1,page}, {3,1,page+4096}};
    assert(native_ufs_store_readv(f,2) && reads == 2 && !locks && page[8191] == 42);
    f[1].rel = 9;
    assert(native_ufs_store_readv(&f[1],1) == !FIX);
    assert(native_ufs_store_write(9,1,page) == !FIX);
    assert(native_ufs_store_write_cached(9,1,page) == !FIX);
    assert(reads == (FIX ? 2u : 3u) && writes == (FIX ? 0u : 2u));
    assert(!native_ufs_store_read(9, 2, page));
    assert(!native_ufs_store_write(UINT64_MAX, 1, page));
    assert(!native_ufs_store_write_cached(0, UINT32_MAX, page));
#if FIX
    assert(native_ufs_store_open(4, nullptr, nullptr));
    assert(!native_ufs_store_open(5, nullptr, nullptr));
    assert(!native_ufs_store_open(3, nullptr, nullptr));
    assert(!native_ufs_store_read(3, 2, page));
    assert(!native_ufs_store_write(3, 2, page));
    assert(!native_ufs_store_write_cached(3, 2, page));
    assert(writes == 0 && reads == 2);
    page[0] = 70;
    assert(native_ufs_store_write(3, 1, page) && backing[3][0] == 70 && fua == 1);
    page[0] = 71;
    assert(native_ufs_store_write_cached(3, 1, page) && backing[3][0] == 71 && fua == 1);
    assert(native_ufs_store_sync() && syncs == 1);
    fail_write = 3;
    assert(!native_ufs_store_write(3, 1, page) && !locks && writes == 3);
    f[1].rel = 3;
    fail_read = 4;
    assert(!native_ufs_store_readv(f,2) && !locks && reads == 4);
    assert(backing[9][0] == 0);
#endif
    std::puts(FIX ? "PATCHED PASS: overlay operations bounded to requested size"
                  : "BASELINE: block 9 beyond 4-block request accepted by all three methods");
}
