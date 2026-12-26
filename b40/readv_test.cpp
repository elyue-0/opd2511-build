#include "readv.h"
#include <assert.h>
#include <stdio.h>
static NativeUfsStoreRun seen[4];
static unsigned calls, fail_at;
extern "C" int native_ufs_store_read(uint64_t rel, uint32_t blocks, void *dst) {
    assert(calls < 4);
    seen[calls++] = {rel, blocks, dst};
    return calls != fail_at;
}
int main() {
    char bytes[3]{};
    NativeUfsStoreRun good[]={{10,2,&bytes[0]},{20,3,&bytes[1]},{30,1,&bytes[2]}};
    assert(!native_ufs_store_readv(nullptr,3)&& !calls);
    assert(!native_ufs_store_readv(good,0)&& !calls);
    auto saved=good[1];
    good[1].dst=nullptr;
    assert(!native_ufs_store_readv(good,3)&& !calls);
    good[1]=saved; good[1].blocks=0;
    assert(!native_ufs_store_readv(good,3)&& !calls);
    good[1]=saved; good[1].rel=UINT64_MAX-1; good[1].blocks=3;
    assert(!native_ufs_store_readv(good,3)&& !calls);
    good[1]=saved;
    assert(native_ufs_store_readv(good,3)&&calls==3);
    for (unsigned i=0;i<3;++i) assert(seen[i].rel==good[i].rel && seen[i].blocks==good[i].blocks && seen[i].dst==good[i].dst);
    for(unsigned n=1;n<=3;++n) {
        calls=0; fail_at=n;
        assert(!native_ufs_store_readv(good,3)&&calls==n);
    }
    calls=0; fail_at=0; good[0].rel=UINT64_MAX;good[0].blocks=1;
    assert(native_ufs_store_readv(good,1)&&calls==1);
    puts("B40_READV_HOST_TEST_PASS 10/10 (mock I/O only)");
}
