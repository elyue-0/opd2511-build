// The only source is an APFS byte array sent on stdin. There is no device backend.
// Configure and request completion are compiled from pinned private workspace copies.
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#ifdef NDEBUG
#error "window checks require assertions"
#endif

using UInt64 = uint64_t;
enum IOReturn { kIOReturnSuccess, kIOReturnBadArgument, kIOReturnNotWritable,
                kIOReturnNotReady, kIOReturnIOError };
enum IODirection { kIODirectionIn, kIODirectionOut };
struct IOStorageAttributes {};
struct IOStorageCompletion {
    void (*action)(void *, void *, IOReturn, UInt64);
    void *target;
    void *parameter;
};
#include "types.inc"

static_assert(kUfsSectorBytes == 4096 && kMaxChunkSectors == 28);
constexpr uint64_t imageBytes = 54525952;
constexpr uint64_t first = 256; // sector in this process's fictitious address space
static std::vector<uint8_t> source(imageBytes);
static bool locked;
static unsigned calls, failRead, peak, accepted, rejected, failures;
static uint64_t nextSector;
static void iceland_ufs_io_lock() { assert(!locked); locked = true; }
static void iceland_ufs_io_unlock() { assert(locked); locked = false; }
static int opd_ufs_unixnu_read(uint64_t sector, uint32_t count, void *dest) {
    assert(locked && sector == nextSector && sector >= first);
    assert(count && count <= kMaxChunkSectors);
    assert(sector + count <= first + source.size()/kUfsSectorBytes);
    peak = std::max(peak, count);
    if (++calls == failRead) return -1;
    nextSector += count;
    std::memcpy(dest, source.data() + (sector-first)*kUfsSectorBytes, count*kUfsSectorBytes);
    return 0;
}
// Any attempt to enter the source driver's write path fails the process.
[[noreturn]] static int opd_ufs_unixnu_write(uint64_t, uint32_t, const void *, int) {
    std::abort();
}
struct IOMemoryDescriptor {
    uint8_t *dest;
    uint64_t length;
    IODirection dir = kIODirectionIn;
    unsigned failCopy = 0, copies = 0;
    UInt64 getLength() const { return length; }
    IODirection getDirection() const { return dir; }
    [[noreturn]] UInt64 readBytes(UInt64, void *, UInt64) { std::abort(); }
    UInt64 writeBytes(UInt64 pos, const void *data, UInt64 n) {
        assert(locked && pos <= length && n && n <= length-pos);
        if (++copies == failCopy) return 0;
        std::memcpy(dest+pos, data, n);
        return n;
    }
};

class IcelandUfsWindow {
public:
#include "members.inc"
    bool configure(const IcelandWindowSpec *);
    IOReturn doAsyncReadWrite(IOMemoryDescriptor *, UInt64, UInt64, IOStorageAttributes *,
                              IOStorageCompletion *);
};
#include "methods.inc"

struct Response {
    bool called = false;
    IOReturn status = kIOReturnNotReady;
    uint64_t done = 0;
    static void record(void *target, void *parameter, IOReturn result, UInt64 bytes) {
        auto &r = *static_cast<Response *>(target);
        assert(!locked && !r.called && parameter == &source);
        r = {true, result, bytes};
    }
    IOStorageCompletion completion() { return {record, this, &source}; }
};

static unsigned readRequest(IcelandUfsWindow &window, uint8_t *dst, uint64_t start, uint64_t blocks,
                            unsigned readError=0, unsigned copyError=0) {
    assert(window.online_ && !locked && !window.spec_.writable);
    const auto bytes = blocks*512;
    const auto offset = start*512;
    assert(offset+bytes <= source.size());
    IOMemoryDescriptor desc{dst, bytes, kIODirectionIn, copyError};
    Response response;
    auto completion = response.completion();
    calls = 0;
    failRead = readError;
    nextSector = first + offset/4096;
    auto rc = window.doAsyncReadWrite(&desc, start, blocks, nullptr, &completion);
    assert(rc == kIOReturnSuccess && response.called && !locked);
    assert(desc.copies + (readError != 0) == calls);
    if (readError || copyError) {
        const auto stop = readError ? readError : copyError;
        const auto expected = stop == 1 ? 0 : (stop-1)*kMaxChunkBytes - offset%4096;
        assert(calls == stop && response.status == kIOReturnIOError && response.done == expected);
        assert(std::all_of(dst + expected, dst + bytes, [](auto x){ return x == 0xa5; }));
        ++failures;
    } else {
        auto sectors = (start%8 + blocks + 7)/8;
        assert(calls == (sectors+27)/28 && nextSector == first+offset/4096+sectors);
        assert(response.status == kIOReturnSuccess && response.done == bytes);
        ++accepted;
    }
    assert(std::memcmp(dst, source.data()+offset, response.done) == 0);
    return calls;
}

static void controls(IcelandUfsWindow &window) {
    uint8_t out[512] = {};
    IOMemoryDescriptor desc{out, sizeof(out)};
    Response response;
    auto completion = response.completion();
    calls = 0;
    auto reject = [&](UInt64 start, UInt64 count, IOReturn error) {
        assert(window.doAsyncReadWrite(&desc, start, count, nullptr, &completion) == error);
        assert(!calls && !response.called && !locked);
        ++rejected;
    };
    reject(0, 1, kIOReturnNotReady);
    window.online_ = true;
    reject(0, 0, kIOReturnBadArgument);
    reject(window.capacityBlks_, 1, kIOReturnBadArgument);
    reject(window.capacityBlks_-1, 2, kIOReturnBadArgument);
    reject(0, 2, kIOReturnBadArgument);
    desc.dir = kIODirectionOut;
    reject(0, 1, kIOReturnNotWritable);
}

int main() {
    assert(std::fread(source.data(), 1, source.size(), stdin) == source.size());
    assert(std::fgetc(stdin) == EOF && !std::ferror(stdin));
    IcelandWindowSpec spec{};
    std::strcpy(spec.name, "App");
    spec.offset_bytes = first * kUfsSectorBytes;
    spec.size_bytes = source.size();
    IcelandUfsWindow window;
    assert(window.configure(&spec) && window.blockBytes_ == 512);
    assert(window.capacityBlks_ == imageBytes/512 && !window.spec_.writable);
    std::vector<uint8_t> bounce(kMaxChunkBytes);
    window.bounce_ = bounce.data();
    controls(window);

    std::vector<uint8_t> out(imageBytes);
    const auto count = readRequest(window, out.data(), 0, window.capacityBlks_);
    std::vector<uint8_t> temp(512*512);
    for (auto n: {1, 7, 8, 9, 217, 223, 224, 225, 232, 511}) {
        for (int i=0; i<8; ++i) {
            readRequest(window, temp.data(), i, n);
            readRequest(window, temp.data(), window.capacityBlks_-n-i, n);
        }
    }
    for (unsigned fail: {1, 2, 3}) {
        std::fill(temp.begin(), temp.end(), 0xa5);
        readRequest(window, temp.data(), 3, 511, fail, 0);
        std::fill(temp.begin(), temp.end(), 0xa5);
        readRequest(window, temp.data(), 3, 511, 0, fail);
    }
    assert(accepted == 161 && rejected == 6 && failures == 6 && peak == 28);
    std::fprintf(stderr, "%u %u %u %u %u\n", count, peak, accepted, rejected, failures);
    assert(std::fwrite(out.data(), 1, out.size(), stdout) == out.size());
    return std::fflush(stdout) != 0;
}
