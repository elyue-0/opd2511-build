// Host-only ABI for the pinned XNU CHRP primitives. No IOKit objects or kernel image.
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
extern "C" int read_bank(unsigned char *);
using IOReturn = int32_t;
using IOByteCount = uint64_t;
constexpr IOReturn kIOReturnSuccess = 0, kIOReturnError = static_cast<int32_t>(0xe00002bc);
#define require(test, label) do { if (!(test)) goto label; } while (0)
#define DEBUG_INFO(...) fprintf(stderr, __VA_ARGS__)
class IONVRAMV3Handler {
public:
    static bool isValidImage(const uint8_t *, IOByteCount);
};
#include "format.inc"

int main() {
    static_assert(sizeof(chrp_nvram_header_t) == 16 && sizeof(apple_nvram_header_t) == 32);
    constexpr uint32_t _bankSize = 8192;
    alignas(8) uint8_t _nvramImage[_bankSize];
    int rc = read_bank(_nvramImage);
    if (rc) return rc;
    if (IONVRAMV3Handler::isValidImage(_nvramImage, _bankSize)) return 4;
    uint32_t gen = UINT32_MAX;
    auto version = validateNVRAMVersion(_nvramImage, _bankSize, &gen);
    if (version != kNVRAMVersion1 || gen != 0) return 5;
    if (nvram_get_adler(_nvramImage, version) !=
        adler32_with_version(_nvramImage, _bankSize, version)) return 6;

    uint32_t _commonPartitionOffset = UINT32_MAX, _commonPartitionSize = 0;
    uint32_t _systemPartitionOffset = UINT32_MAX, _systemPartitionSize = 0;
    uint32_t currentOffset = 0, currentLength, partitionOffset, partitionLength;
    // Original partition walk from IONVRAMCHRPHandler::unserializeImage.
    #include "walk.inc"
    if (currentOffset != _bankSize || _commonPartitionOffset != 48 || _commonPartitionSize != 2048 ||
        _systemPartitionOffset != UINT32_MAX || _systemPartitionSize != 0) return 7;
    // The cold common region should contain no records. Never import variable values.
    for (uint32_t i = 0; i < _commonPartitionSize; ++i)
        if (_nvramImage[_commonPartitionOffset + i] != 0) return 8;
    printf("SecureDT CHRP-v1 generation=%u common=%u+%u\n", gen, _commonPartitionOffset, _commonPartitionSize);
}
