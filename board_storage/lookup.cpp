// User-space only. No UFS or platform routines. Feed the original read-only
// scanner selected fields from the primary GPT metadata for its two reads.
// The temporary views lack GUIDs, checksums and a complete header. They are
// not media images and are never read from or written to any file.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>

static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__);
constexpr unsigned OPD_SECTOR_SIZE = 4096;
alignas(8) static uint8_t opd_hdr_staging[OPD_SECTOR_SIZE];
struct Part {
    unsigned index;
    unsigned long long begin, end;
    char label[36];
};
static Part parts[32];
static unsigned count, fail_at, reads;
static unsigned long long first_usable, last_usable;

template<class T>
static void field(size_t pos, T value) {
    assert(pos + sizeof(T) <= sizeof(opd_hdr_staging));
    std::memcpy(opd_hdr_staging + pos, &value, sizeof(T));
}

static int opd_ufs_read10(uint64_t lba, uint32_t sectors, void *dest) {
    assert(sectors == 1 && dest == opd_hdr_staging && lba == ++reads && lba <= 2);
    if (reads == fail_at) return -1;
    std::memset(dest, 0, sizeof(opd_hdr_staging));
    if (lba == 1) {
        std::memcpy(dest, "EFI PART", 8);
        field(40, first_usable);
        field(48, last_usable);
        field<uint64_t>(72, 2);
        field<uint32_t>(80, 32);
        field<uint32_t>(84, 128);
    } else {
        for (unsigned i = 0; i < count; ++i) {
            const auto &part = parts[i];
            size_t base = (part.index - 1u) * 128;
            field(base + 32, part.begin);
            field(base + 40, part.end);
            for (size_t j = 0; part.label[j]; ++j)
                field<uint16_t>(base + 56 + 2 * j, part.label[j]);
        }
    }
    return 0;
}

// From the two pinned upstream patches. Only opd_utf16_eq and
// opd_scan_lun0_gpt_locked are extracted. There is no write implementation.
#include "scanner.inc"

int main() {
    assert(std::scanf("%llu %llu %u", &first_usable, &last_usable, &count) == 3);
    assert(count && count <= 32);
    for (unsigned i = 0; i < count; ++i) {
        auto &p = parts[i];
        assert(std::scanf("%u %llu %llu %35s", &p.index, &p.begin, &p.end, p.label) == 4);
        assert(p.index >= 1 && p.index <= 32 && p.begin >= first_usable && p.end <= last_usable);
    }
    auto lookup = [](const char *name, unsigned fail) {
        fail_at = fail;
        reads = 0;
        uint64_t begin = 0, end = 0, lo = 0, hi = 0;
        bool ok = opd_scan_lun0_gpt_locked(name, &begin, &end, &lo, &hi);
        assert(reads == (fail ? fail : 2));
        if (ok) {
            assert(first_usable == lo && last_usable == hi);
            unsigned matches = 0;
            for (unsigned i = 0; i < count; ++i) {
                const auto &p = parts[i];
                if (!std::strcmp(p.label, name) && p.begin == begin && p.end == end) ++matches;
            }
            assert(matches == 1);
        }
        return ok;
    };
    for (unsigned i = 0; i < count; ++i) assert(lookup(parts[i].label, 0));
    assert(lookup("rawdump", 0) && lookup("userdata", 0));
    assert(!lookup("unixnu", 0) && !lookup("user", 0));
    assert(!lookup("rawdump", 1) && !lookup("rawdump", 2));
    std::printf("%u present, unixnu absent, prefix and two read failures rejected\n", count);
}
