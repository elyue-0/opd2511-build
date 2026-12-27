// Input comes exclusively through stdin. The parser does not access a bus.
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "IcelandNvtProtocol.h"

static uint8_t data[0x3f000];

static uint32_t le32(const uint8_t *d)
{
    return d[0] | ((uint32_t)d[1] << 8) | ((uint32_t)d[2] << 16) | ((uint32_t)d[3] << 24);
}

int main(void)
{
    assert(fread(data, 1, sizeof data, stdin) == sizeof data && fgetc(stdin) == EOF);
    struct nvt_fw fw;
    assert(nvt_fw_parse_nt36536(&fw, data, 0x24f) == NVT_ERR_FW);
    assert(nvt_fw_parse_nt36536(&fw, data, sizeof data) == 0);
    assert(fw.count == 4 && fw.cascade_2nd_header == 1);
    const char *names[] = {"ILM", "DLM", "Hdr1", "Hdr2"};
    printf("[");
    for (unsigned i = 0; i != fw.count; ++i) {
        const struct nvt_fw_partition *p = &fw.part[i];
        assert(strcmp(p->name, names[i]) == 0);
        assert((uint64_t)p->bin_addr + p->size + 1 <= sizeof data);
        assert((uint64_t)p->sram_addr + p->size + 1 <= (1u << 23));
        for (unsigned j = 0; j < i; ++j) {
            const struct nvt_fw_partition *q = &fw.part[j];
            assert(p->sram_addr + p->size < q->sram_addr || q->sram_addr + q->size < p->sram_addr);
        }
        uint32_t expected = i < 2 ? le32(data + 24 + 4*i) : p->crc;
        // Header subimages include their trailing little-endian CRC. ILM and DLM
        // have separate CRC fields in the first header.
        uint32_t last = p->size;
        if (i >= 2) {
            assert(p->size == 255);
            assert(le32(data + p->bin_addr + 252) == expected);
            assert(nvt_crc32_words(data + p->bin_addr, p->size, sizeof data - p->bin_addr) == 0);
            last -= 4;
        }
        uint32_t actual = nvt_crc32_words(data + p->bin_addr, last, sizeof data - p->bin_addr);
        assert(actual == expected);
        printf("%s{\"name\":\"%s\",\"offset\":%u,\"bytes\":%u,\"stored\":\"%08x\",\"calculated\":\"%08x\"}",
               i ? "," : "", p->name, p->bin_addr, p->size + 1, expected, actual);
    }
    puts("]");
}
