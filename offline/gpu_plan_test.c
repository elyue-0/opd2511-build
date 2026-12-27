// Feed the validated input to the planner only. No firmware execution or MMIO.
#include <assert.h>
#include <stdio.h>
#include "IcelandGmu.h"
#include "sizes.h"

static unsigned char gmu[GMU_LENGTH];

int main(void)
{
    assert(fread(gmu, 1, sizeof gmu, stdin) == sizeof gmu && fgetc(stdin) == EOF);
    const struct igm_config config = {
        .icache = { .bytes = ICACHE_BYTES, .iova = ICACHE_IOVA },
        .dummy = { .bytes = DUMMY_BYTES, .iova = DUMMY_IOVA },
    };
    struct igm_block blocks[IGM_MAX_BLOCKS];
    unsigned count = 0, small = 0;
    assert(igm_plan(gmu, sizeof gmu - 1, &config, blocks, IGM_MAX_BLOCKS, &count, &small) != 0);
    assert(igm_plan(gmu, sizeof gmu, &config, blocks, 3, &count, &small) != 0);
    assert(igm_plan(gmu, sizeof gmu, &config, blocks, IGM_MAX_BLOCKS, &count, &small) == 0);
    assert(count == 4 && small == 2);
    const char *names[] = { "invalid", "itcm", "dtcm", "icache", "dummy" };
    printf("{\"small_records_skipped\":%u,\"blocks\":[", small);
    for (unsigned i = 0; i < count; ++i) {
        const struct igm_block *p = &blocks[i];
        assert(p->dest >= 1 && p->dest <= 4 && p->bytes > 0);
        assert((uint64_t)p->payload_offset + p->bytes <= sizeof gmu);
        for (unsigned j = 0; j < i; ++j) {
            const struct igm_block *q = &blocks[j];
            assert((uint64_t)p->address + p->bytes <= q->address || (uint64_t)q->address + q->bytes <= p->address);
        }
        printf("%s{\"destination\":\"%s\",\"bytes\":%u}", i ? "," : "", names[p->dest], p->bytes);
    }
    puts("]}");
}
