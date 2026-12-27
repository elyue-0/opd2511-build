// Historical WSL replay. Framebuffer addresses are numeric metadata only.
#include <stdio.h>
#include <inttypes.h>
#include "Visual.h"

_Static_assert(sizeof(B22_FRAME) == 64 && sizeof(OPD_ROW) == 40 &&
               offsetof(OPD_ROW, Physical) == 8, "host record layout");

int main(void) {
    B22_FRAME frame;
    B25_REGION region;
    B22_MAP map = {0};
    uint64_t meta[4];
    if (fread(&frame, sizeof(frame), 1, stdin) != 1 ||
        fread(meta, sizeof(meta), 1, stdin) != 1 ||
        meta[0] > OPD_MAX_ROWS || meta[2] != 1) return 2;
    map.Count = meta[0];
    map.Stride = meta[1];
    map.Version = meta[2];
    if (fread(map.Rows, sizeof(OPD_ROW), map.Count, stdin) != map.Count || fgetc(stdin) != EOF)
        return 2;
    if (OpdMapHash(map.Rows, map.Count) != meta[3] || !B22FrameOk(&map, &frame, TRUE) ||
        !B25Region(&frame, &region)) return 3;
    printf("%" PRIu64 " %" PRIu64 " %" PRIu64 " %u\n", region.X, region.Y, region.Address, B25_N);
    return 0;
}
