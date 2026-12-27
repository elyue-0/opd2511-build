/* A freestanding 96 x 96 optical record. Coordinates relative to the tile.
 * No memory access outside local variables. The caller owns all pixel I/O.
 * OPD_TILE_ID is a build label, not a credential or proof of origin. */
#ifndef OPD_TILE_H
#define OPD_TILE_H
#ifndef OPD_TILE_ID
#define OPD_TILE_ID 0x25110001U
#endif
_Static_assert(OPD_TILE_ID > 0 && OPD_TILE_ID <= 0xffffffffULL, "bad tile ID");

static inline unsigned int
OpdTilePixel(unsigned int x, unsigned int y, unsigned int stage,
             unsigned long long mpidr, unsigned int hz, unsigned long long map_hash,
             unsigned int daif)
{
    unsigned int i, j, pos, crc, bit;
    unsigned char data[24];

    if (x >= 96 || y >= 96 || (stage != 1 && stage != 2) ||
        map_hash == 0 || (daif & ~0x3c0U) != 0 ||
        (stage == 2 && (daif & 0xc0U) != 0xc0U) ||
        (mpidr >> 40) != 0 || hz < 1000000U || hz > 1000000000U)
        return 0;
    x /= 6;
    y /= 6;
    if (x == 0 || y == 0 || x == 15 || y == 15) {
        if (x == 0 && y == 0)
            return 0x0080ffU;
        return stage == 1 ? 0x00ff40U : 0xff4000U;
    }
    pos = (y - 1) * 14 + (x - 1);
    if (pos >= 192) {
        bit = ((stage == 1 ? 0x9U : 0x6U) >> (195 - pos)) & 1U;
    } else {
        data[0] = (unsigned char)(0xc0U | ((stage-1U) << 4) | (daif >> 6));
        for (i = 0; i < 5; ++i)
            data[1+i] = (unsigned char)(mpidr >> (8*i));
        for (i = 0; i < 4; ++i) {
            data[6+i] = (unsigned char)(hz >> (8*i));
            data[18+i] = (unsigned char)(OPD_TILE_ID >> (8*i));
        }
        for (i = 0; i < 8; ++i)
            data[10+i] = (unsigned char)(map_hash >> (8*i));
        if (pos >= 176) {
            crc = 0xffffU;
            for (i = 0; i < 22; ++i) {
                crc ^= ((unsigned int)data[i]) << 8;
                for (j = 0; j < 8; ++j)
                    crc = ((crc << 1) ^ ((crc & 0x8000U) ? 0x1021U : 0U)) & 0xffffU;
            }
            data[22] = (unsigned char)(crc >> 8);
            data[23] = (unsigned char)crc;
        }
        bit = ((unsigned int)data[pos / 8] >> (7 - (pos % 8))) & 1U;
    }
    /* Alternation keeps large zero fields visible in either orientation. */
    return (bit ^ ((x + y) & 1U)) ? 0xffffffU : 0x000000U;
}
#endif
