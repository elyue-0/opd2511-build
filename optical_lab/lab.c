/* Synthetic LAB1. Fixed artificial identities, clock and words. No device interface. */
#include "lab.h"

_Static_assert(LAB_SIDE * LAB_CELL == 96, "footprint");

static uint16_t check16(const uint8_t *p, unsigned n)
{
    uint16_t v = 0xffff;
    for (unsigned i = 0; i < n; ++i) {
        v ^= (uint16_t)p[i] << 8;
        for (unsigned j = 0; j < 8; ++j)
            v = (uint16_t)((v << 1) ^ ((v & 0x8000u) ? 0x1021u : 0u));
    }
    return v;
}

static uint32_t check32(const uint8_t *p, unsigned n)
{
    uint32_t v = UINT32_MAX;
    for (unsigned i = 0; i < n; ++i) {
        v ^= p[i];
        for (unsigned j = 0; j < 8; ++j)
            v = (v >> 1) ^ ((v & 1u) ? 0xedb88320u : 0u);
    }
    return ~v;
}

static void put(uint8_t *dst, uint64_t value, unsigned n)
{
    for (unsigned i = 0; i < n; ++i)
        dst[n-1u-i] = (uint8_t)(value >> (i*8u));
}

static uint32_t record(uint8_t *raw, uint32_t run, unsigned end, uint32_t prior)
{
    put(raw, end ? 0xf253594eu : 0xf153594eu, 4); /* artificial labels ending in SYN */
    put(raw+4, run, 4);
    put(raw+8, 0x123456789aULL, 5);                /* artificial CPU */
    put(raw+13, 12345678u, 4);                    /* artificial clock */
    put(raw+17, end ? 0x2468ace000ULL : 0xfedcba9876543210ULL, 8);
    raw[25] = end ? 0xffu : 0x7fu;                /* two diagnostic nibbles */
    raw[26] = end ? 0x83u : 0x02u;                /* STOP intent + stage */
    put(raw+27, prior, 4);
    const uint32_t checksum = check32(raw, 31);
    put(raw+31, checksum, 4);
    return checksum;
}

static void rail(struct lab_tile *t, unsigned side, uint8_t header,
                 uint8_t pair, uint32_t fragment)
{
    uint8_t protected_bytes[7];
    protected_bytes[0] = (uint8_t)(0xa1u + side);
    protected_bytes[1] = header;
    protected_bytes[2] = pair;
    put(protected_bytes+3, fragment, 4);
    const uint64_t lane = ((uint64_t)header << 52) | ((uint64_t)pair << 44) |
                          ((uint64_t)fragment << 16) | check16(protected_bytes, 7);
    for (unsigned i = 0; i < 60; ++i) {
        unsigned row = 1 + i/6, col = 6*side + i%6;
        t->bit[row][col] = (uint8_t)(((lane >> (59u-i)) ^ row ^ col) & 1u);
    }
}

int lab_fixture(uint32_t simulated_run, unsigned ordinal, struct lab_tile *tile)
{
    if (!simulated_run || ordinal >= LAB_TILES || !tile)
        return 0;
    uint8_t wire[35], packet[8];
    const uint32_t prior = record(wire, simulated_run, 0, 0);
    const unsigned end = ordinal / 5, slot = ordinal % 5;
    if (end)
        (void)record(wire, simulated_run, 1, prior);
    const unsigned stop = ordinal == LAB_TILES-1;
    const uint8_t header = (uint8_t)(0xa0u | (end << 4) | (stop << 3) | slot);
    packet[0] = header;
    uint64_t payload = 0;
    for (unsigned i = 0; i < 7; ++i) {
        packet[i+1] = wire[slot*7+i];
        payload = (payload << 8) | packet[i+1];
    }
    /* Include all four run bytes even in fragments before the run field is complete. */
    uint32_t folded = simulated_run ^ (simulated_run >> 16);
    folded ^= folded >> 8;
    const uint8_t pair = (uint8_t)(check16(packet, 8) ^ folded);
    rail(tile, 0, header, pair, (uint32_t)(payload >> 28));
    rail(tile, 1, header, pair, (uint32_t)payload & 0x0fffffffu);

    /* Local photometric anchors are independent of payload and STOP. The
     * middle four cells of the top row change 0110 -> 1001 at the end. */
    const unsigned top = stop ? 0xc93u : 0xc63u;
    const unsigned bottom = 0xe0eu;
    for (unsigned x = 0; x < LAB_SIDE; ++x) {
        tile->bit[0][x] = (uint8_t)((top >> (11u-x)) & 1u);
        tile->bit[11][x] = (uint8_t)((bottom >> (11u-x)) & 1u);
    }
    return 1;
}
