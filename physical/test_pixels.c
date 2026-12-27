// Host only. Frame.Base and Region.Address are integers, never host pointers.
// The one call to the unmodified RawMatches uses an explicitly rebased copy.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <Protocol/GraphicsOutput.h>
#include "Policy.c"
#include "Visual.h"
#include "pixel_core.inc"

_Static_assert(B25_N == 96 && B25_PIXELS == 9216 && sizeof(UINT32) == 4, "store budget");
_Static_assert(OPD_TILE_ID == EXPECT_ID, "unexpected staged label");

static B22_CONTEXT *c;
static UINT32 *buffer, *origin;
static UINT32 expected[2][B25_PIXELS];
static UINTN reads, writes, drop, corrupt, stale;
static UINT64 tile;
static const UINT32 guard = 0xa5a5a5a5U;

static UINT32 tag(UINTN i) { return (UINT32)((i * 19 + 73) & 255) << 24; }

static UINT32 *at(UINTN i) {
    assert(i < B25_PIXELS);
    return origin + (i / 96) * c->Frame.Stride + (i % 96);
}

static UINTN index_of(VOID *ctx, UINT64 address) {
    assert(ctx == c && address >= tile && !(address & 3));
    UINT64 offset = (address - tile) / 4;
    UINTN row = offset / c->Frame.Stride, col = offset % c->Frame.Stride;
    assert(row < 96 && col < 96 && address <= c->Frame.Base + c->Frame.Bytes - 4);
    return row * 96 + col;
}

static UINT32 read_mock(VOID *ctx, UINT64 address) {
    UINTN i = index_of(ctx, address);
    assert(reads < B25_PIXELS * 3);
    if (reads < B25_PIXELS) {
        assert(!writes && i == reads);
    } else {
        UINTN n = reads - B25_PIXELS;
        assert(i == n / 2 && writes == i + n % 2);
        if (!(n % 2) && i + 1 == stale) *at(i) ^= 1; // preflight already passed
    }
    reads++;
    return *at(i);
}

static VOID write_mock(VOID *ctx, UINT64 address, UINT32 word) {
    UINTN i = index_of(ctx, address);
    assert(writes < B25_PIXELS && writes == i && reads == B25_PIXELS + 2*i + 1);
    assert(word == (tag(i) | expected[1][i]));
    writes++;
    if (writes != drop) *at(i) = word ^ (writes == corrupt ? 0x01000000U : 0);
}

static void reset(void) {
    reads = writes = drop = corrupt = stale = 0;
    for (UINTN i = 0; i < B25_PIXELS; i++) *at(i) = tag(i) | expected[0][i];
}

static void rewrite(BOOLEAN success, UINTN count) {
    UINTN n = MAX_UINT64;
    assert(B27Rewrite(&c->Frame, &c->Region, read_mock, write_mock, c, &n) == success);
    assert(n == count && n == writes && n <= 9216);
}

static BOOLEAN raw(EFI_GRAPHICS_OUTPUT_BLT_PIXEL *pixels) {
    // Direct loads in RawMatches see only process-owned, aligned host storage.
    B22_CONTEXT local = *c;
    local.Region.Address = (UINTN)origin;
    UINT64 hash;
    return RawMatches(&local, pixels, &hash);
}

static void reject(B22_FRAME frame, B25_REGION region) {
    UINTN n = MAX_UINT64;
    assert(!B27Rewrite(&frame, &region, read_mock, write_mock, c, &n));
    assert(!n && !writes && !reads);
}

static void boundaries(void) {
    reset();
    B22_FRAME f = c->Frame;
    B25_REGION r = c->Region;
    r.X++; reject(f, r);
    r = c->Region; r.Y--; reject(f, r);
    r = c->Region; r.Address += 4; reject(f, r);
    r = c->Region; r.Address = f.Tile; reject(f, r);
    r = c->Region;
    f.Bytes = f.Height*f.Stride*4 - 4; reject(f, r);
    f = c->Frame; f.Base = MAX_UINT64 - f.Bytes + 1; reject(f, r);
    f = c->Frame; f.Base++; r.Address++; reject(f, r);
    r = c->Region;
    f = c->Frame; f.Bytes--; reject(f, r);
    f = c->Frame; f.Stride = f.Width - 1; reject(f, r);
    f = c->Frame; f.Format = 2; reject(f, r);
    f = c->Frame; f.Height = 95; reject(f, r);
    f = c->Frame; f.Width = 95; reject(f, r);
    assert(!B27Rewrite(&c->Frame, &r, read_mock, write_mock, c, NULL));
    assert(!reads && !writes);
}

static void failures(void) {
    reset();
    *at(9215) ^= 1;
    assert(!raw(c->Pattern));
    rewrite(FALSE, 0);
    assert(reads == 9216);
    reset();
    WIT(c)->FirstHash ^= 1;
    rewrite(FALSE, 0);
    WIT(c)->FirstHash ^= 1;
    reset();
    stale = 4609;
    rewrite(FALSE, 4608);
    assert(reads == 9216 + 2*4608 + 1);
    reset();
    drop = 7; // first non-origin border pixel changes color
    rewrite(FALSE, 7);
    assert(reads == 9216 + 14 && *at(6) == (expected[0][6] | tag(6)));
    reset();
    corrupt = 9216; // reserved byte alone must fail immediate readback
    rewrite(FALSE, 9216);
    assert(reads == 3*9216);
    reset();
    drop = 1; // the locator retains its color: readback alone cannot see this loss
    assert(expected[0][0] == expected[1][0]);
    rewrite(TRUE, 9216);
}

int main(void) {
    UINT64 fields[6];
    assert(fread(fields, sizeof(fields), 1, stdin) == 1);
    assert(fread(expected, sizeof(expected), 1, stdin) == 1 && fgetc(stdin) == EOF);
    c = aligned_alloc(4096, B25_BYTES);
    assert(c);
    memset(c, 0, B25_BYTES);
    c->Allocation = (UINTN)c;
    WIT(c)->Mpidr = fields[0]; WIT(c)->Hz = fields[1];
    WIT(c)->FirstHash = fields[2]; WIT(c)->FinalHash = fields[3];
#if HAS_DAIF
    assert(PanelLabel[0] == 0x4d44504fU && PanelLabel[1] == OPD_TILE_ID && PanelLabel[2] == ~OPD_TILE_ID);
    WIT(c)->PreDaif = fields[4]; WIT(c)->PostDaif = fields[5];
    for (UINTN mask = 0; mask < 16; mask++) {
        assert(OpdTilePixel(6, 0, 1, fields[0], fields[1], fields[2], mask << 6) == 0x00ff40U);
        assert(OpdTilePixel(6, 0, 2, fields[0], fields[1], fields[3], mask << 6)
               == ((mask & 3) == 3 ? 0xff4000U : 0));
    }
    assert(!OpdTilePixel(6, 0, 1, fields[0], fields[1], fields[2], 0x301));
#endif
    c->Map.Count = c->Map.Version = 1; c->Map.Stride = 48;
#if B22_BOARD
    c->Frame = (B22_FRAME){0xfc800000,0x1f0e000,3392,2400,3392,1,0x1000,0xfe6dc4c0};
    c->Map.Rows[0] = (OPD_ROW){0,0xfc800000,0,0x2b00,0x100f};
    const UINTN x = 1648, y = 1152;
#else
    c->Frame = (B22_FRAME){QEMU_BASE,0x300000,800,600,800,1,0,
                           QEMU_BASE + ((600-16)*800 + 800-16)*4};
    c->Map.Rows[0] = (OPD_ROW){0,QEMU_BASE,0,768,0};
    const UINTN x = 352, y = 252;
#endif
    assert(B22FrameOk(&c->Map, &c->Frame, B22_BOARD));
    assert(B25Region(&c->Frame, &c->Region));
    tile = c->Frame.Base + (y*c->Frame.Stride + x)*4;
    assert(c->Region.X == x && c->Region.Y == y && c->Region.Address == tile);
    const UINTN words = c->Frame.Bytes / 4;
    buffer = malloc((words + 2) * 4);
    assert(buffer);
    for (UINTN i = 0; i < words + 2; i++) buffer[i] = guard;
    origin = buffer + 1 + (tile - c->Frame.Base) / 4;
    assert(Pattern(c));
    UINTN changed = 0;
    for (UINTN i = 0; i < B25_PIXELS; i++) {
        UINT32 rgb = expected[1][i];
        c->Check[i] = (EFI_GRAPHICS_OUTPUT_BLT_PIXEL){(UINT8)rgb,(UINT8)(rgb>>8),(UINT8)(rgb>>16),0};
        changed += rgb != expected[0][i];
    }
    assert(changed && changed < B25_PIXELS);
    boundaries();
    failures();
    reset();
    assert(raw(c->Pattern));
    rewrite(TRUE, 9216);
    assert(reads == 27648 && raw(c->Check));
    for (UINTN i = 0; i < B25_PIXELS; i++) assert(*at(i) == (expected[1][i] | tag(i)));
    *at(0) ^= 1; // later RGB drift is visible to the final full-tile check
    assert(!raw(c->Check));
    for (UINTN i = 0; i < B25_PIXELS; i++) *at(i) = guard;
    for (UINTN i = 0; i < words + 2; i++) assert(buffer[i] == guard);
    printf("HOST_ONLY %llux%llu format=1 origin=%zu,%zu attempts=%zu reads=%zu changed=%zu\n",
           (unsigned long long)c->Frame.Width, (unsigned long long)c->Frame.Height,
           x, y, writes, reads, changed);
    free(buffer);
    free(c);
}
