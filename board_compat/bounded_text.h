// Host RAM only. The observed physical address is metadata and never a pointer.
// Paste one 8x16 XNU character into the historical 96x96 diagnostic viewport.
// Refuse other panels, cropped allocations, padded rows and shifted rectangles.
#ifndef OPD_BOUND_TEXT_H
#define OPD_BOUND_TEXT_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "Visual.h"

enum { CELL_W = 8, CELL_H = 16, GLYPH_PIXELS = CELL_W * CELL_H };

static inline bool
opd_preview_cell(uint8_t *host, size_t bytes, const B22_FRAME *frame, const B25_REGION *region,
                 size_t col, size_t line, const uint32_t glyph[GLYPH_PIXELS])
{
    B25_REGION known;
    if (!host || !frame || !region || !glyph || frame->Format != 1 ||
        frame->Width != 3392 || frame->Height != 2400 || frame->Stride != frame->Width ||
        frame->Bytes != frame->Stride * frame->Height * 4 || bytes != frame->Bytes ||
        !B25Region(frame,&known) || region->X != known.X || region->Y != known.Y ||
        region->Address != known.Address || (frame->Base & 3) != 0 ||
        col >= B25_N / CELL_W || line >= B25_N / CELL_H) {
        return false;
    }
    for (size_t y=0; y<CELL_H; ++y) {
        size_t offset = 4 * ((known.Y + line * CELL_H + y) * frame->Stride + known.X + col * CELL_W);
        for (size_t x=0; x<CELL_W; ++x) {
            const uint32_t rgb = glyph[y * CELL_W + x];
            host[offset + 4*x]     = (uint8_t)rgb;
            host[offset + 4*x + 1] = (uint8_t)(rgb >> 8);
            host[offset + 4*x + 2] = (uint8_t)(rgb >> 16);
        }
    }
    return true;
}
#endif
