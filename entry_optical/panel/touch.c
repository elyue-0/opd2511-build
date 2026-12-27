#include "touch.h"

enum { RAW_X = 24000, RAW_Y = 33920, SUBPIXELS = 10 };
_Static_assert(NVT_MAX_FINGERS == 10u, "Unexpected contact ABI");

const struct opd2511_xy opd2511_targets[OPD_ANCHORS] = {
    {339, 240}, {3052, 240}, {3052, 2159}, {339, 2159}, {1696, 1200}
};

static unsigned delta(unsigned a, unsigned b)
{
    return a > b ? a - b : b - a;
}

static struct opd2511_xy landscape(unsigned rx, unsigned ry, unsigned mx, unsigned my)
{
    const struct opd2511_xy point = {
        (uint16_t)(mx ? RAW_Y - 1u - ry : ry),
        (uint16_t)(my ? RAW_X - 1u - rx : rx)
    };
    return point;
}

int opd2511_calibrate(struct opd2511_touch *state, const struct opd2511_xy raw[OPD_ANCHORS],
                      unsigned tolerance_px, unsigned observed_degrees)
{
    if (!state || state->held)
        return 0;
    state->calibrated = 0;
    if (!raw || tolerance_px > 120 || !pat_valid(observed_degrees))
        return 0;
    unsigned matches = 0;
    for (unsigned mask = 0; mask != 4; ++mask) {
        unsigned i = 0;
        for (; i != OPD_ANCHORS; ++i) {
            if (raw[i].x >= RAW_X || raw[i].y >= RAW_Y)
                return 0;
            const struct opd2511_xy p = landscape(raw[i].x, raw[i].y, mask & 1u, mask >> 1);
            if (delta(p.x / SUBPIXELS, opd2511_targets[i].x) > tolerance_px ||
                delta(p.y / SUBPIXELS, opd2511_targets[i].y) > tolerance_px)
                break;
        }
        if (i == OPD_ANCHORS) {
            state->mirror_x = (uint8_t)(mask & 1u);
            state->mirror_y = (uint8_t)(mask >> 1);
            ++matches;
        }
    }
    if (matches != 1)
        return 0;
    pat_init(&state->rotation);
    if (!pat_request(&state->rotation, observed_degrees))
        return 0;
    (void)pat_latch(&state->rotation, 1);
    state->calibrated = 1;
    return 1;
}

int opd2511_observe_rotation(struct opd2511_touch *state, unsigned degrees)
{
    return state && state->calibrated && pat_request(&state->rotation, degrees);
}

int opd2511_map_contacts(struct opd2511_touch *state, int read_status,
                         const struct nvt_finger *contacts, unsigned count, struct opd2511_frame *out)
{
    if (!state || !state->calibrated || read_status || !out ||
        count > NVT_MAX_FINGERS || (count && !contacts))
        return 0;
    unsigned seen = 0;
    for (unsigned i = 0; i < count; ++i) {
        const struct nvt_finger *c = &contacts[i];
        if (c->active != 1 || c->id == 0 || c->id > NVT_MAX_FINGERS ||
            c->x >= RAW_X || c->y >= RAW_Y || (seen & (1u << c->id)))
            return 0;
        seen |= 1u << c->id;
    }

    /* Latch at the first contact after a complete lift. Adding a second
     * finger does not change the mapping of the held finger. */
    const unsigned degrees = pat_latch(&state->rotation, count && !state->held);
    state->held = count != 0;
    out->degrees = degrees;
    out->extent10.x = degrees % 180 == 0 ? RAW_Y : RAW_X;
    out->extent10.y = degrees % 180 == 0 ? RAW_X : RAW_Y;
    for (unsigned i = 0; i < count; ++i) {
        const struct nvt_finger *c = &contacts[i];
        const struct opd2511_xy p = landscape(c->x, c->y, state->mirror_x, state->mirror_y);
        const PatPoint point = pat_rotate(degrees, p.x, p.y, RAW_Y, RAW_X);
        out->point10[i].x = (uint16_t)point.x;
        out->point10[i].y = (uint16_t)point.y;
        out->id[i] = c->id;
    }
    for (unsigned i = count; i < NVT_MAX_FINGERS; ++i) {
        out->point10[i].x = 0;
        out->point10[i].y = 0;
        out->id[i] = 0;
    }
    out->count = count;
    return 1;
}
