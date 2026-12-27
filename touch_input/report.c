#include "report.h"

_Static_assert(NVT_MAX_FINGERS == 10u, "contact set");
_Static_assert(OPD_REPORT3_SIZE == 2u + 6u * NVT_MAX_FINGERS, "Report 3 geometry");

static uint16_t logical(uint16_t raw, unsigned extent)
{
    /* One rounding step straight from ten counts per pixel. */
    return (uint16_t)(((uint32_t)raw * OPD_REPORT3_MAX + (extent - 1u)/2u) / (extent - 1u));
}

static unsigned mark(unsigned *mask, unsigned id)
{
    if (!id || id > NVT_MAX_FINGERS || (*mask & (1u << id)))
        return 0;
    *mask |= 1u << id;
    return 1;
}

static void emit(struct opd2511_report_plan *out, unsigned slot, uint8_t flags,
                 uint8_t id, struct opd2511_xy p)
{
    uint8_t *dst = out->bytes + 1u + 6u * slot;
    dst[0] = flags;
    dst[1] = id;
    dst[2] = (uint8_t)p.x;
    dst[3] = (uint8_t)(p.x >> 8);
    dst[4] = (uint8_t)p.y;
    dst[5] = (uint8_t)(p.y >> 8);
}

enum opd2511_report_status opd2511_report3(
    const struct opd2511_report_state *previous, const struct opd2511_frame *mapped,
    struct opd2511_report_plan *out)
{
    if (!previous || !mapped || !out ||
        previous->count > NVT_MAX_FINGERS || mapped->count > NVT_MAX_FINGERS ||
        !pat_valid(previous->degrees) || !pat_valid(mapped->degrees) ||
        (previous->count && previous->degrees != mapped->degrees))
        return OPD_REPORT_INVALID;
    unsigned portrait = mapped->degrees % 180u != 0;
    unsigned width = portrait ? 24000u : 33920u, height = portrait ? 33920u : 24000u;
    if (mapped->extent10.x != width || mapped->extent10.y != height)
        return OPD_REPORT_INVALID;
    unsigned old_ids = 0, new_ids = 0;
    for (unsigned i = 0; i < previous->count; ++i)
        if (!mark(&old_ids, previous->id[i]) || previous->logical[i].x > OPD_REPORT3_MAX ||
            previous->logical[i].y > OPD_REPORT3_MAX)
            return OPD_REPORT_INVALID;
    for (unsigned i = 0; i < mapped->count; ++i)
        if (!mark(&new_ids, mapped->id[i]) || mapped->point10[i].x >= width ||
            mapped->point10[i].y >= height)
            return OPD_REPORT_INVALID;
    if (!(old_ids | new_ids))
        return OPD_REPORT_IDLE;

    /* At most one output record for every element in the union of the two
     * ID sets. Both sets are subsets of 1..10, including on a full swap. */
    for (unsigned i = 0; i < OPD_REPORT3_SIZE; ++i)
        out->bytes[i] = 0;
    out->bytes[0] = 3;
    unsigned slots = 0;
    for (unsigned i = 0; i < previous->count; ++i)
        if (!(new_ids & (1u << previous->id[i])))
            emit(out, slots++, 2, previous->id[i], previous->logical[i]);

    struct opd2511_report_state *next = &out->after_delivery;
    next->degrees = mapped->degrees;
    unsigned active = 0;
    for (unsigned pass = 0; pass < 2; ++pass) {
        for (unsigned i = 0; i < mapped->count; ++i) {
            uint8_t id = mapped->id[i];
            unsigned retained = (old_ids >> id) & 1u;
            if (retained == pass)
                continue;
            const struct opd2511_xy point = {
                logical(mapped->point10[i].x, width),
                logical(mapped->point10[i].y, height)
            };
            emit(out, slots++, 3, id, point);
            next->id[active] = id;
            next->logical[active++] = point;
        }
    }
    next->count = active;
    for (unsigned i = active; i < NVT_MAX_FINGERS; ++i) {
        next->id[i] = 0;
        next->logical[i].x = next->logical[i].y = 0;
    }
    out->bytes[OPD_REPORT3_SIZE - 1u] = (uint8_t)slots;
    return OPD_REPORT_READY;
}
