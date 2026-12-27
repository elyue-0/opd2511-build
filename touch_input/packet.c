#include "packet.h"

_Static_assert(NVT_COORD_BUF_LEN == 65u && NVT_MAX_FINGERS == 10u, "NT36536 reader contract");

int opd2511_inspect_packet(int read_status, const uint8_t *raw, size_t len,
                         const struct nvt_finger *decoded, unsigned count,
                         struct opd2511_packet_notes *out)
{
    if (read_status || !raw || len != NVT_COORD_BUF_LEN || count > NVT_MAX_FINGERS ||
        (count && !decoded) || !out)
        return 0;
    unsigned seen = 0, consumed = 0;
    struct opd2511_packet_notes n = {0};
    for (unsigned i = 0; i < NVT_MAX_FINGERS; ++i) {
        const uint8_t *p = raw + 6u*i;
        unsigned id = p[0] >> 3, state = p[0] & 7u;
        if (!(p[0] | p[1] | p[2] | p[3] | p[4] | p[5])) {
            n.all_zero_slots |= 1u << i;
            continue;
        }
        if (!id || id > NVT_MAX_FINGERS) {
            n.other_slots |= 1u << i;
            continue;
        }
        unsigned mask = 1u << (id-1u);
        n.repeated_ids |= seen & mask;
        seen |= mask;
        if (state == 1 || state == 2) {
            unsigned x = (p[1] << 8) | p[2], y = (p[3] << 8) | p[4];
            if (consumed >= count)
                return 0;
            const struct nvt_finger *f = &decoded[consumed++];
            if (f->active != 1 || f->id != id || f->x != x || f->y != y ||
                f->area != p[5] || f->pressure != p[5])
                return 0;
            n.active_ids |= mask;
            if (x >= 24000 || y >= 33920)
                n.bad_active_xy |= mask;
        } else if (state == 3) {
            n.up_ids |= mask;
        } else if (state == 5) {
            n.palm_ids |= mask;
        } else if (state == 6) {
            n.hover_ids |= mask;
        } else {
            n.other_slots |= 1u << i;
        }
    }
    if (consumed != count)
        return 0;
    *out = n;
    return 1;
}
