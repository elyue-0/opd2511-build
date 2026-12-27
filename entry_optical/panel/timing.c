#include "timing.h"

struct mode {
    uint16_t hz, hpw, hbp, hfp, vpw, vbp, vfp;
};

/* XN251 timing@0 and DFPS lists. The host test obtains an independent copy
 * from the sealed OPD2511 tree and compares against upstream arithmetic. */
static const struct mode modes[] = {
    {120, 32,  52,  50, 2, 272,   26},
    {144, 16,  20,  32, 2,  52,   26},
    { 90, 80, 160, 210, 2,  52,   26},
    { 60, 32,  52,  50, 2, 272, 2726},
    { 50, 80, 160, 210, 2,  52, 2010},
    { 48, 80, 160, 210, 2,  52, 2196},
    { 30, 32,  52,  50, 2, 272, 8126}
};

unsigned opd2511_nominal_hz(const uint32_t left[OPD_TIMING_WORDS],
                            const uint32_t right[OPD_TIMING_WORDS])
{
    if (!left || !right || left == right)
        return 0;
    for (unsigned i = 0; i < OPD_TIMING_WORDS; ++i)
        if (left[i] != right[i])
            return 0;

    const uint32_t hs = left[OPD_DSI_ACTIVE_H] & 65535u;
    const uint32_t he = left[OPD_DSI_ACTIVE_H] >> 16;
    const uint32_t vs = left[OPD_DSI_ACTIVE_V] & 65535u;
    const uint32_t ve = left[OPD_DSI_ACTIVE_V] >> 16;
    const uint32_t ht = (left[OPD_DSI_TOTAL] & 65535u) + 1u;
    const uint32_t vt = (left[OPD_DSI_TOTAL] >> 16) + 1u;
    const uint32_t hp = left[OPD_DSI_SYNC_H] >> 16;
    const uint32_t vp = left[OPD_DSI_SYNC_V] >> 16;
    /* Only accept the archived unscaled dimensions. A compressed or differently
     * packed active count needs its own board evidence and separate decoder. */
    if (he != hs + 1696u || ve != vs + 2400u || hp >= hs || vp >= vs ||
        he >= ht || ve >= vt || ht > 65535u || vt > 65535u ||
        ((left[OPD_DSI_SYNC_H] | left[OPD_DSI_SYNC_V]) & 65535u))
        return 0;
    /* The checks above also bound all products and differences below. */
    if (left[OPD_INTF_HSYNC] != ((ht << 16) | hp) ||
        left[OPD_INTF_VPERIOD] != ht * vt ||
        left[OPD_INTF_VPULSE] != ht * vp ||
        left[OPD_INTF_DISPLAY_V_START] != ht * vs ||
        left[OPD_INTF_DISPLAY_V_END] != ht * ve - 1u ||
        left[OPD_INTF_DISPLAY_H] != (((he - 1u) << 16) | hs) ||
        left[OPD_INTF_FETCH_START] != ht * (vt - 1u) + 1u)
        return 0;

    for (unsigned i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i) {
        const struct mode *m = &modes[i];
        if (hp == m->hpw && hs - hp == m->hbp && ht - he == m->hfp &&
            vp == m->vpw && vs - vp == m->vbp && vt - ve == m->vfp)
            return m->hz;
    }
    return 0;
}
