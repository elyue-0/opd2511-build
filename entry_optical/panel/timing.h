#ifndef OPD2511_PANEL_TIMING_H
#define OPD2511_PANEL_TIMING_H

#include <stdint.h>

/* Copied diagnostic samples in ordinary RAM. These indices have no MMIO meaning.
 * Never cast a register bank to this layout. No refresh control is provided. */
enum opd2511_timing_word {
    OPD_DSI_ACTIVE_H,
    OPD_DSI_ACTIVE_V,
    OPD_DSI_TOTAL,
    OPD_DSI_SYNC_H,
    OPD_DSI_SYNC_V,
    OPD_INTF_HSYNC,
    OPD_INTF_VPERIOD,
    OPD_INTF_VPULSE,
    OPD_INTF_DISPLAY_V_START,
    OPD_INTF_DISPLAY_V_END,
    OPD_INTF_DISPLAY_H,
    OPD_INTF_FETCH_START,
    OPD_TIMING_WORDS
};

#ifdef __cplusplus
extern "C" {
#endif

/* Return the matching archived timing label or zero if either link is unknown.
 * The label is not a measurement of the clocks, frame rate or panel liveness. */
unsigned opd2511_nominal_hz(const uint32_t left[OPD_TIMING_WORDS],
                            const uint32_t right[OPD_TIMING_WORDS]);

#ifdef __cplusplus
}
#endif

#endif
