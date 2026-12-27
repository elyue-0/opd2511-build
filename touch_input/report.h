#ifndef OPD2511_TOUCH_INPUT_REPORT_H
#define OPD2511_TOUCH_INPUT_REPORT_H

#include "../entry_optical/panel/touch.h"

#ifdef __cplusplus
extern "C" {
#endif

enum { OPD_REPORT3_SIZE = 62, OPD_REPORT3_MAX = 32767 };
enum opd2511_report_status {
    OPD_REPORT_BUSY = -2,  /* Delivery stream only. Preserve this input. */
    OPD_REPORT_INVALID = -1,
    OPD_REPORT_IDLE = 0,
    OPD_REPORT_READY = 1
};

/* Only contacts from the last delivered report. Start with zeroes. */
struct opd2511_report_state {
    unsigned count, degrees;
    uint8_t id[NVT_MAX_FINGERS];
    struct opd2511_xy logical[NVT_MAX_FINGERS];
};

struct opd2511_report_plan {
    uint8_t bytes[OPD_REPORT3_SIZE];
    struct opd2511_report_state after_delivery;
};

/* A pure planner for an already calibrated, complete active-contact set.
 * On READY the caller may submit the bytes. Only after confirmed delivery
 * may it replace its state with after_delivery. IDLE or INVALID leaves the
 * output untouched. Neither a read error nor a partial frame means a lift.
 * Use a single sequenced caller, no output aliasing, one in-flight plan. */
enum opd2511_report_status opd2511_report3(
    const struct opd2511_report_state *previous, const struct opd2511_frame *mapped,
    struct opd2511_report_plan *out);

#ifdef __cplusplus
}
#endif
#endif
