#ifndef OPD2511_PANEL_TOUCH_H
#define OPD2511_PANEL_TOUCH_H

#include <stdint.h>
#include "TouchRotation.h"
#ifdef __cplusplus
extern "C" {
#endif
#include "IcelandNvtProtocol.h"

/* Orientation fixture in unrotated GOP pixels: top left, top right, bottom
 * right, bottom left, centre. Samples are raw controller coordinates. */
enum { OPD_ANCHORS = 5 };
struct opd2511_xy { uint16_t x, y; };
extern const struct opd2511_xy opd2511_targets[OPD_ANCHORS];

struct opd2511_touch {
    PatRotation rotation;
    uint8_t calibrated, mirror_x, mirror_y, held;
};

struct opd2511_frame {
    unsigned count;
    unsigned degrees;
    struct opd2511_xy extent10;
    struct opd2511_xy point10[NVT_MAX_FINGERS];
    uint8_t id[NVT_MAX_FINGERS];
};

/* Zero-initialize state. Calibrate only while idle and before publishing the
 * state to another thread. A failed idle calibration invalidates the session. */
int opd2511_calibrate(struct opd2511_touch *state, const struct opd2511_xy raw[OPD_ANCHORS],
                      unsigned tolerance_px, unsigned observed_degrees);

/* May be called by the display observer. Supply only an applied rotation. */
int opd2511_observe_rotation(struct opd2511_touch *state, unsigned degrees);

/* Single frame thread. Supply the original reader status, decoded active
 * contacts and count. On rejection, the previous result remains untouched.
 * The caller owns packet integrity, transport recovery and contact cancellation. */
int opd2511_map_contacts(struct opd2511_touch *state, int read_status,
                         const struct nvt_finger *contacts, unsigned count, struct opd2511_frame *out);

#ifdef __cplusplus
}
#endif
#endif
