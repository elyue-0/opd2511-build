#ifndef OPD2511_TOUCH_INPUT_PACKET_H
#define OPD2511_TOUCH_INPUT_PACKET_H

#include "report.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Describe the reader's interpretation without guessing at ignored slots.
 * Bit i corresponds to raw slot i (0..9), or contact ID i+1 in *_ids.
 * "other_slots" includes invalid IDs, unknown codes and nonzero filler.
 * Matching here does not validate the final five bytes or frame integrity. */
struct opd2511_packet_notes {
    unsigned active_ids, up_ids, palm_ids, hover_ids;
    unsigned all_zero_slots, other_slots;
    unsigned repeated_ids, bad_active_xy;
};

/* Return one only if the transport and length are valid and every active
 * coordinate exactly agrees with the original reader. Inspect the notes
 * separately before deciding on contact lifetime or publication. */
int opd2511_inspect_packet(int read_status, const uint8_t *raw, size_t len,
                         const struct nvt_finger *decoded, unsigned count,
                         struct opd2511_packet_notes *out);

#ifdef __cplusplus
}
#endif
#endif
