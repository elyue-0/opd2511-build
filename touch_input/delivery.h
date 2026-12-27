#ifndef OPD2511_TOUCH_INPUT_DELIVERY_H
#define OPD2511_TOUCH_INPUT_DELIVERY_H

#include "report.h"

#ifdef __cplusplus
extern "C" {
#endif

enum opd2511_delivery_phase {
    OPD_DELIVERY_FREE = 0, OPD_DELIVERY_WAITING, OPD_DELIVERY_RETRY, OPD_DELIVERY_FAULT
};

enum opd2511_receipt {
    OPD_RECEIPT_UNKNOWN = 0, OPD_RECEIPT_DELIVERED, OPD_RECEIPT_NOT_SENT
};

/* Zero-initialize, then calibrate mapping at a known all-up boundary.
 * Serialize every operation on this stream and keep the stream alive until
 * all callbacks have drained. Only observe_rotation may run concurrently.
 * The caller must never edit the plan, ticket, phase or delivered state. */
struct opd2511_delivery {
    struct opd2511_touch mapping;
    struct opd2511_frame mapped;
    struct opd2511_report_state delivered;
    struct opd2511_report_plan plan;
    uint64_t ticket;
    enum opd2511_delivery_phase phase;
};

/* Only READY authorizes consuming plan.bytes once for the current ticket.
 * Provide a complete active set after packet validation. On BUSY
 * retain the input externally. Never turn a failed read into an empty set. */
enum opd2511_report_status opd2511_stage(struct opd2511_delivery *stream, int read_status,
                                        const struct nvt_finger *contacts, unsigned count);

/* Resolve only a definitive outcome for exactly one outstanding submission.
 * UNKNOWN (including a timeout) keeps the stream blocked. A positive result
 * means this receipt was consumed. NOT_SENT requires a separate retry call. */
int opd2511_resolve(struct opd2511_delivery *stream, uint64_t ticket, enum opd2511_receipt result);

/* Return one to issue exactly the same bytes with a fresh ticket, only
 * after explicit confirmation that the prior attempt could not be delivered. */
int opd2511_retry(struct opd2511_delivery *stream, uint64_t rejected_ticket);

#ifdef __cplusplus
}
#endif
#endif
