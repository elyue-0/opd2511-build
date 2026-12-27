#include "delivery.h"

static int issue(struct opd2511_delivery *s)
{
    if (s->ticket == ~(uint64_t)0) {
        s->phase = OPD_DELIVERY_FAULT;
        return 0;
    }
    ++s->ticket;
    s->phase = OPD_DELIVERY_WAITING;
    return 1;
}

enum opd2511_report_status opd2511_stage(struct opd2511_delivery *s, int read_status,
                                        const struct nvt_finger *contacts, unsigned count)
{
    if (s && (s->phase == OPD_DELIVERY_WAITING || s->phase == OPD_DELIVERY_RETRY))
        return OPD_REPORT_BUSY;
    if (!s || s->phase != OPD_DELIVERY_FREE ||
        !opd2511_map_contacts(&s->mapping, read_status, contacts, count, &s->mapped))
        return OPD_REPORT_INVALID;

    /* Mapping may have advanced the rotation latch. Until confirmation
     * no other frame may sample it, even after a planned all-up report. */
    enum opd2511_report_status status = opd2511_report3(&s->delivered, &s->mapped, &s->plan);
    if (status == OPD_REPORT_IDLE)
        return status;
    if (status != OPD_REPORT_READY || !issue(s)) {
        s->phase = OPD_DELIVERY_FAULT;
        return OPD_REPORT_INVALID;
    }
    return OPD_REPORT_READY;
}

int opd2511_resolve(struct opd2511_delivery *s, uint64_t ticket, enum opd2511_receipt result)
{
    if (!s || s->phase != OPD_DELIVERY_WAITING || !ticket || s->ticket != ticket)
        return 0;
    if (result == OPD_RECEIPT_NOT_SENT) {
        s->phase = OPD_DELIVERY_RETRY;
        return 1;
    }
    if (result != OPD_RECEIPT_DELIVERED)
        return 0;
    const struct opd2511_report_state *next = &s->plan.after_delivery;
    s->delivered.degrees = next->degrees;
    s->delivered.count = next->count;
    for (unsigned i = 0; i < NVT_MAX_FINGERS; ++i) {
        s->delivered.id[i] = next->id[i];
        s->delivered.logical[i] = next->logical[i];
    }
    s->phase = OPD_DELIVERY_FREE;
    return 1;
}

int opd2511_retry(struct opd2511_delivery *s, uint64_t rejected_ticket)
{
    return s && s->phase == OPD_DELIVERY_RETRY && rejected_ticket &&
           s->ticket == rejected_ticket && issue(s);
}
