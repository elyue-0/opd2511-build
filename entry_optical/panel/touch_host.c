/* Host-only fixture using in-memory 65-byte packets and the pinned coordinate reader. */
#include "touch.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

struct packet {
    uint8_t bytes[NVT_COORD_BUF_LEN];
    unsigned calls, fail;
};

static int transfer(void *ctx, const uint8_t *tx, uint8_t *rx, size_t n)
{
    struct packet *p = ctx;
    ++p->calls;
    if (p->calls == 1) {
        assert(n == 3 && tx[0] == 255 && !rx);
    } else {
        assert(p->calls == 2 && n == NVT_COORD_BUF_LEN + 2 && rx);
        memcpy(rx + 2, p->bytes, NVT_COORD_BUF_LEN);
    }
    return p->fail == p->calls ? -1 : 0;
}

static int feed(struct opd2511_touch *state, struct packet *p, struct opd2511_frame *out)
{
    uint8_t raw[NVT_COORD_BUF_LEN], tx[NVT_TRANSFER_LEN + 8], rx[NVT_READ_MAX + 4];
    struct nvt_bus bus = {p, transfer, NULL};
    struct nvt_chip chip = {.bus = &bus, .scratch = tx, .rxbuf = rx};
    struct nvt_finger contacts[NVT_MAX_FINGERS];
    unsigned count;
    p->calls = 0;
    int rc = nvt_read_coords_nt36536(&chip, contacts, &count, raw);
    assert(rc == (p->fail ? NVT_ERR_BUS : 0));
    return opd2511_map_contacts(state, rc, contacts, count, out);
}

static void put(struct packet *p, unsigned i, unsigned id, unsigned x, unsigned y)
{
    assert(i < NVT_MAX_FINGERS);
    uint8_t *v = &p->bytes[6 * i];
    v[0] = (uint8_t)((id << 3) | (i & 1 ? 2u : 1u));
    v[1] = (uint8_t)(x >> 8);
    v[2] = (uint8_t)x;
    v[3] = (uint8_t)(y >> 8);
    v[4] = (uint8_t)y;
    v[5] = 23;
}

static struct opd2511_xy raw_at(unsigned mount, unsigned x, unsigned y)
{
    struct opd2511_xy raw = {mount & 2 ? 23999u - y : y, mount & 1 ? 33919u - x : x};
    return raw;
}

static void anchors(unsigned mount, struct opd2511_xy *raw)
{
    for (unsigned i = 0; i < OPD_ANCHORS; ++i)
        raw[i] = raw_at(mount, opd2511_targets[i].x * 10u + 2u, opd2511_targets[i].y * 10u + 7u);
}

static void transform(unsigned mount, unsigned degrees)
{
    struct opd2511_xy raw[OPD_ANCHORS];
    struct opd2511_touch state = {0};
    struct opd2511_frame out;
    struct packet p = {0};
    anchors(mount, raw);
    assert(!feed(&state, &p, &out));
    assert(opd2511_calibrate(&state, raw, 0, degrees));
    assert(state.mirror_x + 2u * state.mirror_y == mount);
    static const struct opd2511_xy xy[] = {
        {0,0}, {33919,0}, {0,23999}, {33919,23999}, {16960,12000},
        {1,1}, {33918,23998}, {175,300}, {1800,1200}, {8755,4321}
    };
    for (unsigned i = 0; i < 10; ++i) {
        struct opd2511_xy v = raw_at(mount, xy[i].x, xy[i].y);
        put(&p, i, 10 - i, v.x, v.y);
    }
    assert(feed(&state, &p, &out));
    assert(out.count == 10 && out.degrees == degrees);
    unsigned swap = degrees % 180 != 0;
    assert(out.extent10.x == (swap ? 24000 : 33920) && out.extent10.y == (swap ? 33920 : 24000));
    for (unsigned i = 0; i < 10; ++i) {
        unsigned x = swap ? xy[i].y : xy[i].x, y = swap ? xy[i].x : xy[i].y;
        if (degrees == 90 || degrees == 180) x = out.extent10.x - 1u - x;
        if (degrees >= 180) y = out.extent10.y - 1u - y;
        assert(out.point10[i].x == x && out.point10[i].y == y && out.id[i] == 10 - i);
    }
}

static void drag(void)
{
    struct opd2511_touch state = {0};
    struct opd2511_frame out = {0};
    struct opd2511_xy raw[OPD_ANCHORS];
    struct packet p = {0};
    anchors(2, raw);
    assert(!opd2511_calibrate(&state, raw, 0, 360));
    assert(!opd2511_calibrate(&state, raw, 121, 0));
    raw[4].x += 30;
    assert(!opd2511_calibrate(&state, raw, 2, 0));
    assert(opd2511_calibrate(&state, raw, 3, 0));
    raw[0].x = 24000;
    assert(!opd2511_calibrate(&state, raw, 3, 0));
    assert(!opd2511_observe_rotation(&state, 90));
    anchors(2, raw);
    assert(opd2511_calibrate(&state, raw, 0, 0));
    put(&p, 0, 1, 700, 1000);
    assert(feed(&state, &p, &out) && out.count == 1);
    assert(!opd2511_calibrate(&state, raw, 0, 180));
    assert(opd2511_observe_rotation(&state, 90));
    assert(!opd2511_observe_rotation(&state, 91));
    put(&p, 1, 2, 0, 0);
    assert(feed(&state, &p, &out) && out.count == 2 && out.degrees == 0);
    assert(out.point10[0].x == 1000 && out.point10[0].y == 23299);
    unsigned char saved[sizeof out];
    memcpy(saved, &out, sizeof out);
    put(&p, 1, 1, 0, 0);
    assert(!feed(&state, &p, &out));
    put(&p, 1, 2, 24000, 0);
    assert(!feed(&state, &p, &out));
    put(&p, 1, 2, 0, 33920);
    assert(!feed(&state, &p, &out));
    memset(&p, 0, sizeof p);
    for (p.fail = 1; p.fail <= 2; ++p.fail)
        assert(!feed(&state, &p, &out) && state.held);
    assert(!memcmp(saved, &out, sizeof out));
    p.fail = 0;
    assert(feed(&state, &p, &out) && !out.count && !out.degrees);
    for (unsigned i = 0; i < 10; ++i)
        assert(!out.id[i] && !out.point10[i].x && !out.point10[i].y);
    put(&p, 0, 5, 700, 1000);
    assert(feed(&state, &p, &out) && out.count == 1 && out.degrees == 90);
    assert(out.point10[0].x == 700 && out.point10[0].y == 1000 && out.id[0] == 5);
    assert(!opd2511_map_contacts(&state, 0, NULL, 1, &out));
    assert(!opd2511_map_contacts(&state, 0, NULL, 11, &out));
    struct nvt_finger invalid = {.id = 0, .active = 1};
    assert(!opd2511_map_contacts(&state, 0, &invalid, 1, &out));
    invalid.id = 11;
    assert(!opd2511_map_contacts(&state, 0, &invalid, 1, &out));
    invalid.id = 10;
    invalid.active = 0;
    assert(!opd2511_map_contacts(&state, 0, &invalid, 1, &out));
}

int main(void)
{
    for (unsigned m = 0; m < 4; ++m)
        for (unsigned angle = 0; angle < 360; angle += 90)
            transform(m, angle);
    drag();
    puts("PASS 4 mounts x 4 rotations x 10 contacts, lift latch, failed reads and malformed contacts");
}
