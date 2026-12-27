// Host-only exercise of the original Novatek reader and finger publisher.
// Only the transfer callback sees synthetic 65-byte packets. No bus or HID service.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <initializer_list>
extern "C" {
#include "IcelandNvtProtocol.h"
}
#include "IcelandTouchBoard.h"
#include "finger_slice.inc"

static_assert(NVT_MAX_FINGERS == 10 && NVT_COORD_BUF_LEN == 65);
static_assert(TB_SPI_MAX_HZ == 12000000 && TB_SPI_DEFAULT_HZ == TB_SPI_MAX_HZ);
static_assert(TB_PANEL_X_MAX == 24000 && TB_PANEL_Y_MAX == 33920);
static_assert(sizeof(nvt_finger) == 8 && __builtin_offsetof(nvt_finger, x) == 2);
static_assert(kNativeHidMaxX == 30480 && kNativeHidMaxY == 20320);

struct Packet {
    uint8_t data[NVT_COORD_BUF_LEN]{};
    unsigned calls = 0, fail = 0;
    void set(unsigned i, unsigned id, unsigned state, unsigned x, unsigned y) {
        assert(i < 10 && id < 32 && state < 8 && x <= 65535 && y <= 65535);
        uint8_t *p = data + 6 * i;
        p[0] = (id << 3) | state;
        p[1] = x >> 8; p[2] = x;
        p[3] = y >> 8; p[4] = y; p[5] = 71;
    }
    static int transfer(void *cookie, const uint8_t *tx, uint8_t *rx, size_t n) {
        auto &p = *static_cast<Packet *>(cookie);
        ++p.calls;
        if (p.calls == 1) {
            assert(n == 3 && !rx && tx[0] == 255 && tx[1] == 0 && tx[2] == 0);
        } else {
            assert(p.calls == 2 && n == sizeof(p.data) + 2 && rx && tx[0] == 0);
            memcpy(rx + 2, p.data, sizeof(p.data));
        }
        return p.fail == p.calls ? -1 : 0;
    }
};

static unsigned sent;
static void sink(void *ctx) {
    assert(ctx == &sent && !(native_touch_seq & 1u));
    assert(native_touch_seq == 2 * ++sent);
}
static unsigned read_packet(Packet &p, nvt_finger *fingers) {
    uint8_t scratch[NVT_TRANSFER_LEN + 8]{}, rx[NVT_READ_MAX + 4]{}, raw[NVT_COORD_BUF_LEN]{};
    nvt_bus bus{&p, Packet::transfer, nullptr};
    nvt_chip chip{};
    chip.bus = &bus; chip.scratch = scratch; chip.rxbuf = rx;
    unsigned n = 123;
    p.calls = 0;
    int rc = nvt_read_coords_nt36536(&chip, fingers, &n, raw);
    if (p.fail) {
        assert(rc == NVT_ERR_BUS && p.calls == p.fail && !n);
    } else {
        assert(!rc && p.calls == 2 && !memcmp(raw, p.data, sizeof(raw)));
    }
    return n;
}

int main() {
    native_touch_set_sink(sink, &sent);
    nvt_finger fingers[NVT_MAX_FINGERS]{};
    Packet packet;
    constexpr unsigned positions[][2] = {
        {0,0}, {23999,0}, {0,33919}, {23999,33919}, {65535,65535},
        {12000,16960}, {1023,257}, {1,1}, {23999,33920}, {24000,33919}
    };
    for (unsigned i = 0; i < 10; ++i)
        packet.set(i, 10 - i, 1 + (i & 1), positions[i][0], positions[i][1]);
    assert(read_packet(packet, fingers) == 10);
    for (unsigned rot = 0; rot < 4; ++rot) {
        for (unsigned flip = 0; flip < 4; ++flip) {
            uint32_t x0 = ~0u, y0 = ~0u;
            publishFingers(fingers, 10, rot, flip, &x0, &y0);
            assert(native_touch_count == 10 && x0 == unsigned(native_touch_xs[0]) &&
                   y0 == unsigned(native_touch_ys[0]));
            for (unsigned i = 0; i < 10; ++i) {
                assert(fingers[i].x == positions[i][0] && fingers[i].y == positions[i][1]);
                assert(fingers[i].active && fingers[i].pressure == 71 && fingers[i].area == 71);
                assert(native_touch_ids[i] == int(10 - i));
                // Independent rational reference, using axes, parity and exact endpoints.
                auto scale = [&](unsigned axis, bool invert, unsigned last) {
                    unsigned max = axis ? 33919 : 23999;
                    unsigned v = positions[i][axis];
                    if (v > max) v = max;
                    return int(uint64_t(invert ? max - v : v) * last / max);
                };
                assert(native_touch_xs[i] == scale(rot & 1, (rot >= 2) != bool(flip & 1), 30479));
                assert(native_touch_ys[i] == scale(1 - (rot & 1), (rot == 1 || rot == 2) != bool(flip & 2), 20319));
            }
        }
    }
    packet = {};
    packet.set(0, 0, 1, 1, 2);
    packet.set(1, 11, 2, 3, 4);
    for (unsigned i = 2; i < 8; ++i) packet.set(i, 1, i == 2 ? 0 : i, 0, 0);
    assert(read_packet(packet, fingers) == 0);
    publishFingers(fingers, 0, 1, 0, nullptr, nullptr);
    assert(!native_touch_count && sent == 17);
    for (unsigned failure : {1u, 2u}) {
        packet.fail = failure;
        assert(read_packet(packet, fingers) == 0 && sent == 17);
    }
    puts("PASS 16 transforms x 10 contacts, release, invalid IDs/statuses, page/read failures");
}
