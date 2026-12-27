// SPDX-License-Identifier: BSD-2-Clause-Patent
// Real pinned protocol headers, in-memory fixtures. No IOKit or hardware.
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "AdrenoHfi.h"
#include "AdrenoPM4.h"
#include "GeniSpi.h"
#include "QcomIrisCore.h"
#include "QcomIrisMmu.h"
#include "Opd2511WifiAbi.h"

namespace {
struct Packet {
    uint8_t bytes[16];
    unsigned reads;
};
int read_fragment(void *ctx, size_t offset, void *out, size_t length) {
    auto &packet = *static_cast<Packet *>(ctx);
    if (offset > sizeof packet.bytes || length > sizeof packet.bytes - offset) return -1;
    memcpy(out, packet.bytes + offset, length);
    ++packet.reads;
    return 0;
}
void receive(void *ctx, size_t length, nw_packet_reader reader) {
    assert(reader == read_fragment && length == sizeof(Packet::bytes));
    uint8_t value = 0;
    assert(reader(ctx, length-1, &value, 1) == 0 && value == 42);
}
void callback_test() {
    Packet p{};
    p.bytes[15] = 42;
    nw_wifi_events events{};
    events.rx_packet = receive;
    events.rx_packet_ex = opd2511_wifi::receive<receive>;
    events.rx_packet_ex(&p, 16, read_fragment, NW_CSUM_RX_VALID);
    events.rx_packet_ex(&p, 16, read_fragment, 0);
    assert(p.reads == 2);
}
void scan_test() {
    using namespace opd2511_wifi;
    union Out { uint8_t raw[10240]; sheng_wifi_scan_result result; } out{};
    static_assert(alignof(Out) >= alignof(sheng_wifi_scan_multiple));
    static_assert(names_offset + sizeof(sheng_wifi_scan_multiple) <= sizeof(out.raw));
    uint8_t *raw = out.raw;
    auto put = [raw](size_t at, uint32_t value) { memcpy(raw + at, &value, sizeof(value)); };
    auto *names = reinterpret_cast<sheng_wifi_scan_multiple *>(raw + names_offset);
    put(SHENG_WIFI_SCAN_SSID_COUNT, 1);
    put(SHENG_WIFI_SCAN_SSIDS+4, 4);
    memcpy(raw + SHENG_WIFI_SCAN_SSIDS+8, "test", 4);
    put(SHENG_WIFI_SCAN_MULTIPLE_CHANNEL_COUNT, SHENG_WIFI_SCAN_CHANNELS_READ);
    put(copied - 8, 36);
    put(copied - 4, SHENG_WIFI_CHANNEL_5GHZ);
    uint8_t before[copied];
    memcpy(before, raw, copied);
    assert(!sheng_wifi_scan_multiple_parse(raw, copied, names));
    assert(!memcmp(before, raw, copied));
    assert(names->named == 1 && names->length[0] == 4 && !memcmp(names->ssid[0], "test", 4));
    uint32_t mhz[SHENG_WIFI_SCAN_FREQUENCIES]{};
    auto frequencies = [raw, &mhz](size_t size) {
        return sheng_wifi_scan_frequencies(raw, size, SHENG_WIFI_SCAN_MULTIPLE_CHANNEL_COUNT,
                                            SHENG_WIFI_SCAN_MULTIPLE_CHANNELS, mhz);
    };
    assert(frequencies(copied) == 1 && mhz[0] == 5180);
    assert(frequencies(copied - 1) == 0);
    put(SHENG_WIFI_SCAN_MULTIPLE_CHANNEL_COUNT, SHENG_WIFI_SCAN_CHANNELS_READ + 1);
    assert(frequencies(copied) == 0);
    put(SHENG_WIFI_SCAN_SSID_COUNT, SHENG_WIFI_SCAN_SSID_MAX + 1);
    assert(sheng_wifi_scan_multiple_parse(raw, copied, names) == -1);
    assert(sheng_wifi_scan_multiple_parse(raw, SHENG_WIFI_SCAN_TYPE + 3, names) == -1);
}
}

int main() {
    callback_test();
    scan_test();
    printf("Host ABI OK: RX callbacks and 128-channel scratch at %#zx\n", opd2511_wifi::names_offset);
}
