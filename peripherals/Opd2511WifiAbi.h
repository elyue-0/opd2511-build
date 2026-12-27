// SPDX-License-Identifier: BSD-2-Clause-Patent
// Shared by the OPD2511 network unit and the standalone ABI test.
#pragma once
#include "nw_abi.h"
#include "WifiScan.h"
#include "WifiScanResult.h"

namespace opd2511_wifi {
using ExtendedRx = void (*)(void *, size_t, nw_packet_reader, uint32_t);
static_assert(__is_same(decltype(nw_wifi_events::rx_packet_ex), ExtendedRx));
static_assert(offsetof(nw_wifi_events, rx_packet_ex) == 7 * sizeof(void *));
static_assert(sizeof(nw_wifi_events) == 8 * sizeof(void *));
static_assert(SHENG_WIFI_SCAN_FREQUENCIES == NW_WIFI_SCAN_FREQUENCIES_MAX);
static_assert(sizeof(sheng_wifi_scan_result) == SHENG_WIFI_SCAN_RESULT_BYTES);
static_assert(offsetof(sheng_wifi_scan_result, timestamp) == SHENG_WIFI_SCAN_TIMESTAMP);

// Keep XNU's software checksum checks. The board has no qualified RX offload.
// The reader borrows the packet only until the callback returns.
template<decltype(nw_wifi_events::rx_packet) Receive>
inline void receive(void *packet, size_t length, nw_packet_reader reader, uint32_t) {
    Receive(packet, length, reader);
}

// The offset is local scratch space, not a field in the Apple80211 request.
constexpr size_t copied = SHENG_WIFI_SCAN_MULTIPLE_CHANNELS
                        + SHENG_WIFI_SCAN_CHANNELS_READ * SHENG_WIFI_SCAN_CHANNEL_ENTRY;
constexpr size_t alignment = alignof(sheng_wifi_scan_multiple);
constexpr size_t names_offset = (copied + alignment - 1) / alignment * alignment;
static_assert(names_offset >= copied && names_offset % alignment == 0);
static_assert(copied <= SHENG_WIFI_SCAN_MULTIPLE_BYTES);
}
