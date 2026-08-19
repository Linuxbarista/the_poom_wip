// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

/**
 * @file poom_flock_detector.h
 * @brief Passive, dual-radio (BLE + WiFi) Flock Safety surveillance detector.
 *
 * Strictly receive-only: BLE scanning (poom_ble_gatt_client GAP scan) and
 * WiFi promiscuous sniffing (poom_wifi_ctrl, receive-only, never scans/
 * transmits/associates) feed raw advertisement/frame data into
 * modules/poom_flock_core for matching. See that module's README for the
 * detection methodology and full attribution.
 *
 * Signature lists (BLE name keywords, WiFi OUIs, WiFi IE fingerprints) are
 * loaded from /sdcard/flock_you/*.txt at start(), when an SD card is
 * present and the file parses to at least one valid entry. Otherwise the
 * compiled-in defaults from poom_flock_core_defaults are used — a missing
 * card, missing file, or malformed file never disables detection.
 */

#ifndef POOM_FLOCK_DETECTOR_H
#define POOM_FLOCK_DETECTOR_H

#include <stdbool.h>
#include <stdint.h>

#include "poom_flock_core_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define POOM_FLOCK_DETECTOR_LABEL_MAX_LEN (33U)

typedef enum {
    POOM_FLOCK_DETECTOR_RADIO_BLE = 0,
    POOM_FLOCK_DETECTOR_RADIO_WIFI,
} poom_flock_detector_radio_t;

/**
 * @brief One detection event, radio-agnostic.
 */
typedef struct {
    poom_flock_detector_radio_t radio;
    uint8_t mac_address[6];
    char label[POOM_FLOCK_DETECTOR_LABEL_MAX_LEN]; /**< BLE adv name or WiFi SSID; "" if none. */
    int rssi;
    poom_flock_confidence_t confidence;
    const char *reason; /**< e.g. "name_rule", "oui_wildcard_probe_ie_sig". */
} poom_flock_detector_detection_t;

/**
 * @brief Diagnostic snapshot of which signature source is active for each list.
 */
typedef struct {
    bool sd_mounted;
    bool ble_names_from_sd;
    size_t ble_name_count;
    bool wifi_ouis_from_sd;
    size_t wifi_oui_count;
    bool wifi_ie_sigs_from_sd;
    size_t wifi_ie_sig_count;
    bool ble_active;
    bool wifi_active;
} poom_flock_detector_status_t;

typedef void (*poom_flock_detector_detect_cb_t)(poom_flock_detector_detection_t detection);

/**
 * @brief Register detection callback to receive events from either radio.
 * @param[in] cb Callback function pointer.
 */
void poom_flock_detector_register_detect_callback(poom_flock_detector_detect_cb_t cb);

/**
 * @brief Start both detection pipelines (BLE scan + WiFi promiscuous sniff).
 *
 * Loads signature lists from SD (best-effort) before starting either radio.
 * If BLE or WiFi fails to start (e.g. radio busy), the other still runs.
 */
void poom_flock_detector_start(void);

/**
 * @brief Stop both detection pipelines.
 */
void poom_flock_detector_stop(void);

/**
 * @brief Check if either detection pipeline is active.
 */
bool poom_flock_detector_is_active(void);

/**
 * @brief Enable/disable the WiFi MEDIUM tier (OUI + wildcard probe, no IE
 *        fingerprint match). Off by default — mirrors upstream removing
 *        this as a standalone alert due to false-positive risk.
 */
void poom_flock_detector_set_wifi_medium_tier(bool enable);

/**
 * @brief Enable/disable the WiFi LOW tier (bare SSID keyword match).
 *        Off by default, matches upstream's ENABLE_SSID_MATCH=0 default.
 */
void poom_flock_detector_set_wifi_ssid_keyword(bool enable);

/**
 * @brief Enable/disable the experimental BLE company-ID (0x09C8) tier.
 *        Off by default: provenance not independently verified.
 */
void poom_flock_detector_set_ble_company_id(bool enable);

/**
 * @brief Get a diagnostic snapshot of active signature sources and counts.
 */
poom_flock_detector_status_t poom_flock_detector_get_status(void);

#ifdef __cplusplus
}
#endif

#endif /* POOM_FLOCK_DETECTOR_H */
