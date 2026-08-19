// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

#include "poom_flock_detector.h"

#include <ctype.h>
#include <string.h>

#include "esp_gap_ble_api.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "poom_ble_gatt_client.h"

#if POOM_FLOCK_DETECTOR_ENABLE_LOG
    #include <stdio.h>

    static const char *POOM_FLOCK_DETECTOR_TAG = "poom_flock_detector";

    #define POOM_FLOCK_DETECTOR_PRINTF_I(fmt, ...) \
        printf("[I] [%s] %s:%d: " fmt "\n", POOM_FLOCK_DETECTOR_TAG, __func__, __LINE__, ##__VA_ARGS__)
#else
    #define POOM_FLOCK_DETECTOR_PRINTF_I(...) do { } while (0)
#endif

#ifndef POOM_FLOCK_DETECTOR_SEEN_SLOTS
    #define POOM_FLOCK_DETECTOR_SEEN_SLOTS (32U)
#endif

typedef struct {
    bool in_use;
    uint8_t mac_address[6];
    char name[POOM_FLOCK_DETECTOR_NAME_MAX_LEN];
    TickType_t last_seen_tick;
} poom_flock_detector_seen_entry_t;

static poom_flock_detector_detect_cb_t s_detect_callback = NULL;
static bool s_scanner_active = false;
static poom_flock_detector_seen_entry_t s_seen[POOM_FLOCK_DETECTOR_SEEN_SLOTS];

/*
 * Ported from the "Flock You" WiFi Pineapple Pager payload (hak5/wifipineapplepager-payloads,
 * library/user/reconnaissance/Flock_Detect). Prefixes were compiled from WiGLE wardriving
 * datasets (colonelpanichacks/flock-you) and FCC filing/teardown research. Reserved for
 * future WiFi-based detection: Flock Falcon cameras, LTE modems, and SOM boards do not
 * advertise over BLE, so this table is not consulted by the BLE scan pipeline below.
 */
static const poom_flock_detector_oui_entry_t s_oui_table[] = {
    {.prefix = {0x70, 0xC9, 0x4E}, .vendor_tag = "FLOCK_VERIFIED", .description = "Flock Falcon WiFi (WiGLE verified)"},
    {.prefix = {0x3C, 0x91, 0x80}, .vendor_tag = "FLOCK_VERIFIED", .description = "Flock Falcon WiFi (WiGLE verified)"},
    {.prefix = {0xD8, 0xF3, 0xBC}, .vendor_tag = "FLOCK_VERIFIED", .description = "Flock Falcon WiFi (WiGLE verified)"},
    {.prefix = {0x08, 0x3A, 0x88}, .vendor_tag = "FLOCK_VERIFIED", .description = "Flock Falcon WiFi (WiGLE verified)"},
    {.prefix = {0x14, 0x5A, 0xFC}, .vendor_tag = "FLOCK_VERIFIED", .description = "Flock Falcon WiFi (WiGLE verified)"},
    {.prefix = {0x58, 0x8E, 0x81}, .vendor_tag = "FLOCK_BATTERY", .description = "Flock FS Ext Battery (WiGLE verified)"},
    {.prefix = {0xEC, 0x1B, 0xBD}, .vendor_tag = "FLOCK_BATTERY", .description = "Flock FS Ext Battery (WiGLE verified)"},
    {.prefix = {0x90, 0x35, 0xEA}, .vendor_tag = "FLOCK_BATTERY", .description = "Flock FS Ext Battery (WiGLE verified)"},
    {.prefix = {0x94, 0x34, 0x69}, .vendor_tag = "FLOCK_BATTERY", .description = "Flock FS Ext Battery (WiGLE verified)"},
    {.prefix = {0xF0, 0x82, 0xC0}, .vendor_tag = "FLOCK_BATTERY", .description = "Flock FS Ext Battery (WiGLE verified)"},
    {.prefix = {0x74, 0x4C, 0xA1}, .vendor_tag = "LITEON", .description = "Lite-On (Flock WCBN3510A chipset)"},
    {.prefix = {0x80, 0x30, 0x49}, .vendor_tag = "LITEON", .description = "Lite-On (Flock WCBN3510A chipset)"},
    {.prefix = {0x00, 0x22, 0x5F}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x08, 0xED, 0xB9}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x0C, 0x54, 0x15}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x18, 0xCF, 0x5E}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x1C, 0x65, 0x9D}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x20, 0x68, 0x9D}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x28, 0xE3, 0x1F}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x2C, 0xD0, 0x5A}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x30, 0x52, 0xCB}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x34, 0x02, 0x86}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x3C, 0xA0, 0x67}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x40, 0xA3, 0xCC}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x44, 0x6D, 0x57}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x48, 0xA4, 0x72}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x4C, 0x80, 0x93}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x54, 0x27, 0x1E}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x58, 0x00, 0xE3}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x5C, 0x93, 0xA2}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x60, 0x36, 0xDD}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x60, 0xD8, 0x19}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x64, 0x5A, 0x04}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x68, 0x14, 0x01}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x6C, 0x71, 0xD9}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x70, 0x1A, 0x04}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x78, 0x92, 0x9C}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x7C, 0xB2, 0x7D}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x84, 0xEF, 0x18}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x88, 0x78, 0x73}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x8C, 0x88, 0x2B}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x94, 0x08, 0x53}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x98, 0x54, 0x1B}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x9C, 0x2F, 0x9D}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xA0, 0xC5, 0x89}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xA4, 0x34, 0xD9}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xA8, 0x6B, 0xAD}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xAC, 0x7B, 0xA1}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xB0, 0x72, 0xBF}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xB4, 0x8B, 0x19}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xB8, 0xEE, 0x65}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xBC, 0x85, 0x56}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xC0, 0x18, 0x50}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xCC, 0xB0, 0xDA}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xD0, 0x39, 0x57}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xD4, 0x6A, 0x6A}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xDC, 0x85, 0xDE}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xE0, 0x06, 0xE6}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xE4, 0x70, 0xB8}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xE8, 0x61, 0x7E}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xE8, 0x2A, 0x44}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xEC, 0x62, 0x60}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xF0, 0x03, 0x8C}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0xF8, 0x63, 0x3F}, .vendor_tag = "LITEON", .description = "Lite-On Technology"},
    {.prefix = {0x00, 0x14, 0x3E}, .vendor_tag = "SIERRA", .description = "Sierra Wireless LTE modem"},
    {.prefix = {0x00, 0xA0, 0xD5}, .vendor_tag = "SIERRA", .description = "Sierra Wireless LTE modem"},
    {.prefix = {0x74, 0x58, 0xF3}, .vendor_tag = "SIERRA", .description = "Sierra Wireless LTE modem"},
    {.prefix = {0x00, 0x20, 0x4A}, .vendor_tag = "LANTRONIX", .description = "Lantronix SOM"},
    {.prefix = {0x00, 0x80, 0xA3}, .vendor_tag = "LANTRONIX", .description = "Lantronix SOM"},
};

/**
 * @brief Case-insensitive substring search.
 * @param[in] haystack String to search in.
 * @param[in] needle Substring to search for.
 * @return true when needle is found within haystack.
 */
static bool poom_flock_detector_contains_ci_(const char *haystack, const char *needle) {
    size_t haystack_len;
    size_t needle_len;
    size_t i;
    size_t j;

    if ((haystack == NULL) || (needle == NULL)) {
        return false;
    }

    haystack_len = strlen(haystack);
    needle_len = strlen(needle);
    if ((needle_len == 0U) || (needle_len > haystack_len)) {
        return false;
    }

    for (i = 0U; i <= (haystack_len - needle_len); i++) {
        for (j = 0U; j < needle_len; j++) {
            if (tolower((unsigned char)haystack[i + j]) != tolower((unsigned char)needle[j])) {
                break;
            }
        }
        if (j == needle_len) {
            return true;
        }
    }

    return false;
}

/**
 * @brief Categorize a BLE advertising name against known Flock device name patterns.
 * @param[in] name Advertising name to test.
 * @param[out] out_category Matched category output.
 * @return true when the name matches a known Flock device pattern.
 */
static bool poom_flock_detector_match_name_(const char *name, poom_flock_detector_category_t *out_category) {
    if ((name == NULL) || (out_category == NULL)) {
        return false;
    }

    /* Order mirrors payload.sh: FS Ext Battery / Penguin / Pigvision checked before the generic "flock" fallback. */
    if (poom_flock_detector_contains_ci_(name, "fs ext battery")) {
        *out_category = POOM_FLOCK_DETECTOR_CATEGORY_BATTERY;
        return true;
    }
    if (poom_flock_detector_contains_ci_(name, "penguin")) {
        *out_category = POOM_FLOCK_DETECTOR_CATEGORY_PENGUIN;
        return true;
    }
    if (poom_flock_detector_contains_ci_(name, "pigvision")) {
        *out_category = POOM_FLOCK_DETECTOR_CATEGORY_PIGVISION;
        return true;
    }
    if (poom_flock_detector_contains_ci_(name, "flock")) {
        *out_category = POOM_FLOCK_DETECTOR_CATEGORY_OTHER;
        return true;
    }

    return false;
}

/**
 * @brief Check the seen-cache for a MAC+name pair and mark it seen.
 * @param[in] mac_address 6-byte MAC address.
 * @param[in] name Advertising name.
 * @return true when this MAC+name pair has not been reported yet.
 */
static bool poom_flock_detector_mark_new_(const uint8_t mac_address[6], const char *name) {
    int first_free = -1;
    TickType_t oldest_tick = 0;
    int oldest_index = -1;
    size_t i;

    for (i = 0U; i < POOM_FLOCK_DETECTOR_SEEN_SLOTS; i++) {
        if (s_seen[i].in_use) {
            if ((memcmp(s_seen[i].mac_address, mac_address, 6U) == 0) &&
                (strncmp(s_seen[i].name, name, POOM_FLOCK_DETECTOR_NAME_MAX_LEN) == 0)) {
                s_seen[i].last_seen_tick = xTaskGetTickCount();
                return false;
            }
            if ((oldest_index < 0) || (s_seen[i].last_seen_tick < oldest_tick)) {
                oldest_tick = s_seen[i].last_seen_tick;
                oldest_index = (int)i;
            }
        } else if (first_free < 0) {
            first_free = (int)i;
        }
    }

    int slot_index = (first_free >= 0) ? first_free : oldest_index;
    if (slot_index < 0) {
        return true;
    }

    s_seen[slot_index].in_use = true;
    memcpy(s_seen[slot_index].mac_address, mac_address, 6U);
    strncpy(s_seen[slot_index].name, name, POOM_FLOCK_DETECTOR_NAME_MAX_LEN - 1U);
    s_seen[slot_index].name[POOM_FLOCK_DETECTOR_NAME_MAX_LEN - 1U] = '\0';
    s_seen[slot_index].last_seen_tick = xTaskGetTickCount();
    return true;
}

/**
 * @brief Handle BLE GAP events and dispatch Flock detections.
 * @param[in] event_type GAP event type.
 * @param[in] param GAP event payload.
 */
static void poom_flock_detector_handle_gap_event_(esp_gap_ble_cb_event_t event_type,
                                                   esp_ble_gap_cb_param_t *param) {
    uint8_t *adv_name;
    uint8_t adv_name_len;
    char name_buf[POOM_FLOCK_DETECTOR_NAME_MAX_LEN];
    poom_flock_detector_category_t category;

    if (event_type != ESP_GAP_BLE_SCAN_RESULT_EVT) {
        return;
    }

    if ((param == NULL) || !s_scanner_active) {
        return;
    }

    if (param->scan_rst.search_evt != ESP_GAP_SEARCH_INQ_RES_EVT) {
        return;
    }

    if (param->scan_rst.adv_data_len == 0U) {
        return;
    }

    adv_name_len = 0U;
    adv_name = esp_ble_resolve_adv_data(param->scan_rst.ble_adv, ESP_BLE_AD_TYPE_NAME_CMPL, &adv_name_len);
    if (adv_name == NULL) {
        adv_name = esp_ble_resolve_adv_data(param->scan_rst.ble_adv, ESP_BLE_AD_TYPE_NAME_SHORT, &adv_name_len);
    }

    if ((adv_name == NULL) || (adv_name_len == 0U)) {
        return;
    }

    if (adv_name_len > (POOM_FLOCK_DETECTOR_NAME_MAX_LEN - 1U)) {
        adv_name_len = POOM_FLOCK_DETECTOR_NAME_MAX_LEN - 1U;
    }
    memcpy(name_buf, adv_name, adv_name_len);
    name_buf[adv_name_len] = '\0';

    if (!poom_flock_detector_match_name_(name_buf, &category)) {
        return;
    }

    if (!poom_flock_detector_mark_new_(param->scan_rst.bda, name_buf)) {
        return;
    }

    POOM_FLOCK_DETECTOR_PRINTF_I("Flock device found: %s, RSSI=%d dBm", name_buf, param->scan_rst.rssi);

    if (s_detect_callback != NULL) {
        poom_flock_detector_detection_t detection = {
            .mac_address = {0},
            .name = {0},
            .rssi = param->scan_rst.rssi,
            .category = category,
        };
        memcpy(detection.mac_address, param->scan_rst.bda, sizeof(detection.mac_address));
        strncpy(detection.name, name_buf, POOM_FLOCK_DETECTOR_NAME_MAX_LEN - 1U);

        s_detect_callback(detection);
    }
}

void poom_flock_detector_register_detect_callback(poom_flock_detector_detect_cb_t cb) {
    s_detect_callback = cb;
}

void poom_flock_detector_start(void) {
    poom_ble_gatt_client_scan_params_t scan_params;
    poom_ble_gatt_client_event_cb_t event_cb;

    if (s_scanner_active) {
        return;
    }

    memset(s_seen, 0, sizeof(s_seen));

    scan_params.remote_filter_service_uuid = poom_ble_gatt_client_default_service_uuid();
    scan_params.remote_filter_char_uuid = poom_ble_gatt_client_default_char_uuid();
    scan_params.notify_descr_uuid = poom_ble_gatt_client_default_notify_descr_uuid();
    scan_params.ble_scan_params = poom_ble_gatt_client_default_scan_params();

    poom_ble_gatt_client_set_scan_params(&scan_params);

    event_cb.handler_client_cb = NULL;
    event_cb.handler_gap_cb = poom_flock_detector_handle_gap_event_;
    poom_ble_gatt_client_set_callbacks(event_cb);

    poom_ble_gatt_client_start();

    s_scanner_active = true;

    POOM_FLOCK_DETECTOR_PRINTF_I("Scanner started");
}

void poom_flock_detector_stop(void) {
    s_scanner_active = false;

    poom_ble_gatt_client_stop();
    memset(s_seen, 0, sizeof(s_seen));

    POOM_FLOCK_DETECTOR_PRINTF_I("Scanner stopped");
}

bool poom_flock_detector_is_active(void) {
    return s_scanner_active;
}

const poom_flock_detector_oui_entry_t *poom_flock_detector_match_oui(const uint8_t mac_address[6]) {
    size_t i;

    if (mac_address == NULL) {
        return NULL;
    }

    for (i = 0U; i < (sizeof(s_oui_table) / sizeof(s_oui_table[0])); i++) {
        if ((s_oui_table[i].prefix[0] == mac_address[0]) &&
            (s_oui_table[i].prefix[1] == mac_address[1]) &&
            (s_oui_table[i].prefix[2] == mac_address[2])) {
            return &s_oui_table[i];
        }
    }

    return NULL;
}
