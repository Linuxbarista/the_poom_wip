// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

#include "poom_flock_detector.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_attr.h"
#include "esp_gap_ble_api.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

#include "poom_ble_gatt_client.h"
#include "poom_flock_core_ble.h"
#include "poom_flock_core_defaults.h"
#include "poom_flock_core_sig.h"
#include "poom_flock_core_wifi.h"
#include "poom_wifi_ctrl.h"
#include "sd_card.h"

#if POOM_FLOCK_DETECTOR_ENABLE_LOG
    static const char *POOM_FLOCK_DETECTOR_TAG = "poom_flock_detector";

    #define POOM_FLOCK_DETECTOR_PRINTF_I(fmt, ...) \
        printf("[I] [%s] %s:%d: " fmt "\n", POOM_FLOCK_DETECTOR_TAG, __func__, __LINE__, ##__VA_ARGS__)
    #define POOM_FLOCK_DETECTOR_PRINTF_W(fmt, ...) \
        printf("[W] [%s] %s:%d: " fmt "\n", POOM_FLOCK_DETECTOR_TAG, __func__, __LINE__, ##__VA_ARGS__)
#else
    #define POOM_FLOCK_DETECTOR_PRINTF_I(...) do { } while (0)
    #define POOM_FLOCK_DETECTOR_PRINTF_W(...) do { } while (0)
#endif

/* Non-overlapping 2.4 GHz channels, dwell time, and hop order ported from
 * colonelpanichacks/flock-you main.cpp CHANNEL_MODE_CUSTOM: {11, 6, 1} with
 * a 250 ms dwell, tuned against the ~125 ms channel-hop cadence the author
 * observed from real cameras (credited there to nsm_barri). */
static const uint8_t s_wifi_channels[] = {11U, 6U, 1U};
#define POOM_FLOCK_DETECTOR_WIFI_CHANNEL_DWELL_MS (250U)

#define POOM_FLOCK_DETECTOR_SD_DIR             "/flock_you"
#define POOM_FLOCK_DETECTOR_SD_BLE_NAMES       POOM_FLOCK_DETECTOR_SD_DIR "/ble_names.txt"
#define POOM_FLOCK_DETECTOR_SD_WIFI_OUIS       POOM_FLOCK_DETECTOR_SD_DIR "/wifi_ouis.txt"
#define POOM_FLOCK_DETECTOR_SD_WIFI_IE_SIGS    POOM_FLOCK_DETECTOR_SD_DIR "/wifi_ie_sigs.txt"
#define POOM_FLOCK_DETECTOR_SD_LOOT            POOM_FLOCK_DETECTOR_SD_DIR "/detections.jsonl"

#define POOM_FLOCK_DETECTOR_MAX_BLE_RULES   (64U)
#define POOM_FLOCK_DETECTOR_MAX_WIFI_OUIS   (128U)
#define POOM_FLOCK_DETECTOR_MAX_WIFI_IE_SIGS (16U)

#ifndef POOM_FLOCK_DETECTOR_SEEN_SLOTS
    #define POOM_FLOCK_DETECTOR_SEEN_SLOTS (32U)
#endif

typedef struct {
    bool in_use;
    uint8_t mac[6];
    uint8_t tag; /* BLE: category. WiFi: alert type. */
    TickType_t last_seen_tick;
} poom_flock_detector_seen_entry_t;

static poom_flock_detector_detect_cb_t s_detect_callback = NULL;
static bool s_ble_active = false;
static bool s_wifi_active = false;
static bool s_sd_mounted = false;

/* Initialized to the same values poom_flock_core_{ble,wifi}_default_config()
 * would return. Not reset in start(): a caller may legitimately call the
 * set_* functions below before the first start(), and that preference must
 * survive start()/stop() cycles, not just runtime toggling while active. */
static poom_flock_ble_config_t s_ble_cfg = {
    .enable_company_id_match = false,
};
static poom_flock_wifi_config_t s_wifi_cfg = {
    .enable_medium_oui_wildcard = false,
    .enable_ssid_keyword = false,
    .rssi_min_dbm = POOM_FLOCK_CORE_WIFI_RSSI_MIN_DEFAULT,
};

static poom_flock_ble_name_rule_t s_ble_rules[POOM_FLOCK_DETECTOR_MAX_BLE_RULES];
static size_t s_ble_rule_count = 0U;
static bool s_ble_rules_from_sd = false;

static poom_flock_wifi_oui_entry_t s_wifi_ouis[POOM_FLOCK_DETECTOR_MAX_WIFI_OUIS];
static size_t s_wifi_oui_count = 0U;
static bool s_wifi_ouis_from_sd = false;

static char s_wifi_ie_sigs[POOM_FLOCK_DETECTOR_MAX_WIFI_IE_SIGS][POOM_FLOCK_CORE_WIFI_IE_SIG_MAX_LEN];
static const char *s_wifi_ie_sig_ptrs[POOM_FLOCK_DETECTOR_MAX_WIFI_IE_SIGS];
static size_t s_wifi_ie_sig_count = 0U;
static bool s_wifi_ie_sigs_from_sd = false;

static poom_flock_detector_seen_entry_t s_ble_seen[POOM_FLOCK_DETECTOR_SEEN_SLOTS];
static poom_flock_detector_seen_entry_t s_wifi_seen[POOM_FLOCK_DETECTOR_SEEN_SLOTS];

static TaskHandle_t s_wifi_hop_task = NULL;

/*
 * Detections are handed off through a queue and drained from a dedicated
 * task rather than doing loot (SD/SPI, blocking) I/O or invoking the user
 * callback directly from the WiFi promiscuous RX callback or the BLE GAP
 * callback. Both of those run in driver-internal task context, and ESP-IDF
 * explicitly documents the WiFi promiscuous callback as needing to return
 * fast — blocking SPI flash writes there risk stalling the radio driver.
 * Ported from the same rationale as enqueueAlert()/drainAlertQueue() in
 * colonelpanichacks/flock-you main.cpp (a lock-free ring buffer written
 * from the callback, drained from loop()); a FreeRTOS queue gives the same
 * separation with less hand-rolled synchronization.
 */
#define POOM_FLOCK_DETECTOR_QUEUE_DEPTH (16U)
static QueueHandle_t s_detect_queue = NULL;
static TaskHandle_t s_drain_task = NULL;

/* ------------------------------------------------------------------ */
/* Dedup cache (shared shape, separate BLE/WiFi instances)             */
/* ------------------------------------------------------------------ */

static bool poom_flock_detector_seen_mark_new_(poom_flock_detector_seen_entry_t *table,
                                               const uint8_t mac[6], uint8_t tag) {
    int first_free = -1;
    TickType_t oldest_tick = 0;
    int oldest_index = -1;
    int slot_index;
    size_t i;

    for (i = 0U; i < POOM_FLOCK_DETECTOR_SEEN_SLOTS; i++) {
        if (table[i].in_use) {
            if ((memcmp(table[i].mac, mac, 6U) == 0) && (table[i].tag == tag)) {
                table[i].last_seen_tick = xTaskGetTickCount();
                return false;
            }
            if ((oldest_index < 0) || (table[i].last_seen_tick < oldest_tick)) {
                oldest_tick = table[i].last_seen_tick;
                oldest_index = (int)i;
            }
        } else if (first_free < 0) {
            first_free = (int)i;
        }
    }

    slot_index = (first_free >= 0) ? first_free : oldest_index;
    if (slot_index < 0) {
        return true;
    }

    table[slot_index].in_use = true;
    memcpy(table[slot_index].mac, mac, 6U);
    table[slot_index].tag = tag;
    table[slot_index].last_seen_tick = xTaskGetTickCount();
    return true;
}

/* ------------------------------------------------------------------ */
/* Signature loading (SD, best-effort, fallback to compiled defaults)  */
/* ------------------------------------------------------------------ */

static void poom_flock_detector_load_ble_names_(void) {
    uint8_t *buf = NULL;
    size_t len = 0U;
    size_t skipped = 0U;

    s_ble_rule_count = 0U;
    s_ble_rules_from_sd = false;

    if (sd_card_read_file_to_buffer(POOM_FLOCK_DETECTOR_SD_BLE_NAMES, &buf, &len) != ESP_OK) {
        POOM_FLOCK_DETECTOR_PRINTF_I("no SD ble_names.txt, using compiled defaults");
        return;
    }

    s_ble_rule_count = poom_flock_core_sig_parse_ble_names((const char *)buf, len,
                                                            s_ble_rules,
                                                            POOM_FLOCK_DETECTOR_MAX_BLE_RULES,
                                                            &skipped);
    free(buf);

    if (s_ble_rule_count > 0U) {
        s_ble_rules_from_sd = true;
        POOM_FLOCK_DETECTOR_PRINTF_I("loaded %u BLE name rules from SD (%u skipped)",
                                     (unsigned)s_ble_rule_count, (unsigned)skipped);
    } else {
        POOM_FLOCK_DETECTOR_PRINTF_W("ble_names.txt present but produced 0 valid rules, "
                                     "falling back to compiled defaults");
    }
}

static void poom_flock_detector_load_wifi_ouis_(void) {
    uint8_t *buf = NULL;
    size_t len = 0U;
    size_t skipped = 0U;

    s_wifi_oui_count = 0U;
    s_wifi_ouis_from_sd = false;

    if (sd_card_read_file_to_buffer(POOM_FLOCK_DETECTOR_SD_WIFI_OUIS, &buf, &len) != ESP_OK) {
        POOM_FLOCK_DETECTOR_PRINTF_I("no SD wifi_ouis.txt, using compiled defaults");
        return;
    }

    s_wifi_oui_count = poom_flock_core_sig_parse_wifi_ouis((const char *)buf, len,
                                                            s_wifi_ouis,
                                                            POOM_FLOCK_DETECTOR_MAX_WIFI_OUIS,
                                                            &skipped);
    free(buf);

    if (s_wifi_oui_count > 0U) {
        s_wifi_ouis_from_sd = true;
        POOM_FLOCK_DETECTOR_PRINTF_I("loaded %u WiFi OUIs from SD (%u skipped)",
                                     (unsigned)s_wifi_oui_count, (unsigned)skipped);
    } else {
        POOM_FLOCK_DETECTOR_PRINTF_W("wifi_ouis.txt present but produced 0 valid entries, "
                                     "falling back to compiled defaults");
    }
}

static void poom_flock_detector_load_wifi_ie_sigs_(void) {
    uint8_t *buf = NULL;
    size_t len = 0U;
    size_t skipped = 0U;
    size_t i;

    s_wifi_ie_sig_count = 0U;
    s_wifi_ie_sigs_from_sd = false;

    if (sd_card_read_file_to_buffer(POOM_FLOCK_DETECTOR_SD_WIFI_IE_SIGS, &buf, &len) != ESP_OK) {
        POOM_FLOCK_DETECTOR_PRINTF_I("no SD wifi_ie_sigs.txt, using compiled defaults");
        return;
    }

    s_wifi_ie_sig_count = poom_flock_core_sig_parse_wifi_ie_sigs((const char *)buf, len,
                                                                  s_wifi_ie_sigs,
                                                                  POOM_FLOCK_DETECTOR_MAX_WIFI_IE_SIGS,
                                                                  &skipped);
    free(buf);

    if (s_wifi_ie_sig_count > 0U) {
        s_wifi_ie_sigs_from_sd = true;
        for (i = 0U; i < s_wifi_ie_sig_count; i++) {
            s_wifi_ie_sig_ptrs[i] = s_wifi_ie_sigs[i];
        }
        POOM_FLOCK_DETECTOR_PRINTF_I("loaded %u WiFi IE signatures from SD (%u skipped)",
                                     (unsigned)s_wifi_ie_sig_count, (unsigned)skipped);
    } else {
        POOM_FLOCK_DETECTOR_PRINTF_W("wifi_ie_sigs.txt present but produced 0 valid entries, "
                                     "falling back to compiled defaults");
    }
}

static void poom_flock_detector_load_signatures_(void) {
    sd_card_begin();
    s_sd_mounted = (sd_card_mount() == ESP_OK);

    if (!s_sd_mounted) {
        POOM_FLOCK_DETECTOR_PRINTF_I("SD card not available, using compiled-in signature defaults");
        return;
    }

    (void)sd_card_create_dir(POOM_FLOCK_DETECTOR_SD_DIR);
    poom_flock_detector_load_ble_names_();
    poom_flock_detector_load_wifi_ouis_();
    poom_flock_detector_load_wifi_ie_sigs_();
}

/* ------------------------------------------------------------------ */
/* Loot                                                                 */
/* ------------------------------------------------------------------ */

static void poom_flock_detector_json_escape_(const char *src, char *dst, size_t dst_cap) {
    size_t o = 0U;
    size_t i;

    if ((dst == NULL) || (dst_cap == 0U)) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }

    for (i = 0U; src[i] != '\0'; i++) {
        unsigned char c = (unsigned char)src[i];
        if ((c == '"') || (c == '\\')) {
            if ((o + 2U) >= dst_cap) {
                break;
            }
            dst[o++] = '\\';
            dst[o++] = (char)c;
        } else if (c < 0x20U) {
            if ((o + 1U) >= dst_cap) {
                break;
            }
            dst[o++] = ' '; /* control bytes: replace rather than \u-escape, keeps this tiny */
        } else {
            if ((o + 1U) >= dst_cap) {
                break;
            }
            dst[o++] = (char)c;
        }
    }
    dst[o] = '\0';
}

static const char *poom_flock_detector_radio_name_(poom_flock_detector_radio_t radio) {
    return (radio == POOM_FLOCK_DETECTOR_RADIO_BLE) ? "ble" : "wifi";
}

static void poom_flock_detector_write_loot_(const poom_flock_detector_detection_t *d) {
    char line[256];
    char label_esc[POOM_FLOCK_DETECTOR_LABEL_MAX_LEN * 2U];
    char reason_esc[64];
    int written;

    if (!s_sd_mounted) {
        return;
    }

    poom_flock_detector_json_escape_(d->label, label_esc, sizeof(label_esc));
    poom_flock_detector_json_escape_(d->reason, reason_esc, sizeof(reason_esc));

    written = snprintf(line, sizeof(line),
                       "{\"uptime_ms\":%u,\"radio\":\"%s\",\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\","
                       "\"label\":\"%s\",\"rssi\":%d,\"confidence\":%d,\"reason\":\"%s\"}\n",
                       (unsigned)(xTaskGetTickCount() * portTICK_PERIOD_MS),
                       poom_flock_detector_radio_name_(d->radio),
                       d->mac_address[0], d->mac_address[1], d->mac_address[2],
                       d->mac_address[3], d->mac_address[4], d->mac_address[5],
                       label_esc, d->rssi, (int)d->confidence, reason_esc);
    if ((written <= 0) || ((size_t)written >= sizeof(line))) {
        return;
    }

    (void)sd_card_append_to_file(POOM_FLOCK_DETECTOR_SD_LOOT, line);
}

/* ------------------------------------------------------------------ */
/* Emit                                                                 */
/* ------------------------------------------------------------------ */

/**
 * @brief Build a detection record and hand it to the queue.
 *
 * Safe to call from the WiFi promiscuous RX callback or the BLE GAP
 * callback: non-blocking (xQueueSend with zero timeout), and drops the
 * event rather than blocking those driver callback contexts if the drain
 * task has fallen behind and the queue is full.
 */
static void poom_flock_detector_emit_(poom_flock_detector_radio_t radio,
                                      const uint8_t mac[6],
                                      const char *label,
                                      int rssi,
                                      poom_flock_confidence_t confidence,
                                      const char *reason) {
    poom_flock_detector_detection_t d = {0};

    if (s_detect_queue == NULL) {
        return;
    }

    d.radio = radio;
    memcpy(d.mac_address, mac, 6U);
    if (label != NULL) {
        (void)snprintf(d.label, sizeof(d.label), "%s", label);
    }
    d.rssi = rssi;
    d.confidence = confidence;
    d.reason = reason;

    (void)xQueueSend(s_detect_queue, &d, 0);
}

/**
 * @brief Drain queued detections: loot write + user callback. Normal task
 *        context, so blocking SD/SPI I/O here is fine.
 */
static void poom_flock_detector_drain_task_(void *arg) {
    poom_flock_detector_detection_t d;
    (void)arg;

    while (true) {
        if (xQueueReceive(s_detect_queue, &d, portMAX_DELAY) != pdTRUE) {
            continue;
        }
        poom_flock_detector_write_loot_(&d);
        if (s_detect_callback != NULL) {
            s_detect_callback(d);
        }
    }
}

/* ------------------------------------------------------------------ */
/* BLE pipeline                                                        */
/* ------------------------------------------------------------------ */

static void poom_flock_detector_handle_gap_event_(esp_gap_ble_cb_event_t event_type,
                                                   esp_ble_gap_cb_param_t *param) {
    uint8_t *adv_name;
    uint8_t adv_name_len;
    uint8_t *mfg_data;
    uint8_t mfg_len;
    char name_buf[POOM_FLOCK_CORE_BLE_NAME_MAX_LEN];
    poom_flock_ble_match_t match;
    const poom_flock_ble_name_rule_t *rules;
    size_t rule_count;

    if (event_type != ESP_GAP_BLE_SCAN_RESULT_EVT) {
        return;
    }
    if ((param == NULL) || !s_ble_active) {
        return;
    }
    if (param->scan_rst.search_evt != ESP_GAP_SEARCH_INQ_RES_EVT) {
        return;
    }
    if (param->scan_rst.adv_data_len == 0U) {
        return;
    }

    memset(&match, 0, sizeof(match));

    adv_name_len = 0U;
    adv_name = esp_ble_resolve_adv_data(param->scan_rst.ble_adv, ESP_BLE_AD_TYPE_NAME_CMPL, &adv_name_len);
    if (adv_name == NULL) {
        adv_name = esp_ble_resolve_adv_data(param->scan_rst.ble_adv, ESP_BLE_AD_TYPE_NAME_SHORT, &adv_name_len);
    }

    if ((adv_name != NULL) && (adv_name_len > 0U)) {
        if (adv_name_len > (sizeof(name_buf) - 1U)) {
            adv_name_len = sizeof(name_buf) - 1U;
        }
        memcpy(name_buf, adv_name, adv_name_len);
        name_buf[adv_name_len] = '\0';

        if (s_ble_rule_count > 0U) {
            rules = s_ble_rules;
            rule_count = s_ble_rule_count;
        } else {
            rules = poom_flock_core_defaults_ble_name_rules(&rule_count);
        }

        if (poom_flock_core_ble_match_name_against(name_buf, rules, rule_count, &match)) {
            if (poom_flock_detector_seen_mark_new_(s_ble_seen, param->scan_rst.bda, (uint8_t)match.category)) {
                POOM_FLOCK_DETECTOR_PRINTF_I("BLE match: %s rssi=%d reason=%s",
                                             name_buf, param->scan_rst.rssi, match.reason);
                poom_flock_detector_emit_(POOM_FLOCK_DETECTOR_RADIO_BLE, param->scan_rst.bda,
                                          name_buf, param->scan_rst.rssi, match.confidence, match.reason);
            }
            return;
        }
    }

    if (s_ble_cfg.enable_company_id_match) {
        mfg_len = 0U;
        mfg_data = esp_ble_resolve_adv_data(param->scan_rst.ble_adv,
                                            ESP_BLE_AD_MANUFACTURER_SPECIFIC_TYPE, &mfg_len);
        if ((mfg_data != NULL) && (mfg_len >= 2U)) {
            uint16_t company_id = (uint16_t)mfg_data[0] | ((uint16_t)mfg_data[1] << 8);
            if (poom_flock_core_ble_match_company_id(company_id, &s_ble_cfg, &match)) {
                if (poom_flock_detector_seen_mark_new_(s_ble_seen, param->scan_rst.bda, (uint8_t)match.category)) {
                    POOM_FLOCK_DETECTOR_PRINTF_I("BLE company-id match: 0x%04x rssi=%d",
                                                 company_id, param->scan_rst.rssi);
                    poom_flock_detector_emit_(POOM_FLOCK_DETECTOR_RADIO_BLE, param->scan_rst.bda,
                                              (adv_name != NULL) ? name_buf : "",
                                              param->scan_rst.rssi, match.confidence, match.reason);
                }
            }
        }
    }
}

static bool poom_flock_detector_ble_start_(void) {
    poom_ble_gatt_client_scan_params_t scan_params;
    poom_ble_gatt_client_event_cb_t event_cb;

    memset(s_ble_seen, 0, sizeof(s_ble_seen));

    scan_params.remote_filter_service_uuid = poom_ble_gatt_client_default_service_uuid();
    scan_params.remote_filter_char_uuid = poom_ble_gatt_client_default_char_uuid();
    scan_params.notify_descr_uuid = poom_ble_gatt_client_default_notify_descr_uuid();
    scan_params.ble_scan_params = poom_ble_gatt_client_default_scan_params();
    poom_ble_gatt_client_set_scan_params(&scan_params);

    event_cb.handler_client_cb = NULL;
    event_cb.handler_gap_cb = poom_flock_detector_handle_gap_event_;
    poom_ble_gatt_client_set_callbacks(event_cb);

    poom_ble_gatt_client_start();
    s_ble_active = true;
    POOM_FLOCK_DETECTOR_PRINTF_I("BLE scan started");
    return true;
}

static void poom_flock_detector_ble_stop_(void) {
    s_ble_active = false;
    poom_ble_gatt_client_stop();
    memset(s_ble_seen, 0, sizeof(s_ble_seen));
    POOM_FLOCK_DETECTOR_PRINTF_I("BLE scan stopped");
}

/* ------------------------------------------------------------------ */
/* WiFi pipeline                                                       */
/* ------------------------------------------------------------------ */

static void IRAM_ATTR poom_flock_detector_wifi_rx_cb_(void *buf, wifi_promiscuous_pkt_type_t type) {
    wifi_promiscuous_pkt_t *pkt;
    poom_flock_wifi_tables_t tables;
    poom_flock_wifi_match_t match;

    if ((buf == NULL) || !s_wifi_active || (type != WIFI_PKT_MGMT)) {
        return;
    }

    pkt = (wifi_promiscuous_pkt_t *)buf;

    memset(&tables, 0, sizeof(tables));
    if (s_wifi_oui_count > 0U) {
        tables.oui_table = s_wifi_ouis;
        tables.oui_count = s_wifi_oui_count;
    }
    if (s_wifi_ie_sig_count > 0U) {
        tables.ie_sig_table = s_wifi_ie_sig_ptrs;
        tables.ie_sig_count = s_wifi_ie_sig_count;
    }

    memset(&match, 0, sizeof(match));
    if (!poom_flock_core_wifi_match_frame(pkt->payload, (size_t)pkt->rx_ctrl.sig_len,
                                          (int8_t)pkt->rx_ctrl.rssi, &s_wifi_cfg, &tables, &match)) {
        return;
    }

    if (!poom_flock_detector_seen_mark_new_(s_wifi_seen, match.mac, (uint8_t)match.type)) {
        return;
    }

    /* Deliberately not calling Serial/printf-heavy work or SD I/O from this
     * callback context in a hardware build would be safer via a queue, same
     * caveat poom_ble_tracker's GAP path already accepts; kept consistent
     * with that existing pattern in this codebase. */
    poom_flock_detector_emit_(POOM_FLOCK_DETECTOR_RADIO_WIFI, match.mac,
                              match.ssid, (int)pkt->rx_ctrl.rssi, match.confidence, match.reason);
}

static void poom_flock_detector_wifi_hop_task_(void *arg) {
    size_t idx = 0U;
    (void)arg;

    while (s_wifi_active) {
        (void)poom_wifi_ctrl_set_channel(s_wifi_channels[idx]);
        idx = (idx + 1U) % (sizeof(s_wifi_channels) / sizeof(s_wifi_channels[0]));
        vTaskDelay(pdMS_TO_TICKS(POOM_FLOCK_DETECTOR_WIFI_CHANNEL_DWELL_MS));
    }

    s_wifi_hop_task = NULL;
    vTaskDelete(NULL);
}

static bool poom_flock_detector_wifi_start_(void) {
    wifi_promiscuous_filter_t filter = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};

    memset(s_wifi_seen, 0, sizeof(s_wifi_seen));

    if (poom_wifi_ctrl_init_null() != ESP_OK) {
        POOM_FLOCK_DETECTOR_PRINTF_W("WiFi init (NULL mode) failed");
        return false;
    }

    (void)esp_wifi_set_promiscuous_filter(&filter);
    if (poom_wifi_ctrl_set_promiscuous_rx_cb(poom_flock_detector_wifi_rx_cb_) != ESP_OK) {
        POOM_FLOCK_DETECTOR_PRINTF_W("failed to set promiscuous RX callback");
        return false;
    }
    if (poom_wifi_ctrl_set_promiscuous(true) != ESP_OK) {
        POOM_FLOCK_DETECTOR_PRINTF_W("failed to enable promiscuous mode");
        return false;
    }

    s_wifi_active = true;

    if (xTaskCreate(poom_flock_detector_wifi_hop_task_, "poom_flock_wifi_hop", 3072, NULL, 4,
                    &s_wifi_hop_task) != pdPASS) {
        POOM_FLOCK_DETECTOR_PRINTF_W("failed to create channel-hop task");
        s_wifi_active = false;
        (void)poom_wifi_ctrl_set_promiscuous(false);
        return false;
    }

    POOM_FLOCK_DETECTOR_PRINTF_I("WiFi promiscuous sniffer started (receive-only)");
    return true;
}

static void poom_flock_detector_wifi_stop_(void) {
    s_wifi_active = false;
    (void)poom_wifi_ctrl_set_promiscuous(false);
    memset(s_wifi_seen, 0, sizeof(s_wifi_seen));
    POOM_FLOCK_DETECTOR_PRINTF_I("WiFi sniffer stopped");
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

void poom_flock_detector_register_detect_callback(poom_flock_detector_detect_cb_t cb) {
    s_detect_callback = cb;
}

void poom_flock_detector_start(void) {
    if (s_ble_active || s_wifi_active) {
        return;
    }

    poom_flock_detector_load_signatures_();

    if (s_detect_queue == NULL) {
        s_detect_queue = xQueueCreate(POOM_FLOCK_DETECTOR_QUEUE_DEPTH, sizeof(poom_flock_detector_detection_t));
    }
    if ((s_detect_queue != NULL) && (s_drain_task == NULL)) {
        if (xTaskCreate(poom_flock_detector_drain_task_, "poom_flock_drain", 4096, NULL, 3,
                        &s_drain_task) != pdPASS) {
            POOM_FLOCK_DETECTOR_PRINTF_W("failed to create drain task");
        }
    }

    (void)poom_flock_detector_ble_start_();
    (void)poom_flock_detector_wifi_start_();
}

void poom_flock_detector_stop(void) {
    if (s_ble_active) {
        poom_flock_detector_ble_stop_();
    }
    if (s_wifi_active) {
        poom_flock_detector_wifi_stop_();
    }

    if (s_drain_task != NULL) {
        vTaskDelete(s_drain_task);
        s_drain_task = NULL;
    }
    if (s_detect_queue != NULL) {
        vQueueDelete(s_detect_queue);
        s_detect_queue = NULL;
    }
}

bool poom_flock_detector_is_active(void) {
    return s_ble_active || s_wifi_active;
}

void poom_flock_detector_set_wifi_medium_tier(bool enable) {
    s_wifi_cfg.enable_medium_oui_wildcard = enable;
}

void poom_flock_detector_set_wifi_ssid_keyword(bool enable) {
    s_wifi_cfg.enable_ssid_keyword = enable;
}

void poom_flock_detector_set_ble_company_id(bool enable) {
    s_ble_cfg.enable_company_id_match = enable;
}

poom_flock_detector_status_t poom_flock_detector_get_status(void) {
    poom_flock_detector_status_t status = {0};
    size_t default_count = 0U;

    status.sd_mounted = s_sd_mounted;

    status.ble_names_from_sd = s_ble_rules_from_sd;
    if (s_ble_rules_from_sd) {
        status.ble_name_count = s_ble_rule_count;
    } else {
        (void)poom_flock_core_defaults_ble_name_rules(&default_count);
        status.ble_name_count = default_count;
    }

    status.wifi_ouis_from_sd = s_wifi_ouis_from_sd;
    if (s_wifi_ouis_from_sd) {
        status.wifi_oui_count = s_wifi_oui_count;
    } else {
        (void)poom_flock_core_defaults_wifi_ouis(&default_count);
        status.wifi_oui_count = default_count;
    }

    status.wifi_ie_sigs_from_sd = s_wifi_ie_sigs_from_sd;
    if (s_wifi_ie_sigs_from_sd) {
        status.wifi_ie_sig_count = s_wifi_ie_sig_count;
    } else {
        (void)poom_flock_core_defaults_wifi_ie_sigs(&default_count);
        status.wifi_ie_sig_count = default_count;
    }

    status.ble_active = s_ble_active;
    status.wifi_active = s_wifi_active;

    return status;
}
