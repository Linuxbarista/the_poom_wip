// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

#ifndef POOM_FLOCK_DETECTOR_H
#define POOM_FLOCK_DETECTOR_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define POOM_FLOCK_DETECTOR_NAME_MAX_LEN (32U)

/**
 * @brief Identify the Flock Safety device family a detection belongs to.
 */
typedef enum {
    POOM_FLOCK_DETECTOR_CATEGORY_BATTERY = 0, /**< Flock FS Ext Battery. */
    POOM_FLOCK_DETECTOR_CATEGORY_PENGUIN,     /**< Flock Penguin backup battery. */
    POOM_FLOCK_DETECTOR_CATEGORY_PIGVISION,   /**< Pigvision device. */
    POOM_FLOCK_DETECTOR_CATEGORY_OTHER,       /**< Other Flock-named BLE device. */
} poom_flock_detector_category_t;

/**
 * @brief Store one Flock Safety BLE detection.
 */
typedef struct {
    uint8_t mac_address[6];
    char name[POOM_FLOCK_DETECTOR_NAME_MAX_LEN];
    int rssi;
    poom_flock_detector_category_t category;
} poom_flock_detector_detection_t;

/**
 * @brief Describe a MAC OUI fingerprint entry for Flock-related hardware.
 *
 * Reserved for future WiFi-based detection (Flock Falcon cameras, LTE modems,
 * and system-on-module boards do not advertise over BLE).
 */
typedef struct {
    uint8_t prefix[3];
    const char *vendor_tag;
    const char *description;
} poom_flock_detector_oui_entry_t;

/**
 * @brief Define detection callback type.
 */
typedef void (*poom_flock_detector_detect_cb_t)(poom_flock_detector_detection_t detection);

/**
 * @brief Register detection callback to receive Flock BLE detections.
 * @param[in] cb Callback function pointer.
 */
void poom_flock_detector_register_detect_callback(poom_flock_detector_detect_cb_t cb);

/**
 * @brief Start Flock BLE scanning pipeline.
 */
void poom_flock_detector_start(void);

/**
 * @brief Stop Flock BLE scanning pipeline.
 */
void poom_flock_detector_stop(void);

/**
 * @brief Check if the Flock BLE scanner is active.
 * @return true when scanning is active, false otherwise.
 */
bool poom_flock_detector_is_active(void);

/**
 * @brief Look up a MAC address against the known Flock-related OUI table.
 * @param[in] mac_address 6-byte MAC address matched against the first 3 octets.
 * @return Pointer to the matching OUI entry, or NULL when unmatched.
 */
const poom_flock_detector_oui_entry_t *poom_flock_detector_match_oui(const uint8_t mac_address[6]);

#ifdef __cplusplus
}
#endif

#endif /* POOM_FLOCK_DETECTOR_H */
