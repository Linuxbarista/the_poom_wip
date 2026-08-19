// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

/**
 * @file poom_flock_core_ble.h
 * @brief Pure-C BLE advertisement matching for Flock Safety devices.
 *
 * Matching is on already-decoded advertisement fields (name string, parsed
 * manufacturer company ID) rather than raw AD bytes: AD-structure parsing
 * (esp_ble_resolve_adv_data) is already provided by ESP-IDF/poom_ble_gatt_client
 * on-device, so this layer stays hardware-independent and host-testable.
 */

#ifndef POOM_FLOCK_CORE_BLE_H
#define POOM_FLOCK_CORE_BLE_H

#include "poom_flock_core_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define POOM_FLOCK_CORE_BLE_NAME_MAX_LEN (32U)

/** @brief BT SIG company ID for XUNTONG, per Will Greenberg's public
 *  research (credited by the original "Flock You" Pineapple Pager payload
 *  this module descends from) as associated with Flock Penguin battery
 *  packs. NOT independently re-verified against a primary source in this
 *  port, and NOT wired into the actively-maintained colonelpanichacks
 *  BLE detector either — treat matches on this as experimental. */
#define POOM_FLOCK_CORE_BLE_COMPANY_ID_XUNTONG (0x09C8U)

typedef enum {
    POOM_FLOCK_BLE_CATEGORY_BATTERY = 0, /**< "FS Ext Battery" name match. */
    POOM_FLOCK_BLE_CATEGORY_PENGUIN,     /**< "Penguin*" name match, or company ID (experimental). */
    POOM_FLOCK_BLE_CATEGORY_PIGVISION,   /**< "Pigvision" name match. */
    POOM_FLOCK_BLE_CATEGORY_FALCON,      /**< "Falcon" name match. */
    POOM_FLOCK_BLE_CATEGORY_RAVEN,       /**< "Raven" name match (ShotSpotter). */
    POOM_FLOCK_BLE_CATEGORY_OTHER,       /**< Other "*flock*" name match. */
} poom_flock_ble_category_t;

/**
 * @brief One name-keyword matching rule.
 *
 * Rule tables are evaluated in order, first match wins — this lets a rule
 * list put specific categories (e.g. "fs ext battery") ahead of broader
 * fallbacks (e.g. "flock") exactly like the original payload.sh's
 * if/elif cascade. Compiled-in defaults live in poom_flock_core_defaults.c;
 * an SD-loaded rule list (parsed by poom_flock_core_sig) is just another
 * table of this same type.
 */
typedef struct {
    char keyword[POOM_FLOCK_CORE_BLE_NAME_MAX_LEN];
    poom_flock_ble_category_t category;
} poom_flock_ble_name_rule_t;

/**
 * @brief Runtime toggles for BLE matching tiers.
 */
typedef struct {
    /** Match BT SIG company ID 0x09C8 (XUNTONG) as an experimental,
     *  separately-labeled Penguin candidate signal. Off by default: this
     *  provenance could not be verified against a primary source. */
    bool enable_company_id_match;
} poom_flock_ble_config_t;

/**
 * @brief One BLE match result.
 */
typedef struct {
    bool matched;
    poom_flock_ble_category_t category;
    poom_flock_confidence_t confidence;
    const char *reason; /**< Static string describing which signature fired. */
} poom_flock_ble_match_t;

/**
 * @brief Build the default BLE matching configuration.
 *
 * @return Config with enable_company_id_match = false.
 */
poom_flock_ble_config_t poom_flock_core_ble_default_config(void);

/**
 * @brief Match a resolved BLE advertising name against an explicit rule table.
 *
 * @param[in] name Null-terminated advertising name (Complete or Shortened Local Name).
 * @param[in] rules Rule table, evaluated in order.
 * @param[in] rule_count Number of entries in rules.
 * @param[out] out Match result. Untouched if no match.
 * @return true when a rule keyword matched.
 */
bool poom_flock_core_ble_match_name_against(const char *name,
                                            const poom_flock_ble_name_rule_t *rules,
                                            size_t rule_count,
                                            poom_flock_ble_match_t *out);

/**
 * @brief Match a resolved BLE advertising name against the compiled-in default rules.
 *
 * Order mirrors the original payload.sh: FS Ext Battery / Penguin / Pigvision
 * are checked as specific categories before the generic "flock" fallback.
 * "Falcon" and "Raven" are additions confirmed current in the
 * actively-maintained colonelpanichacks BLE "flock" detector preset
 * (names: Flock, Falcon, Raven) — the original payload only checked "flock".
 *
 * Equivalent to poom_flock_core_ble_match_name_against() with the table
 * from poom_flock_core_defaults_ble_name_rules().
 *
 * @param[in] name Null-terminated advertising name.
 * @param[out] out Match result. Untouched if no match.
 * @return true when a name pattern matched.
 */
bool poom_flock_core_ble_match_name(const char *name, poom_flock_ble_match_t *out);

/**
 * @brief Match an already-parsed BLE manufacturer company ID.
 *
 * @param[in] company_id Little-endian company ID as decoded from AD type 0xFF.
 * @param[in] cfg Config; if enable_company_id_match is false this always returns false.
 * @param[out] out Match result. Untouched if no match.
 * @return true when the company ID matched and the check is enabled.
 */
bool poom_flock_core_ble_match_company_id(uint16_t company_id,
                                          const poom_flock_ble_config_t *cfg,
                                          poom_flock_ble_match_t *out);

#ifdef __cplusplus
}
#endif

#endif /* POOM_FLOCK_CORE_BLE_H */
