// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

/**
 * @file poom_flock_core_defaults.h
 * @brief Compiled-in fallback signature tables.
 *
 * These are the tables used when no SD card is present, no signature file
 * exists on it, or a signature file fails to parse into at least one valid
 * entry. See README.md for full attribution of every entry.
 */

#ifndef POOM_FLOCK_CORE_DEFAULTS_H
#define POOM_FLOCK_CORE_DEFAULTS_H

#include "poom_flock_core_ble.h"
#include "poom_flock_core_wifi.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Get the compiled-in default BLE name rule table.
 * @param[out] out_count Number of entries.
 * @return Pointer to a static, read-only table.
 */
const poom_flock_ble_name_rule_t *poom_flock_core_defaults_ble_name_rules(size_t *out_count);

/**
 * @brief Get the compiled-in default WiFi OUI table.
 * @param[out] out_count Number of entries.
 * @return Pointer to a static, read-only table.
 */
const poom_flock_wifi_oui_entry_t *poom_flock_core_defaults_wifi_ouis(size_t *out_count);

/**
 * @brief Get the compiled-in default WiFi IE fingerprint table.
 * @param[out] out_count Number of entries.
 * @return Pointer to a static, read-only table of NUL-terminated signature strings.
 */
const char *const *poom_flock_core_defaults_wifi_ie_sigs(size_t *out_count);

#ifdef __cplusplus
}
#endif

#endif /* POOM_FLOCK_CORE_DEFAULTS_H */
