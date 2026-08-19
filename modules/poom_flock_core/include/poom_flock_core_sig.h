// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

/**
 * @file poom_flock_core_sig.h
 * @brief Parser for editable, SD-loadable signature list files.
 *
 * Line-oriented text format, shared conventions across all three list
 * types: blank lines and lines starting with '#' are ignored; a malformed
 * line is skipped (counted in *out_skipped_lines) rather than aborting the
 * whole parse — one bad line must never take down the rest of a file, and
 * a file that fails to yield any valid entries must never be mistaken for
 * "zero signatures is fine" by the caller (see each function's return
 * value: 0 means "nothing usable was parsed", and the app layer is
 * responsible for falling back to compiled-in defaults in that case —
 * this module never crashes or throws on malformed input, it just parses
 * what it can).
 *
 * ble_names.txt   — one rule per line: `keyword|category`
 *                   category one of: battery, penguin, pigvision, falcon, raven, other
 * wifi_ouis.txt   — one entry per line: `xx:xx:xx|label`  (label optional)
 * wifi_ie_sigs.txt — one fingerprint string per line, verbatim
 *                    (as produced by poom_flock_core_wifi_build_ie_signature)
 */

#ifndef POOM_FLOCK_CORE_SIG_H
#define POOM_FLOCK_CORE_SIG_H

#include "poom_flock_core_ble.h"
#include "poom_flock_core_wifi.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Parse a ble_names.txt buffer into a BLE name rule table.
 *
 * @param[in] text Buffer contents (need not be NUL-terminated).
 * @param[in] text_len Number of bytes in text.
 * @param[out] out Destination array.
 * @param[in] out_cap Capacity of out (max entries).
 * @param[out] out_skipped_lines Optional: count of malformed lines ignored.
 * @return Number of valid entries written to out (0 if none).
 */
size_t poom_flock_core_sig_parse_ble_names(const char *text, size_t text_len,
                                           poom_flock_ble_name_rule_t *out, size_t out_cap,
                                           size_t *out_skipped_lines);

/**
 * @brief Parse a wifi_ouis.txt buffer into a WiFi OUI table.
 *
 * @param[in] text Buffer contents (need not be NUL-terminated).
 * @param[in] text_len Number of bytes in text.
 * @param[out] out Destination array.
 * @param[in] out_cap Capacity of out (max entries).
 * @param[out] out_skipped_lines Optional: count of malformed lines ignored.
 * @return Number of valid entries written to out (0 if none).
 */
size_t poom_flock_core_sig_parse_wifi_ouis(const char *text, size_t text_len,
                                           poom_flock_wifi_oui_entry_t *out, size_t out_cap,
                                           size_t *out_skipped_lines);

/**
 * @brief Parse a wifi_ie_sigs.txt buffer into a fingerprint string table.
 *
 * @param[in] text Buffer contents (need not be NUL-terminated).
 * @param[in] text_len Number of bytes in text.
 * @param[out] out Destination array of fixed-size strings.
 * @param[in] out_cap Capacity of out (max entries).
 * @param[out] out_skipped_lines Optional: count of malformed/oversized lines ignored.
 * @return Number of valid entries written to out (0 if none).
 */
size_t poom_flock_core_sig_parse_wifi_ie_sigs(const char *text, size_t text_len,
                                              char out[][POOM_FLOCK_CORE_WIFI_IE_SIG_MAX_LEN],
                                              size_t out_cap,
                                              size_t *out_skipped_lines);

#ifdef __cplusplus
}
#endif

#endif /* POOM_FLOCK_CORE_SIG_H */
