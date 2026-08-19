// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

/**
 * @file poom_flock_core_wifi.h
 * @brief Pure-C passive 802.11 frame matching for Flock Safety WiFi hardware.
 *
 * Takes a raw 802.11 MAC frame (starting at the frame-control field, as
 * delivered by an ESP-IDF WiFi promiscuous RX callback) and reports whether
 * it looks like Flock Safety infrastructure. Receive-only by construction:
 * this module never builds or emits a frame, only parses one that was
 * already received over the air.
 *
 * Methodology ported from colonelpanichacks/flock-you (main.cpp, WiFi
 * branch), the actively-maintained descendant of the tool credited in the
 * original "Flock You" Pineapple Pager payload. See README.md for the full
 * writeup and attribution of every signature below.
 */

#ifndef POOM_FLOCK_CORE_WIFI_H
#define POOM_FLOCK_CORE_WIFI_H

#include "poom_flock_core_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define POOM_FLOCK_CORE_WIFI_MAC_HDR_LEN     (24U)
#define POOM_FLOCK_CORE_WIFI_SSID_MAX_LEN    (33U)
#define POOM_FLOCK_CORE_WIFI_IE_SIG_MAX_LEN  (128U)
#define POOM_FLOCK_CORE_WIFI_RSSI_MIN_DEFAULT ((int8_t)-95)

/** CVE-2025-59409 (NVD-confirmed): Flock Falcon/Sparrow firmware ships a
 *  hardcoded development WiFi credential, username "test_flck", in
 *  cleartext. A directed probe request naming this SSID is a normal,
 *  passively-observable 802.11 behavior (the target SSID of a directed
 *  probe is always sent in cleartext) — matching on it is our own
 *  inference from the CVE, not something the CVE writeup itself claims
 *  is broadcast. */
#define POOM_FLOCK_CORE_WIFI_CVE_2025_59409_SSID "test_flck"

typedef enum {
    POOM_FLOCK_WIFI_FRAME_OTHER = 0,
    POOM_FLOCK_WIFI_FRAME_PROBE_REQ,
    POOM_FLOCK_WIFI_FRAME_PROBE_RESP,
    POOM_FLOCK_WIFI_FRAME_BEACON,
} poom_flock_wifi_frame_kind_t;

typedef enum {
    POOM_FLOCK_WIFI_ALERT_NONE = 0,
    /** OUI(addr2) + wildcard-SSID Probe Request + exact vendor-IE fingerprint.
     *  HIGH: the field-validated primary detection path. */
    POOM_FLOCK_WIFI_ALERT_OUI_PROBE_IE_SIG,
    /** OUI(addr2) + wildcard-SSID Probe Request, fingerprint did not match.
     *  MEDIUM, off by default: upstream removed this as a standalone alert
     *  (superseded by the IE-gated path above) due to false-positive risk;
     *  kept here only as an opt-in fallback for hardware whose fingerprint
     *  differs from the one drive-tested signature we have. */
    POOM_FLOCK_WIFI_ALERT_OUI_WILDCARD_PROBE,
    /** Directed Probe Request naming the CVE-2025-59409 credential SSID. HIGH. */
    POOM_FLOCK_WIFI_ALERT_CVE_2025_59409_SSID,
    /** SSID (any frame kind) contains a Flock-family keyword. LOW, off by default. */
    POOM_FLOCK_WIFI_ALERT_SSID_KEYWORD,
} poom_flock_wifi_alert_type_t;

typedef struct {
    /** Enable POOM_FLOCK_WIFI_ALERT_OUI_WILDCARD_PROBE. Default false. */
    bool enable_medium_oui_wildcard;
    /** Enable POOM_FLOCK_WIFI_ALERT_SSID_KEYWORD. Default false. */
    bool enable_ssid_keyword;
    /** Frames weaker than this are ignored outright. Default -95 dBm. */
    int8_t rssi_min_dbm;
} poom_flock_wifi_config_t;

typedef struct {
    bool matched;
    poom_flock_wifi_alert_type_t type;
    poom_flock_confidence_t confidence;
    poom_flock_wifi_frame_kind_t frame_kind;
    uint8_t mac[6]; /**< addr2 (transmitter) of the matched frame. */
    char ssid[POOM_FLOCK_CORE_WIFI_SSID_MAX_LEN]; /**< Populated for SSID-bearing alerts. */
    const char *reason;
} poom_flock_wifi_match_t;

#define POOM_FLOCK_CORE_WIFI_OUI_LABEL_MAX_LEN (32U)

/**
 * @brief One WiFi OUI table entry: 3-byte prefix + human-readable label.
 *
 * label is a fixed-size array (not a pointer) so entries parsed from an
 * SD-loaded signature file own their storage the same way compiled-in
 * defaults do, and both can live in one table type.
 */
typedef struct {
    uint8_t prefix[3];
    char label[POOM_FLOCK_CORE_WIFI_OUI_LABEL_MAX_LEN];
} poom_flock_wifi_oui_entry_t;

/**
 * @brief Active signature tables to match against.
 *
 * NULL entries (or zero counts) mean "use the compiled-in default table
 * for this list" — this is how poom_flock_core_wifi_match_frame() supports
 * both the no-SD-card path and an SD-loaded override with the same code.
 */
typedef struct {
    const poom_flock_wifi_oui_entry_t *oui_table;
    size_t oui_count;
    const char *const *ie_sig_table;
    size_t ie_sig_count;
} poom_flock_wifi_tables_t;

/**
 * @brief Build the default WiFi matching configuration.
 * @return Config with both opt-in tiers disabled and rssi_min_dbm = -95.
 */
poom_flock_wifi_config_t poom_flock_core_wifi_default_config(void);

/**
 * @brief Check a MAC address against an explicit OUI table.
 *
 * Skips locally-administered (randomized) addresses immediately: fixed
 * infrastructure hardware does not randomize, so bit 1 of the first octet
 * being set can never legitimately match a real OUI here. Ported from
 * matchOuiRaw() in colonelpanichacks/flock-you main.cpp.
 *
 * @param[in] mac 6-byte MAC address.
 * @param[in] table OUI table to check against.
 * @param[in] count Number of entries in table.
 * @return true if the first 3 octets match an entry.
 */
bool poom_flock_core_wifi_match_oui_against(const uint8_t mac[6],
                                            const poom_flock_wifi_oui_entry_t *table,
                                            size_t count);

/**
 * @brief Check a MAC address against the compiled-in default Flock OUI table.
 * @param[in] mac 6-byte MAC address.
 * @return true if the first 3 octets match a known Flock OUI.
 */
bool poom_flock_core_wifi_match_oui(const uint8_t mac[6]);

/**
 * @brief Walk 802.11 information elements and build a comma-separated
 *        fingerprint string (SSID IE skipped, vendor IE 221 payload hex
 *        encoded, other tags recorded as decimal IDs).
 *
 * Bounds-checked: never reads past `len`. On a malformed/truncated TLV run
 * this stops and reports what it built so far via *out_complete = false,
 * rather than reading out of bounds or crashing — this is intentionally
 * simpler than upstream's frame-corruption-specific "phantom overflow"
 * heuristics (those compensate for an Arduino/ESP32-S3 USB-CDC driver
 * sig_len quirk documented in their source; POOM reads frames straight
 * from ESP-IDF's native promiscuous callback, a different code path where
 * that specific corruption class doesn't apply).
 *
 * @param[in] ies Pointer to the first IE tag byte.
 * @param[in] len Number of bytes available at ies.
 * @param[out] out Destination buffer for the comma-separated signature.
 * @param[in] out_cap Capacity of out, including the NUL terminator.
 * @param[out] out_complete Set true iff every byte in [ies, ies+len) was consumed cleanly.
 * @return true if at least one IE contributed to the signature.
 */
bool poom_flock_core_wifi_build_ie_signature(const uint8_t *ies, size_t len,
                                             char *out, size_t out_cap,
                                             bool *out_complete);

/**
 * @brief Match the primary field-validated Flock probe-request IE fingerprint.
 *
 * The exact string below is ported verbatim from
 * FLOCK_PROBE_IE_SIG_PRIMARY in colonelpanichacks/flock-you main.cpp:
 * IE tags 2 (Supported Rates), 12 (unknown/reserved), 127 (Extended
 * Capabilities), then two vendor IEs (221) — the first with OUI 50:6f:9a
 * (Lite-On's WCBN3510A WiFi/BT stack, matching the hardware teardown
 * research your original payload's README already cites), the second
 * with OUI 00:50:f2 (Microsoft/WFA WMM) and payload 08000000. This exact
 * sequence is what the upstream author drive-tested to zero false
 * positives; I have not independently re-driven-tested it, only ported it.
 *
 * @param[in] sig Fingerprint string from poom_flock_core_wifi_build_ie_signature().
 * @param[in] table Table of known-good signature strings to compare against.
 * @param[in] count Number of entries in table.
 * @return true if sig exactly matches any entry in table.
 */
bool poom_flock_core_wifi_ie_signature_matches_any(const char *sig,
                                                   const char *const *table,
                                                   size_t count);

/**
 * @brief Match against the compiled-in default IE fingerprint table.
 * @param[in] sig Fingerprint string from poom_flock_core_wifi_build_ie_signature().
 * @return true if it matches the known-good primary signature exactly.
 */
bool poom_flock_core_wifi_ie_signature_is_primary(const char *sig);

/**
 * @brief Match a full raw 802.11 frame against all configured WiFi tiers.
 *
 * @param[in] frame Raw frame starting at the frame-control field (as delivered
 *                   by an ESP-IDF WiFi promiscuous RX callback payload).
 * @param[in] frame_len Number of bytes available at frame.
 * @param[in] rssi_dbm Signal strength as reported by the driver.
 * @param[in] cfg Matching configuration. NULL uses the default config.
 * @param[in] tables Active signature tables. NULL (or NULL/zero-count members)
 *                    falls back to compiled-in defaults for that list.
 * @param[out] out Match result. Untouched if no match / below rssi_min_dbm.
 * @return true if any enabled tier matched.
 */
bool poom_flock_core_wifi_match_frame(const uint8_t *frame, size_t frame_len,
                                      int8_t rssi_dbm,
                                      const poom_flock_wifi_config_t *cfg,
                                      const poom_flock_wifi_tables_t *tables,
                                      poom_flock_wifi_match_t *out);

#ifdef __cplusplus
}
#endif

#endif /* POOM_FLOCK_CORE_WIFI_H */
