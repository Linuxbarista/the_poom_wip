// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

#include "poom_flock_core_wifi.h"
#include "poom_flock_core_defaults.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#define POOM_FLOCK_WIFI_IE_TAG_SSID          (0U)
#define POOM_FLOCK_WIFI_IE_TAG_VENDOR        (221U)
#define POOM_FLOCK_WIFI_IE_VENDOR_TAKE_BYTES  (8U)
#define POOM_FLOCK_WIFI_TLV_RESYNC_MAX        (64U)
#define POOM_FLOCK_WIFI_MGMT_FIXED_PARAMS_LEN (12U) /* timestamp(8) + interval(2) + capability(2) */

static const char s_hex_digits[] = "0123456789abcdef";

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

static bool poom_flock_wifi_contains_ci_(const char *haystack, const char *needle) {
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

/** Bit 1 of the first octet set = locally-administered (randomized) address. */
static inline bool poom_flock_wifi_is_randomized_(const uint8_t mac[6]) {
    return (mac[0] & 0x02U) != 0U;
}

/* ------------------------------------------------------------------ */
/* Config / OUI matching                                               */
/* ------------------------------------------------------------------ */

poom_flock_wifi_config_t poom_flock_core_wifi_default_config(void) {
    poom_flock_wifi_config_t cfg;
    cfg.enable_medium_oui_wildcard = false;
    cfg.enable_ssid_keyword = false;
    cfg.rssi_min_dbm = POOM_FLOCK_CORE_WIFI_RSSI_MIN_DEFAULT;
    return cfg;
}

bool poom_flock_core_wifi_match_oui_against(const uint8_t mac[6],
                                            const poom_flock_wifi_oui_entry_t *table,
                                            size_t count) {
    size_t i;

    if ((mac == NULL) || (table == NULL)) {
        return false;
    }

    /* Fixed infrastructure devices never randomize their MAC; skip immediately. */
    if (poom_flock_wifi_is_randomized_(mac)) {
        return false;
    }

    for (i = 0U; i < count; i++) {
        if ((mac[0] == table[i].prefix[0]) &&
            (mac[1] == table[i].prefix[1]) &&
            (mac[2] == table[i].prefix[2])) {
            return true;
        }
    }
    return false;
}

bool poom_flock_core_wifi_match_oui(const uint8_t mac[6]) {
    size_t count = 0U;
    const poom_flock_wifi_oui_entry_t *table = poom_flock_core_defaults_wifi_ouis(&count);
    return poom_flock_core_wifi_match_oui_against(mac, table, count);
}

/* ------------------------------------------------------------------ */
/* IE TLV walking                                                      */
/* ------------------------------------------------------------------ */

/**
 * @brief Append a comma-separated fragment; fails (returns false) if it wouldn't fit.
 */
static bool poom_flock_wifi_sig_append_(char *out, size_t cap, size_t *pos, const char *part) {
    size_t part_len = strlen(part);

    if (*pos != 0U) {
        if ((*pos + 1U) >= cap) {
            return false;
        }
        out[(*pos)++] = ',';
    }
    if ((*pos + part_len) >= cap) {
        return false;
    }
    memcpy(out + *pos, part, part_len);
    *pos += part_len;
    out[*pos] = '\0';
    return true;
}

static bool poom_flock_wifi_sig_append_tag_(char *out, size_t cap, size_t *pos, uint8_t id) {
    char buf[8];
    (void)snprintf(buf, sizeof(buf), "%u", (unsigned)id);
    return poom_flock_wifi_sig_append_(out, cap, pos, buf);
}

static bool poom_flock_wifi_sig_append_vendor_(char *out, size_t cap, size_t *pos,
                                               const uint8_t *body, size_t elen) {
    char buf[4U + (POOM_FLOCK_WIFI_IE_VENDOR_TAKE_BYTES * 2U) + 1U];
    size_t take = (elen < POOM_FLOCK_WIFI_IE_VENDOR_TAKE_BYTES) ? elen : POOM_FLOCK_WIFI_IE_VENDOR_TAKE_BYTES;
    size_t i;

    buf[0] = '2';
    buf[1] = '2';
    buf[2] = '1';
    buf[3] = ':';
    for (i = 0U; i < take; i++) {
        buf[4U + (i * 2U)] = s_hex_digits[body[i] >> 4];
        buf[4U + (i * 2U) + 1U] = s_hex_digits[body[i] & 0x0FU];
    }
    buf[4U + (take * 2U)] = '\0';
    return poom_flock_wifi_sig_append_(out, cap, pos, buf);
}

bool poom_flock_core_wifi_build_ie_signature(const uint8_t *ies, size_t len,
                                             char *out, size_t out_cap,
                                             bool *out_complete) {
    size_t pos = 0U;
    size_t i = 0U;

    if (out_complete != NULL) {
        *out_complete = false;
    }
    if ((ies == NULL) || (len < 2U) || (out == NULL) || (out_cap < 2U)) {
        return false;
    }
    out[0] = '\0';

    while ((i + 2U) <= len) {
        uint8_t id = ies[i];
        size_t elen = (size_t)ies[i + 1U];

        if ((i + 2U + elen) > len) {
            /* Truncated/malformed TLV. Slide forward a bounded distance looking
             * for a header whose declared length actually fits — generic
             * defensive resync, not a fatal condition. */
            size_t resync_limit = i + 1U + POOM_FLOCK_WIFI_TLV_RESYNC_MAX;
            size_t resync_end = (resync_limit < (len - 1U)) ? resync_limit : (len - 1U);
            size_t j;
            bool found = false;

            for (j = i + 1U; j < resync_end; j++) {
                size_t cand_elen = (size_t)ies[j + 1U];
                if ((j + 2U + cand_elen) <= len) {
                    found = true;
                    break;
                }
            }
            if (found) {
                i = j;
                continue;
            }
            /* Can't recover — report what we built so far, marked incomplete. */
            return pos > 0U;
        }

        if (id == (uint8_t)POOM_FLOCK_WIFI_IE_TAG_SSID) {
            /* SSID content is not part of the hardware fingerprint. */
            i += 2U + elen;
            continue;
        }

        if ((id == (uint8_t)POOM_FLOCK_WIFI_IE_TAG_VENDOR) && (elen >= 4U)) {
            if (!poom_flock_wifi_sig_append_vendor_(out, out_cap, &pos, ies + i + 2U, elen)) {
                return pos > 0U;
            }
        } else {
            if (!poom_flock_wifi_sig_append_tag_(out, out_cap, &pos, id)) {
                return pos > 0U;
            }
        }
        i += 2U + elen;
    }

    if (out_complete != NULL) {
        *out_complete = (i == len);
    }
    return pos > 0U;
}

bool poom_flock_core_wifi_ie_signature_matches_any(const char *sig,
                                                   const char *const *table,
                                                   size_t count) {
    size_t i;

    if ((sig == NULL) || (table == NULL) || (sig[0] == '\0')) {
        return false;
    }
    for (i = 0U; i < count; i++) {
        if ((table[i] != NULL) && (strcmp(sig, table[i]) == 0)) {
            return true;
        }
    }
    return false;
}

bool poom_flock_core_wifi_ie_signature_is_primary(const char *sig) {
    size_t count = 0U;
    const char *const *table = poom_flock_core_defaults_wifi_ie_sigs(&count);
    return poom_flock_core_wifi_ie_signature_matches_any(sig, table, count);
}

/* ------------------------------------------------------------------ */
/* SSID extraction                                                     */
/* ------------------------------------------------------------------ */

/**
 * @brief Locate the first SSID IE (tag 0) in a management frame body.
 * @return 1 = wildcard (zero-length) SSID IE found, ssid_out set to "".
 *         0 = non-empty SSID IE found, ssid_out filled.
 *        -1 = no SSID IE found (truncated body or none present).
 */
static int poom_flock_wifi_first_ssid_ie_(const uint8_t *body, size_t len,
                                          char *ssid_out, size_t ssid_cap) {
    size_t i = 0U;

    while ((i + 2U) <= len) {
        uint8_t id = body[i];
        size_t elen = (size_t)body[i + 1U];

        if ((i + 2U + elen) > len) {
            break;
        }
        if (id == (uint8_t)POOM_FLOCK_WIFI_IE_TAG_SSID) {
            if ((ssid_out != NULL) && (ssid_cap > 0U)) {
                size_t n = elen;
                if (n > (ssid_cap - 1U)) {
                    n = ssid_cap - 1U;
                }
                if (elen > 0U) {
                    memcpy(ssid_out, body + i + 2U, n);
                }
                ssid_out[n] = '\0';
            }
            return (elen == 0U) ? 1 : 0;
        }
        i += 2U + elen;
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* Top-level frame matcher                                             */
/* ------------------------------------------------------------------ */

static void poom_flock_wifi_fill_match_(poom_flock_wifi_match_t *out,
                                        poom_flock_wifi_alert_type_t type,
                                        poom_flock_confidence_t confidence,
                                        poom_flock_wifi_frame_kind_t frame_kind,
                                        const uint8_t addr2[6],
                                        const char *ssid,
                                        const char *reason) {
    memset(out, 0, sizeof(*out));
    out->matched = true;
    out->type = type;
    out->confidence = confidence;
    out->frame_kind = frame_kind;
    memcpy(out->mac, addr2, 6U);
    if (ssid != NULL) {
        (void)snprintf(out->ssid, sizeof(out->ssid), "%s", ssid);
    }
    out->reason = reason;
}

bool poom_flock_core_wifi_match_frame(const uint8_t *frame, size_t frame_len,
                                      int8_t rssi_dbm,
                                      const poom_flock_wifi_config_t *cfg,
                                      const poom_flock_wifi_tables_t *tables,
                                      poom_flock_wifi_match_t *out) {
    poom_flock_wifi_config_t default_cfg;
    const poom_flock_wifi_oui_entry_t *oui_table;
    size_t oui_count;
    const char *const *ie_sig_table;
    size_t ie_sig_count;
    uint8_t fc0;
    uint8_t ftype;
    uint8_t subtype;
    const uint8_t *addr2;
    poom_flock_wifi_frame_kind_t frame_kind;
    const uint8_t *body = NULL;
    size_t body_len = 0U;

    if ((frame == NULL) || (out == NULL) || (frame_len < POOM_FLOCK_CORE_WIFI_MAC_HDR_LEN)) {
        return false;
    }

    if (cfg == NULL) {
        default_cfg = poom_flock_core_wifi_default_config();
        cfg = &default_cfg;
    }
    if (rssi_dbm < cfg->rssi_min_dbm) {
        return false;
    }

    if ((tables != NULL) && (tables->oui_table != NULL) && (tables->oui_count > 0U)) {
        oui_table = tables->oui_table;
        oui_count = tables->oui_count;
    } else {
        oui_table = poom_flock_core_defaults_wifi_ouis(&oui_count);
    }
    if ((tables != NULL) && (tables->ie_sig_table != NULL) && (tables->ie_sig_count > 0U)) {
        ie_sig_table = tables->ie_sig_table;
        ie_sig_count = tables->ie_sig_count;
    } else {
        ie_sig_table = poom_flock_core_defaults_wifi_ie_sigs(&ie_sig_count);
    }

    fc0 = frame[0];
    ftype = (fc0 >> 2) & 0x03U;
    subtype = (fc0 >> 4) & 0x0FU;
    addr2 = frame + 10; /* transmitter address */

    if (ftype != 0U) {
        return false; /* only management frames carry the signals we match on */
    }

    frame_kind = POOM_FLOCK_WIFI_FRAME_OTHER;
    if (subtype == 4U) {
        frame_kind = POOM_FLOCK_WIFI_FRAME_PROBE_REQ;
        body = frame + POOM_FLOCK_CORE_WIFI_MAC_HDR_LEN;
        body_len = frame_len - POOM_FLOCK_CORE_WIFI_MAC_HDR_LEN;
    } else if ((subtype == 5U) || (subtype == 8U)) {
        frame_kind = (subtype == 5U) ? POOM_FLOCK_WIFI_FRAME_PROBE_RESP : POOM_FLOCK_WIFI_FRAME_BEACON;
        if (frame_len > (POOM_FLOCK_CORE_WIFI_MAC_HDR_LEN + POOM_FLOCK_WIFI_MGMT_FIXED_PARAMS_LEN)) {
            body = frame + POOM_FLOCK_CORE_WIFI_MAC_HDR_LEN + POOM_FLOCK_WIFI_MGMT_FIXED_PARAMS_LEN;
            body_len = frame_len - POOM_FLOCK_CORE_WIFI_MAC_HDR_LEN - POOM_FLOCK_WIFI_MGMT_FIXED_PARAMS_LEN;
        }
    } else {
        return false;
    }

    if (frame_kind == POOM_FLOCK_WIFI_FRAME_PROBE_REQ) {
        char ssid_buf[POOM_FLOCK_CORE_WIFI_SSID_MAX_LEN] = {0};
        int ssid_state = (body_len > 0U) ? poom_flock_wifi_first_ssid_ie_(body, body_len, ssid_buf, sizeof(ssid_buf)) : -1;

        /* CVE-2025-59409: directed probe naming the hardcoded dev credential SSID.
         * Independent of OUI — the credential string itself is the signal. */
        if ((ssid_state == 0) && (strcmp(ssid_buf, POOM_FLOCK_CORE_WIFI_CVE_2025_59409_SSID) == 0)) {
            poom_flock_wifi_fill_match_(out, POOM_FLOCK_WIFI_ALERT_CVE_2025_59409_SSID,
                                        POOM_FLOCK_CONFIDENCE_HIGH, frame_kind, addr2, ssid_buf,
                                        "probe_req_ssid:test_flck (CVE-2025-59409)");
            return true;
        }

        if (poom_flock_core_wifi_match_oui_against(addr2, oui_table, oui_count) && (ssid_state == 1)) {
            char sig[POOM_FLOCK_CORE_WIFI_IE_SIG_MAX_LEN];
            bool complete = false;
            bool have_sig = poom_flock_core_wifi_build_ie_signature(body, body_len, sig, sizeof(sig), &complete);

            if ((!have_sig || !complete) && (body_len > 4U)) {
                /* Some drivers include the 4-byte FCS trailer in sig_len; retry without it. */
                bool complete2 = false;
                char sig2[POOM_FLOCK_CORE_WIFI_IE_SIG_MAX_LEN];
                if (poom_flock_core_wifi_build_ie_signature(body, body_len - 4U, sig2, sizeof(sig2), &complete2)) {
                    if (!have_sig || (complete2 && !complete)) {
                        memcpy(sig, sig2, sizeof(sig));
                        have_sig = true;
                    }
                }
            }

            if (have_sig && poom_flock_core_wifi_ie_signature_matches_any(sig, ie_sig_table, ie_sig_count)) {
                poom_flock_wifi_fill_match_(out, POOM_FLOCK_WIFI_ALERT_OUI_PROBE_IE_SIG,
                                            POOM_FLOCK_CONFIDENCE_HIGH, frame_kind, addr2, NULL,
                                            "oui_wildcard_probe_ie_sig");
                return true;
            }

            if (cfg->enable_medium_oui_wildcard) {
                poom_flock_wifi_fill_match_(out, POOM_FLOCK_WIFI_ALERT_OUI_WILDCARD_PROBE,
                                            POOM_FLOCK_CONFIDENCE_MEDIUM, frame_kind, addr2, NULL,
                                            "oui_wildcard_probe (no fingerprint match, opt-in tier)");
                return true;
            }
        }
    }

    if (cfg->enable_ssid_keyword && (body_len > 0U)) {
        char ssid_buf[POOM_FLOCK_CORE_WIFI_SSID_MAX_LEN] = {0};
        int ssid_state = poom_flock_wifi_first_ssid_ie_(body, body_len, ssid_buf, sizeof(ssid_buf));

        if ((ssid_state == 0) &&
            (poom_flock_wifi_contains_ci_(ssid_buf, "flock") ||
             poom_flock_wifi_contains_ci_(ssid_buf, "falcon") ||
             poom_flock_wifi_contains_ci_(ssid_buf, "raven"))) {
            poom_flock_wifi_fill_match_(out, POOM_FLOCK_WIFI_ALERT_SSID_KEYWORD,
                                        POOM_FLOCK_CONFIDENCE_LOW, frame_kind, addr2, ssid_buf,
                                        "ssid_keyword (opt-in tier)");
            return true;
        }
    }

    return false;
}
