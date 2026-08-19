// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

#include "poom_flock_core_ble.h"
#include "poom_flock_core_defaults.h"

#include <ctype.h>
#include <string.h>

/**
 * @brief Case-insensitive substring search (portable, no strcasestr dependency).
 */
static bool poom_flock_core_ble_contains_ci_(const char *haystack, const char *needle) {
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

poom_flock_ble_config_t poom_flock_core_ble_default_config(void) {
    poom_flock_ble_config_t cfg;
    cfg.enable_company_id_match = false;
    return cfg;
}

bool poom_flock_core_ble_match_name_against(const char *name,
                                            const poom_flock_ble_name_rule_t *rules,
                                            size_t rule_count,
                                            poom_flock_ble_match_t *out) {
    size_t i;

    if ((name == NULL) || (rules == NULL) || (out == NULL)) {
        return false;
    }

    for (i = 0U; i < rule_count; i++) {
        if (rules[i].keyword[0] == '\0') {
            continue;
        }
        if (poom_flock_core_ble_contains_ci_(name, rules[i].keyword)) {
            out->matched = true;
            out->category = rules[i].category;
            out->confidence = POOM_FLOCK_CONFIDENCE_HIGH;
            out->reason = "name_rule";
            return true;
        }
    }

    return false;
}

bool poom_flock_core_ble_match_name(const char *name, poom_flock_ble_match_t *out) {
    size_t count = 0U;
    const poom_flock_ble_name_rule_t *rules = poom_flock_core_defaults_ble_name_rules(&count);
    return poom_flock_core_ble_match_name_against(name, rules, count, out);
}

bool poom_flock_core_ble_match_company_id(uint16_t company_id,
                                          const poom_flock_ble_config_t *cfg,
                                          poom_flock_ble_match_t *out) {
    if ((cfg == NULL) || (out == NULL) || !cfg->enable_company_id_match) {
        return false;
    }

    if (company_id == POOM_FLOCK_CORE_BLE_COMPANY_ID_XUNTONG) {
        out->matched = true;
        out->category = POOM_FLOCK_BLE_CATEGORY_PENGUIN;
        out->confidence = POOM_FLOCK_CONFIDENCE_MEDIUM;
        out->reason = "company_id:0x09c8 (experimental, unverified provenance)";
        return true;
    }

    return false;
}
