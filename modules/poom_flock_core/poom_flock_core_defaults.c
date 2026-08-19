// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

#include "poom_flock_core_defaults.h"

/*
 * BLE name rules — ported from the original "Flock You" WiFi Pineapple
 * Pager payload (hak5/wifipineapplepager-payloads,
 * library/user/reconnaissance/Flock_Detect/payload.sh), with "falcon" and
 * "raven" added: both are confirmed current in the actively-maintained
 * colonelpanichacks/oui-spy-unified-blue BLE "flock" preset
 * (src/raw/blesniff.cpp: names ['Flock','Falcon','Raven']), which the
 * original payload's own name list did not cover. Order matters — first
 * match wins, so specific device families are listed before the generic
 * "flock" fallback.
 */
static const poom_flock_ble_name_rule_t s_default_ble_name_rules[] = {
    {.keyword = "fs ext battery", .category = POOM_FLOCK_BLE_CATEGORY_BATTERY},
    {.keyword = "penguin", .category = POOM_FLOCK_BLE_CATEGORY_PENGUIN},
    {.keyword = "pigvision", .category = POOM_FLOCK_BLE_CATEGORY_PIGVISION},
    {.keyword = "falcon", .category = POOM_FLOCK_BLE_CATEGORY_FALCON},
    {.keyword = "raven", .category = POOM_FLOCK_BLE_CATEGORY_RAVEN},
    {.keyword = "flock", .category = POOM_FLOCK_BLE_CATEGORY_OTHER},
};

/*
 * WiFi OUI table — the first 31 entries are ported verbatim from
 * target_ouis[] in colonelpanichacks/flock-you main.cpp (WiFi branch,
 * commit current as of this port), the actively-maintained descendant of
 * the tool the original payload's README already credits. That project
 * drive-tested these against real deployments; see this module's README
 * for the confidence caveats around how they're used (gated behind the IE
 * fingerprint, not used as a standalone alert).
 *
 * The 32nd entry, b4:1e:52, is not in that list. It's included separately
 * because it's independently corroborated across three sources as
 * Flock-Safety-specific (not a shared chipset vendor range): the
 * oui-spy-unified-blue detector's own "FLOCK SAFETY" vendor DB entry,
 * the JakeSwiz/flock-you-wifi-recon README, and a field report in
 * colonelpanichacks/flock-you issue #28. It has not been drive-tested by
 * the upstream project the way the other 31 have.
 */
static const poom_flock_wifi_oui_entry_t s_default_wifi_ouis[] = {
    {.prefix = {0x70, 0xC9, 0x4E}, .label = "flock_wifi_oui"},
    {.prefix = {0x3C, 0x91, 0x80}, .label = "flock_wifi_oui"},
    {.prefix = {0xD8, 0xF3, 0xBC}, .label = "flock_wifi_oui"},
    {.prefix = {0x80, 0x30, 0x49}, .label = "flock_wifi_oui"},
    {.prefix = {0xB8, 0x35, 0x32}, .label = "flock_wifi_oui"},
    {.prefix = {0x14, 0x5A, 0xFC}, .label = "flock_wifi_oui"},
    {.prefix = {0x74, 0x4C, 0xA1}, .label = "flock_wifi_oui"},
    {.prefix = {0x08, 0x3A, 0x88}, .label = "flock_wifi_oui"},
    {.prefix = {0x9C, 0x2F, 0x9D}, .label = "flock_wifi_oui"},
    {.prefix = {0xC0, 0x35, 0x32}, .label = "flock_wifi_oui"},
    {.prefix = {0x94, 0x08, 0x53}, .label = "flock_wifi_oui"},
    {.prefix = {0xE4, 0xAA, 0xEA}, .label = "flock_wifi_oui"},
    {.prefix = {0xF4, 0x6A, 0xDD}, .label = "flock_wifi_oui"},
    {.prefix = {0xF8, 0xA2, 0xD6}, .label = "flock_wifi_oui"},
    {.prefix = {0x24, 0xB2, 0xB9}, .label = "flock_wifi_oui"},
    {.prefix = {0x00, 0xF4, 0x8D}, .label = "flock_wifi_oui"},
    {.prefix = {0xD0, 0x39, 0x57}, .label = "flock_wifi_oui"},
    {.prefix = {0xE8, 0xD0, 0xFC}, .label = "flock_wifi_oui"},
    {.prefix = {0xE0, 0x4F, 0x43}, .label = "flock_wifi_oui"},
    {.prefix = {0xB8, 0x1E, 0xA4}, .label = "flock_wifi_oui"},
    {.prefix = {0x70, 0x08, 0x94}, .label = "flock_wifi_oui"},
    {.prefix = {0x58, 0x8E, 0x81}, .label = "flock_wifi_oui"},
    {.prefix = {0xEC, 0x1B, 0xBD}, .label = "flock_wifi_oui"},
    {.prefix = {0x3C, 0x71, 0xBF}, .label = "flock_wifi_oui"},
    {.prefix = {0x58, 0x00, 0xE3}, .label = "flock_wifi_oui"},
    {.prefix = {0x90, 0x35, 0xEA}, .label = "flock_wifi_oui"},
    {.prefix = {0x5C, 0x93, 0xA2}, .label = "flock_wifi_oui"},
    {.prefix = {0x64, 0x6E, 0x69}, .label = "flock_wifi_oui"},
    {.prefix = {0x48, 0x27, 0xEA}, .label = "flock_wifi_oui"},
    {.prefix = {0xA4, 0xCF, 0x12}, .label = "flock_wifi_oui"},
    {.prefix = {0x82, 0x6B, 0xF2}, .label = "flock_wifi_oui"},
    {.prefix = {0xB4, 0x1E, 0x52}, .label = "flock_safety_direct_unverified"},
};

/*
 * Primary probe-request vendor-IE fingerprint — ported verbatim from
 * FLOCK_PROBE_IE_SIG_PRIMARY in colonelpanichacks/flock-you main.cpp.
 * See poom_flock_core_wifi.h for the field-by-field explanation.
 */
static const char s_default_wifi_ie_sig_primary[] =
    "2,12,127,221:506f9a16030103,45,191,221:0050f208000000";

static const char *const s_default_wifi_ie_sigs[] = {
    s_default_wifi_ie_sig_primary,
};

const poom_flock_ble_name_rule_t *poom_flock_core_defaults_ble_name_rules(size_t *out_count) {
    if (out_count != NULL) {
        *out_count = sizeof(s_default_ble_name_rules) / sizeof(s_default_ble_name_rules[0]);
    }
    return s_default_ble_name_rules;
}

const poom_flock_wifi_oui_entry_t *poom_flock_core_defaults_wifi_ouis(size_t *out_count) {
    if (out_count != NULL) {
        *out_count = sizeof(s_default_wifi_ouis) / sizeof(s_default_wifi_ouis[0]);
    }
    return s_default_wifi_ouis;
}

const char *const *poom_flock_core_defaults_wifi_ie_sigs(size_t *out_count) {
    if (out_count != NULL) {
        *out_count = sizeof(s_default_wifi_ie_sigs) / sizeof(s_default_wifi_ie_sigs[0]);
    }
    return s_default_wifi_ie_sigs;
}
