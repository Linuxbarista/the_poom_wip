// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

/**
 * @file test_poom_flock_core.c
 * @brief Host-runnable unit tests for poom_flock_core (no ESP-IDF/hardware needed).
 *
 * Build/run: see modules/poom_flock_core/test/build_and_run.sh
 */

#include <stdio.h>
#include <string.h>

#include "poom_flock_core_ble.h"
#include "poom_flock_core_defaults.h"
#include "poom_flock_core_sig.h"
#include "poom_flock_core_wifi.h"

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                                    \
    do {                                                                                \
        g_checks++;                                                                     \
        if (!(cond)) {                                                                  \
            g_failures++;                                                               \
            printf("  FAIL (%s:%d): %s\n", __FILE__, __LINE__, #cond);                  \
        }                                                                                \
    } while (0)

static void section(const char *name) {
    printf("-- %s --\n", name);
}

/* ------------------------------------------------------------------ */
/* BLE tests                                                           */
/* ------------------------------------------------------------------ */

static void test_ble_name_matching(void) {
    poom_flock_ble_match_t m;
    section("BLE name matching");

    memset(&m, 0, sizeof(m));
    CHECK(poom_flock_core_ble_match_name("Flock FS Ext Battery", &m));
    CHECK(m.category == POOM_FLOCK_BLE_CATEGORY_BATTERY);
    CHECK(m.confidence == POOM_FLOCK_CONFIDENCE_HIGH);

    memset(&m, 0, sizeof(m));
    CHECK(poom_flock_core_ble_match_name("Penguin-A1B2C3", &m));
    CHECK(m.category == POOM_FLOCK_BLE_CATEGORY_PENGUIN);

    memset(&m, 0, sizeof(m));
    CHECK(poom_flock_core_ble_match_name("Pigvision", &m));
    CHECK(m.category == POOM_FLOCK_BLE_CATEGORY_PIGVISION);

    memset(&m, 0, sizeof(m));
    CHECK(poom_flock_core_ble_match_name("Falcon-Unit-9", &m));
    CHECK(m.category == POOM_FLOCK_BLE_CATEGORY_FALCON);

    memset(&m, 0, sizeof(m));
    CHECK(poom_flock_core_ble_match_name("Raven Node", &m));
    CHECK(m.category == POOM_FLOCK_BLE_CATEGORY_RAVEN);

    memset(&m, 0, sizeof(m));
    CHECK(poom_flock_core_ble_match_name("some-flock-device", &m));
    CHECK(m.category == POOM_FLOCK_BLE_CATEGORY_OTHER);

    /* Case-insensitivity. */
    memset(&m, 0, sizeof(m));
    CHECK(poom_flock_core_ble_match_name("PENGUIN-XYZ", &m));

    /* Order: "Flock FS Ext Battery" must classify as Battery, not the
     * generic "flock" fallback, even though the name also contains "flock". */
    memset(&m, 0, sizeof(m));
    CHECK(poom_flock_core_ble_match_name("Flock FS Ext Battery Unit 12", &m));
    CHECK(m.category == POOM_FLOCK_BLE_CATEGORY_BATTERY);

    /* Negative cases. */
    memset(&m, 0, sizeof(m));
    CHECK(!poom_flock_core_ble_match_name("iPhone", &m));
    CHECK(!poom_flock_core_ble_match_name(NULL, &m));
    CHECK(!poom_flock_core_ble_match_name("", &m));
}

static void test_ble_company_id(void) {
    poom_flock_ble_config_t cfg_off = poom_flock_core_ble_default_config();
    poom_flock_ble_config_t cfg_on;
    poom_flock_ble_match_t m;
    section("BLE company ID (experimental tier)");

    CHECK(!cfg_off.enable_company_id_match);
    memset(&m, 0, sizeof(m));
    CHECK(!poom_flock_core_ble_match_company_id(0x09C8U, &cfg_off, &m));

    cfg_on = cfg_off;
    cfg_on.enable_company_id_match = true;
    memset(&m, 0, sizeof(m));
    CHECK(poom_flock_core_ble_match_company_id(0x09C8U, &cfg_on, &m));
    CHECK(m.category == POOM_FLOCK_BLE_CATEGORY_PENGUIN);
    CHECK(m.confidence == POOM_FLOCK_CONFIDENCE_MEDIUM);

    memset(&m, 0, sizeof(m));
    CHECK(!poom_flock_core_ble_match_company_id(0x004CU, &cfg_on, &m)); /* Apple CID, must not match */
}

/* ------------------------------------------------------------------ */
/* WiFi OUI tests                                                       */
/* ------------------------------------------------------------------ */

static void test_wifi_oui_matching(void) {
    section("WiFi OUI matching");

    {
        const uint8_t mac[6] = {0x70, 0xC9, 0x4E, 0xAA, 0xBB, 0xCC}; /* known OUI */
        CHECK(poom_flock_core_wifi_match_oui(mac));
    }
    {
        const uint8_t mac[6] = {0xB4, 0x1E, 0x52, 0x00, 0x00, 0x01}; /* Flock Safety direct */
        CHECK(poom_flock_core_wifi_match_oui(mac));
    }
    {
        const uint8_t mac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55}; /* not in table */
        CHECK(!poom_flock_core_wifi_match_oui(mac));
    }
    {
        /* Locally-administered (randomized) bit set on an otherwise-matching
         * prefix must never match — real Flock hardware doesn't randomize. */
        const uint8_t mac[6] = {0x72, 0xC9, 0x4E, 0xAA, 0xBB, 0xCC};
        CHECK(!poom_flock_core_wifi_match_oui(mac));
    }
}

/* ------------------------------------------------------------------ */
/* Synthetic 802.11 frame builder                                      */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t buf[256];
    size_t len;
} frame_builder_t;

static void fb_reset(frame_builder_t *fb) {
    fb->len = 0;
}

static void fb_bytes(frame_builder_t *fb, const uint8_t *data, size_t n) {
    memcpy(fb->buf + fb->len, data, n);
    fb->len += n;
}

static void fb_u8(frame_builder_t *fb, uint8_t v) {
    fb->buf[fb->len++] = v;
}

static void fb_ie(frame_builder_t *fb, uint8_t id, const uint8_t *data, uint8_t elen) {
    fb_u8(fb, id);
    fb_u8(fb, elen);
    if (elen > 0U) {
        fb_bytes(fb, data, elen);
    }
}

/** Build a 24-byte 802.11 MAC header: mgmt frame, given subtype, addr2. */
static void fb_mac_hdr(frame_builder_t *fb, uint8_t subtype, const uint8_t addr2[6]) {
    const uint8_t broadcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    uint8_t fc0 = (uint8_t)((subtype << 4) | (0U << 2) | 0U); /* type=0 (mgmt) */

    fb_u8(fb, fc0);
    fb_u8(fb, 0x00); /* fc1 */
    fb_u8(fb, 0x00);
    fb_u8(fb, 0x00); /* duration */
    fb_bytes(fb, broadcast, 6); /* addr1 */
    fb_bytes(fb, addr2, 6);     /* addr2 (transmitter) */
    fb_bytes(fb, broadcast, 6); /* addr3 */
    fb_u8(fb, 0x00);
    fb_u8(fb, 0x00); /* seq_ctrl */
}

static void fb_mgmt_fixed_params(frame_builder_t *fb) {
    uint8_t zero12[12] = {0};
    fb_bytes(fb, zero12, 12); /* timestamp(8) + interval(2) + capability(2) */
}

/* ------------------------------------------------------------------ */
/* WiFi frame-level tests                                              */
/* ------------------------------------------------------------------ */

static void test_wifi_primary_fingerprint_probe_req(void) {
    frame_builder_t fb;
    const uint8_t addr2[6] = {0x70, 0xC9, 0x4E, 0xAA, 0xBB, 0xCC};
    const uint8_t rates8[8] = {0};
    const uint8_t ext_cap8[8] = {0};
    const uint8_t vendor_a[7] = {0x50, 0x6F, 0x9A, 0x16, 0x03, 0x01, 0x03};
    const uint8_t vendor_b[7] = {0x00, 0x50, 0xF2, 0x08, 0x00, 0x00, 0x00};
    poom_flock_wifi_match_t out;
    section("WiFi primary IE fingerprint (probe request)");

    fb_reset(&fb);
    fb_mac_hdr(&fb, 4U /* probe request */, addr2);
    fb_ie(&fb, 0, NULL, 0);              /* wildcard SSID */
    fb_ie(&fb, 2, rates8, 8);            /* Supported Rates (content irrelevant) */
    fb_ie(&fb, 12, (const uint8_t *)"\x00", 1);
    fb_ie(&fb, 127, ext_cap8, 8);        /* Extended Capabilities */
    fb_ie(&fb, 221, vendor_a, 7);        /* vendor: LiteOn stack */
    fb_ie(&fb, 45, (const uint8_t *)"\x00", 1);
    fb_ie(&fb, 191, (const uint8_t *)"\x00", 1);
    fb_ie(&fb, 221, vendor_b, 7);        /* vendor: WFA WMM */

    memset(&out, 0, sizeof(out));
    CHECK(poom_flock_core_wifi_match_frame(fb.buf, fb.len, -40, NULL, NULL, &out));
    CHECK(out.type == POOM_FLOCK_WIFI_ALERT_OUI_PROBE_IE_SIG);
    CHECK(out.confidence == POOM_FLOCK_CONFIDENCE_HIGH);
    CHECK(memcmp(out.mac, addr2, 6) == 0);

    /* Sanity: the exact fingerprint string this frame builds must equal
     * the ported primary signature. */
    {
        char sig[POOM_FLOCK_CORE_WIFI_IE_SIG_MAX_LEN];
        bool complete = false;
        const uint8_t *body = fb.buf + POOM_FLOCK_CORE_WIFI_MAC_HDR_LEN;
        size_t body_len = fb.len - POOM_FLOCK_CORE_WIFI_MAC_HDR_LEN;
        CHECK(poom_flock_core_wifi_build_ie_signature(body, body_len, sig, sizeof(sig), &complete));
        CHECK(complete);
        CHECK(strcmp(sig, "2,12,127,221:506f9a16030103,45,191,221:0050f208000000") == 0);
        CHECK(poom_flock_core_wifi_ie_signature_is_primary(sig));
    }

    /* Same frame, but from an OUI not in the table: must not match at all
     * (OUI is a hard gate, not just a scoring bonus). */
    {
        uint8_t other[6];
        memcpy(other, addr2, 6);
        other[0] = 0x00;
        other[1] = 0x11;
        other[2] = 0x22;
        memcpy(fb.buf + 10, other, 6); /* patch addr2 in place */
        memset(&out, 0, sizeof(out));
        CHECK(!poom_flock_core_wifi_match_frame(fb.buf, fb.len, -40, NULL, NULL, &out));
    }
}

static void test_wifi_oui_wildcard_without_fingerprint(void) {
    frame_builder_t fb;
    const uint8_t addr2[6] = {0x70, 0xC9, 0x4E, 0x01, 0x02, 0x03};
    poom_flock_wifi_config_t cfg;
    poom_flock_wifi_match_t out;
    section("WiFi OUI+wildcard without fingerprint (opt-in MEDIUM tier)");

    fb_reset(&fb);
    fb_mac_hdr(&fb, 4U, addr2);
    fb_ie(&fb, 0, NULL, 0); /* wildcard SSID, no other IEs at all */

    cfg = poom_flock_core_wifi_default_config();
    memset(&out, 0, sizeof(out));
    CHECK(!poom_flock_core_wifi_match_frame(fb.buf, fb.len, -40, &cfg, NULL, &out));

    cfg.enable_medium_oui_wildcard = true;
    memset(&out, 0, sizeof(out));
    CHECK(poom_flock_core_wifi_match_frame(fb.buf, fb.len, -40, &cfg, NULL, &out));
    CHECK(out.type == POOM_FLOCK_WIFI_ALERT_OUI_WILDCARD_PROBE);
    CHECK(out.confidence == POOM_FLOCK_CONFIDENCE_MEDIUM);
}

static void test_wifi_cve_2025_59409(void) {
    frame_builder_t fb;
    /* Deliberately NOT a Flock OUI — this signal must fire independent of OUI. */
    const uint8_t addr2[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};
    poom_flock_wifi_match_t out;
    section("WiFi CVE-2025-59409 directed-probe SSID");

    fb_reset(&fb);
    fb_mac_hdr(&fb, 4U, addr2);
    fb_ie(&fb, 0, (const uint8_t *)"test_flck", 9); /* directed probe naming the credential */

    memset(&out, 0, sizeof(out));
    CHECK(poom_flock_core_wifi_match_frame(fb.buf, fb.len, -40, NULL, NULL, &out));
    CHECK(out.type == POOM_FLOCK_WIFI_ALERT_CVE_2025_59409_SSID);
    CHECK(out.confidence == POOM_FLOCK_CONFIDENCE_HIGH);
    CHECK(strcmp(out.ssid, "test_flck") == 0);
}

static void test_wifi_ssid_keyword_opt_in(void) {
    frame_builder_t fb;
    const uint8_t addr2[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    poom_flock_wifi_config_t cfg;
    poom_flock_wifi_match_t out;
    section("WiFi SSID keyword (opt-in LOW tier)");

    fb_reset(&fb);
    fb_mac_hdr(&fb, 8U /* beacon */, addr2);
    fb_mgmt_fixed_params(&fb);
    fb_ie(&fb, 0, (const uint8_t *)"FlockCam-Guest", 14);

    cfg = poom_flock_core_wifi_default_config();
    memset(&out, 0, sizeof(out));
    CHECK(!poom_flock_core_wifi_match_frame(fb.buf, fb.len, -40, &cfg, NULL, &out));

    cfg.enable_ssid_keyword = true;
    memset(&out, 0, sizeof(out));
    CHECK(poom_flock_core_wifi_match_frame(fb.buf, fb.len, -40, &cfg, NULL, &out));
    CHECK(out.type == POOM_FLOCK_WIFI_ALERT_SSID_KEYWORD);
    CHECK(out.confidence == POOM_FLOCK_CONFIDENCE_LOW);
}

static void test_wifi_rssi_floor(void) {
    frame_builder_t fb;
    const uint8_t addr2[6] = {0x70, 0xC9, 0x4E, 0x01, 0x02, 0x03};
    const uint8_t vendor_a[7] = {0x50, 0x6F, 0x9A, 0x16, 0x03, 0x01, 0x03};
    const uint8_t vendor_b[7] = {0x00, 0x50, 0xF2, 0x08, 0x00, 0x00, 0x00};
    const uint8_t rates8[8] = {0};
    const uint8_t ext_cap8[8] = {0};
    poom_flock_wifi_match_t out;
    section("WiFi RSSI floor");

    fb_reset(&fb);
    fb_mac_hdr(&fb, 4U, addr2);
    fb_ie(&fb, 0, NULL, 0);
    fb_ie(&fb, 2, rates8, 8);
    fb_ie(&fb, 12, (const uint8_t *)"\x00", 1);
    fb_ie(&fb, 127, ext_cap8, 8);
    fb_ie(&fb, 221, vendor_a, 7);
    fb_ie(&fb, 45, (const uint8_t *)"\x00", 1);
    fb_ie(&fb, 191, (const uint8_t *)"\x00", 1);
    fb_ie(&fb, 221, vendor_b, 7);

    memset(&out, 0, sizeof(out));
    CHECK(!poom_flock_core_wifi_match_frame(fb.buf, fb.len, -96 /* below -95 default floor */, NULL, NULL, &out));
    memset(&out, 0, sizeof(out));
    CHECK(poom_flock_core_wifi_match_frame(fb.buf, fb.len, -95, NULL, NULL, &out));
}

static void test_wifi_malformed_frames_never_crash(void) {
    poom_flock_wifi_match_t out;
    uint8_t tiny[10] = {0};
    uint8_t truncated_ie[30];
    section("WiFi malformed input safety");

    /* Too short to even hold a MAC header. */
    memset(&out, 0, sizeof(out));
    CHECK(!poom_flock_core_wifi_match_frame(tiny, sizeof(tiny), -40, NULL, NULL, &out));
    CHECK(!poom_flock_core_wifi_match_frame(NULL, 0, -40, NULL, NULL, &out));

    /* Valid header, but a probe-request body whose only IE declares a
     * length that runs past the end of the buffer. */
    memset(truncated_ie, 0, sizeof(truncated_ie));
    {
        const uint8_t addr2[6] = {0x70, 0xC9, 0x4E, 0x01, 0x02, 0x03};
        frame_builder_t fb;
        fb_reset(&fb);
        fb_mac_hdr(&fb, 4U, addr2);
        fb_u8(&fb, 0x00);  /* SSID tag */
        fb_u8(&fb, 0xF0);  /* declares 240 bytes of SSID, buffer doesn't have it */
        memset(&out, 0, sizeof(out));
        CHECK(!poom_flock_core_wifi_match_frame(fb.buf, fb.len, -40, NULL, NULL, &out));
    }

    /* Directly fuzz the IE signature builder with garbage/truncated TLVs. */
    {
        char sig[64];
        bool complete = false;
        uint8_t garbage[5] = {0xDD, 0xFF, 0x01, 0x02, 0x03}; /* vendor IE claiming 255 bytes */
        (void)poom_flock_core_wifi_build_ie_signature(garbage, sizeof(garbage), sig, sizeof(sig), &complete);
        CHECK(!complete);
    }
}

/* ------------------------------------------------------------------ */
/* Signature-file parser tests                                         */
/* ------------------------------------------------------------------ */

static void test_sig_parser_ble_names(void) {
    static const char text[] =
        "# comment line\n"
        "\n"
        "fs ext battery|battery\n"
        "  penguin  |  penguin  \n"
        "not-a-real-line-missing-separator\n"
        "raven|not-a-real-category\n"
        "custom-keyword|other\n";
    poom_flock_ble_name_rule_t rules[8];
    size_t skipped = 0U;
    size_t n;
    section("Signature parser: BLE names");

    n = poom_flock_core_sig_parse_ble_names(text, sizeof(text) - 1U, rules, 8U, &skipped);
    CHECK(n == 3U);
    CHECK(skipped == 2U);
    CHECK(strcmp(rules[0].keyword, "fs ext battery") == 0);
    CHECK(rules[0].category == POOM_FLOCK_BLE_CATEGORY_BATTERY);
    CHECK(strcmp(rules[1].keyword, "penguin") == 0);
    CHECK(rules[1].category == POOM_FLOCK_BLE_CATEGORY_PENGUIN);
    CHECK(strcmp(rules[2].keyword, "custom-keyword") == 0);

    /* A fully malformed file must parse to zero entries (caller falls back),
     * not crash and not silently succeed with garbage data. */
    {
        static const char bad[] = "nonsense\nmore nonsense\n###\n";
        size_t bad_skipped = 0U;
        size_t bad_n = poom_flock_core_sig_parse_ble_names(bad, sizeof(bad) - 1U, rules, 8U, &bad_skipped);
        CHECK(bad_n == 0U);
    }
}

static void test_sig_parser_wifi_ouis(void) {
    static const char text[] =
        "70:C9:4E|verified\n"
        "B4:1E:52\n" /* label optional */
        "not-a-mac|whatever\n"
        "ZZ:ZZ:ZZ|bad-hex\n"
        "70:c9:4e:extra|too-many-fields\n";
    poom_flock_wifi_oui_entry_t entries[8];
    size_t skipped = 0U;
    size_t n;
    section("Signature parser: WiFi OUIs");

    n = poom_flock_core_sig_parse_wifi_ouis(text, sizeof(text) - 1U, entries, 8U, &skipped);
    CHECK(n == 2U);
    CHECK(skipped == 3U);
    CHECK(entries[0].prefix[0] == 0x70 && entries[0].prefix[1] == 0xC9 && entries[0].prefix[2] == 0x4E);
    CHECK(strcmp(entries[0].label, "verified") == 0);
    CHECK(entries[1].prefix[0] == 0xB4 && entries[1].prefix[1] == 0x1E && entries[1].prefix[2] == 0x52);
    CHECK(strcmp(entries[1].label, "custom") == 0);
}

static void test_sig_parser_wifi_ie_sigs(void) {
    static const char text[] =
        "2,12,127,221:506f9a16030103,45,191,221:0050f208000000\n"
        "\n"
        "# a future variant\n"
        "2,12,127,221:aabbccddee\n";
    char sigs[8][POOM_FLOCK_CORE_WIFI_IE_SIG_MAX_LEN];
    size_t skipped = 0U;
    size_t n;
    section("Signature parser: WiFi IE signatures");

    n = poom_flock_core_sig_parse_wifi_ie_sigs(text, sizeof(text) - 1U, sigs, 8U, &skipped);
    CHECK(n == 2U);
    CHECK(skipped == 0U);
    CHECK(strcmp(sigs[0], "2,12,127,221:506f9a16030103,45,191,221:0050f208000000") == 0);
}

static void test_sig_parser_feeds_matcher(void) {
    /* End-to-end: parse a small custom OUI list from a buffer, then use it
     * (not the compiled defaults) to match a frame — proves the SD-loaded
     * table path actually drives detection, not just parses. */
    static const char text[] = "10:BB:CC|test_oui\n";
    poom_flock_wifi_oui_entry_t entries[4];
    size_t n;
    section("Signature parser feeding the matcher directly");

    n = poom_flock_core_sig_parse_wifi_ouis(text, sizeof(text) - 1U, entries, 4U, NULL);
    CHECK(n == 1U);

    {
        const uint8_t mac_match[6] = {0x10, 0xBB, 0xCC, 0x00, 0x00, 0x01};
        const uint8_t mac_no_match[6] = {0x70, 0xC9, 0x4E, 0x00, 0x00, 0x01}; /* in compiled defaults, not here */
        CHECK(poom_flock_core_wifi_match_oui_against(mac_match, entries, n));
        CHECK(!poom_flock_core_wifi_match_oui_against(mac_no_match, entries, n));
    }
}

int main(void) {
    test_ble_name_matching();
    test_ble_company_id();
    test_wifi_oui_matching();
    test_wifi_primary_fingerprint_probe_req();
    test_wifi_oui_wildcard_without_fingerprint();
    test_wifi_cve_2025_59409();
    test_wifi_ssid_keyword_opt_in();
    test_wifi_rssi_floor();
    test_wifi_malformed_frames_never_crash();
    test_sig_parser_ble_names();
    test_sig_parser_wifi_ouis();
    test_sig_parser_wifi_ie_sigs();
    test_sig_parser_feeds_matcher();

    printf("\n%d checks, %d failures\n", g_checks, g_failures);
    return (g_failures == 0) ? 0 : 1;
}
