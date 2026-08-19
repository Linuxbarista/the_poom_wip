// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

#include "poom_flock_core_sig.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define POOM_FLOCK_SIG_LINE_MAX (160U)

/**
 * @brief Copy one raw line (without trailing \r or \n) into a bounded, NUL-terminated buffer.
 * @return Trimmed line length, or SIZE_MAX if the line is empty/comment/too long (caller should skip).
 */
static size_t poom_flock_sig_extract_line_(const char *text, size_t start, size_t end,
                                           char *line_buf, size_t line_cap) {
    size_t raw_len;
    size_t i;
    size_t begin;
    size_t stop;

    /* Trim trailing \r if the buffer used CRLF line endings. */
    stop = end;
    if ((stop > start) && (text[stop - 1U] == '\r')) {
        stop--;
    }

    /* Trim surrounding whitespace. */
    begin = start;
    while ((begin < stop) && isspace((unsigned char)text[begin])) {
        begin++;
    }
    while ((stop > begin) && isspace((unsigned char)text[stop - 1U])) {
        stop--;
    }

    raw_len = stop - begin;
    if ((raw_len == 0U) || (text[begin] == '#')) {
        return (size_t)-1;
    }
    if (raw_len >= line_cap) {
        return (size_t)-1;
    }

    for (i = 0U; i < raw_len; i++) {
        line_buf[i] = text[begin + i];
    }
    line_buf[raw_len] = '\0';
    return raw_len;
}

/**
 * @brief Split a NUL-terminated line on the first '|', trimming whitespace from both halves.
 * @return true if a '|' was found and the left half is non-empty.
 */
static bool poom_flock_sig_split_field_(char *line, char **out_left, char **out_right) {
    char *bar = strchr(line, '|');
    char *left = line;
    char *right;
    char *end;

    if (bar == NULL) {
        return false;
    }
    *bar = '\0';
    right = bar + 1;

    end = bar - 1;
    while ((end >= left) && isspace((unsigned char)*end)) {
        *end = '\0';
        end--;
    }
    while (isspace((unsigned char)*right)) {
        right++;
    }
    end = right + strlen(right) - 1;
    while ((end >= right) && isspace((unsigned char)*end)) {
        *end = '\0';
        end--;
    }

    if (left[0] == '\0') {
        return false;
    }
    *out_left = left;
    *out_right = right;
    return true;
}

static bool poom_flock_sig_parse_category_(const char *text, poom_flock_ble_category_t *out) {
    if (strcasecmp(text, "battery") == 0) {
        *out = POOM_FLOCK_BLE_CATEGORY_BATTERY;
    } else if (strcasecmp(text, "penguin") == 0) {
        *out = POOM_FLOCK_BLE_CATEGORY_PENGUIN;
    } else if (strcasecmp(text, "pigvision") == 0) {
        *out = POOM_FLOCK_BLE_CATEGORY_PIGVISION;
    } else if (strcasecmp(text, "falcon") == 0) {
        *out = POOM_FLOCK_BLE_CATEGORY_FALCON;
    } else if (strcasecmp(text, "raven") == 0) {
        *out = POOM_FLOCK_BLE_CATEGORY_RAVEN;
    } else if (strcasecmp(text, "other") == 0) {
        *out = POOM_FLOCK_BLE_CATEGORY_OTHER;
    } else {
        return false;
    }
    return true;
}

/** Parse exactly "xx:xx:xx" (case-insensitive hex, colon-separated) into 3 bytes. */
static bool poom_flock_sig_parse_oui_prefix_(const char *text, uint8_t prefix[3]) {
    size_t len = strlen(text);
    size_t i;

    if (len != 8U) {
        return false;
    }
    for (i = 0U; i < 3U; i++) {
        char hi = text[i * 3U];
        char lo = text[(i * 3U) + 1U];
        char sep = (i < 2U) ? text[(i * 3U) + 2U] : '\0';
        char byte_str[3];

        if (!isxdigit((unsigned char)hi) || !isxdigit((unsigned char)lo)) {
            return false;
        }
        if ((i < 2U) && (sep != ':')) {
            return false;
        }
        byte_str[0] = hi;
        byte_str[1] = lo;
        byte_str[2] = '\0';
        prefix[i] = (uint8_t)strtoul(byte_str, NULL, 16);
    }
    return true;
}

size_t poom_flock_core_sig_parse_ble_names(const char *text, size_t text_len,
                                           poom_flock_ble_name_rule_t *out, size_t out_cap,
                                           size_t *out_skipped_lines) {
    size_t written = 0U;
    size_t skipped = 0U;
    size_t pos = 0U;

    if (out_skipped_lines != NULL) {
        *out_skipped_lines = 0U;
    }
    if ((text == NULL) || (out == NULL) || (out_cap == 0U)) {
        return 0U;
    }

    while (pos < text_len) {
        size_t line_end = pos;
        char line_buf[POOM_FLOCK_SIG_LINE_MAX];
        size_t line_len;
        char *keyword;
        char *category_text;
        poom_flock_ble_category_t category;

        while ((line_end < text_len) && (text[line_end] != '\n')) {
            line_end++;
        }

        line_len = poom_flock_sig_extract_line_(text, pos, line_end, line_buf, sizeof(line_buf));
        pos = (line_end < text_len) ? (line_end + 1U) : line_end;

        if (line_len == (size_t)-1) {
            continue; /* blank/comment line: not an error */
        }

        if (!poom_flock_sig_split_field_(line_buf, &keyword, &category_text) ||
            !poom_flock_sig_parse_category_(category_text, &category) ||
            (strlen(keyword) >= POOM_FLOCK_CORE_BLE_NAME_MAX_LEN)) {
            skipped++;
            continue;
        }

        if (written < out_cap) {
            (void)snprintf(out[written].keyword, sizeof(out[written].keyword), "%s", keyword);
            out[written].category = category;
            written++;
        } else {
            skipped++;
        }
    }

    if (out_skipped_lines != NULL) {
        *out_skipped_lines = skipped;
    }
    return written;
}

size_t poom_flock_core_sig_parse_wifi_ouis(const char *text, size_t text_len,
                                           poom_flock_wifi_oui_entry_t *out, size_t out_cap,
                                           size_t *out_skipped_lines) {
    size_t written = 0U;
    size_t skipped = 0U;
    size_t pos = 0U;

    if (out_skipped_lines != NULL) {
        *out_skipped_lines = 0U;
    }
    if ((text == NULL) || (out == NULL) || (out_cap == 0U)) {
        return 0U;
    }

    while (pos < text_len) {
        size_t line_end = pos;
        char line_buf[POOM_FLOCK_SIG_LINE_MAX];
        size_t line_len;
        char *oui_text;
        char *label_text;
        uint8_t prefix[3];

        while ((line_end < text_len) && (text[line_end] != '\n')) {
            line_end++;
        }

        line_len = poom_flock_sig_extract_line_(text, pos, line_end, line_buf, sizeof(line_buf));
        pos = (line_end < text_len) ? (line_end + 1U) : line_end;

        if (line_len == (size_t)-1) {
            continue;
        }

        /* Label is optional: "xx:xx:xx" alone is valid, defaulting the label. */
        if (poom_flock_sig_split_field_(line_buf, &oui_text, &label_text)) {
            /* has a label */
        } else {
            oui_text = line_buf;
            label_text = "custom";
        }

        if (!poom_flock_sig_parse_oui_prefix_(oui_text, prefix)) {
            skipped++;
            continue;
        }

        if (written < out_cap) {
            memcpy(out[written].prefix, prefix, sizeof(prefix));
            (void)snprintf(out[written].label, sizeof(out[written].label), "%s", label_text);
            written++;
        } else {
            skipped++;
        }
    }

    if (out_skipped_lines != NULL) {
        *out_skipped_lines = skipped;
    }
    return written;
}

size_t poom_flock_core_sig_parse_wifi_ie_sigs(const char *text, size_t text_len,
                                              char out[][POOM_FLOCK_CORE_WIFI_IE_SIG_MAX_LEN],
                                              size_t out_cap,
                                              size_t *out_skipped_lines) {
    size_t written = 0U;
    size_t skipped = 0U;
    size_t pos = 0U;

    if (out_skipped_lines != NULL) {
        *out_skipped_lines = 0U;
    }
    if ((text == NULL) || (out == NULL) || (out_cap == 0U)) {
        return 0U;
    }

    while (pos < text_len) {
        size_t line_end = pos;
        char line_buf[POOM_FLOCK_SIG_LINE_MAX];
        size_t line_len;

        while ((line_end < text_len) && (text[line_end] != '\n')) {
            line_end++;
        }

        line_len = poom_flock_sig_extract_line_(text, pos, line_end, line_buf, sizeof(line_buf));
        pos = (line_end < text_len) ? (line_end + 1U) : line_end;

        if (line_len == (size_t)-1) {
            continue;
        }
        if (line_len >= POOM_FLOCK_CORE_WIFI_IE_SIG_MAX_LEN) {
            skipped++;
            continue;
        }

        if (written < out_cap) {
            /* line_len was already checked < POOM_FLOCK_CORE_WIFI_IE_SIG_MAX_LEN above. */
            memcpy(out[written], line_buf, line_len + 1U);
            written++;
        } else {
            skipped++;
        }
    }

    if (out_skipped_lines != NULL) {
        *out_skipped_lines = skipped;
    }
    return written;
}
