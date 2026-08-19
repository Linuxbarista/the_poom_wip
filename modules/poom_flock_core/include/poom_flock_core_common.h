// SPDX-License-Identifier: MIT
// Copyright (c) 2026 THE POOM

/**
 * @file poom_flock_core_common.h
 * @brief Shared types for the Flock detection core.
 *
 * This header (and the rest of poom_flock_core) has zero ESP-IDF, FreeRTOS,
 * or hardware dependencies on purpose: it only includes plain C standard
 * headers, so it can be built and unit tested with a host compiler
 * (see modules/poom_flock_core/test/). Hardware glue (BLE/WiFi radio access,
 * SD card I/O) lives in applications/poom_flock_detector instead.
 */

#ifndef POOM_FLOCK_CORE_COMMON_H
#define POOM_FLOCK_CORE_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Detection confidence tier.
 *
 * HIGH: field-validated signature, safe to auto-alert.
 * MEDIUM: a documented, less specific signature (matches a superset of what
 *         HIGH matches); off by default, mirrors upstream removing this as
 *         a standalone alert due to false-positive risk.
 * LOW: a broad heuristic (bare keyword match); off by default.
 */
typedef enum {
    POOM_FLOCK_CONFIDENCE_LOW = 0,
    POOM_FLOCK_CONFIDENCE_MEDIUM,
    POOM_FLOCK_CONFIDENCE_HIGH,
} poom_flock_confidence_t;

#ifdef __cplusplus
}
#endif

#endif /* POOM_FLOCK_CORE_COMMON_H */
