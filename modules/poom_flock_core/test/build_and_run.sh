#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 THE POOM
#
# Builds and runs the poom_flock_core host unit tests with the system
# compiler. No ESP-IDF, no hardware, no target toolchain required.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE_DIR="$(dirname "$SCRIPT_DIR")"
OUT_DIR="${1:-/tmp/poom_flock_core_test_build}"

mkdir -p "$OUT_DIR"

CC="${CC:-cc}"
CFLAGS="-std=c11 -Wall -Wextra -Wpedantic -g -O1 -I${CORE_DIR}/include"

"$CC" $CFLAGS \
    "${CORE_DIR}/poom_flock_core_ble.c" \
    "${CORE_DIR}/poom_flock_core_wifi.c" \
    "${CORE_DIR}/poom_flock_core_defaults.c" \
    "${CORE_DIR}/poom_flock_core_sig.c" \
    "${SCRIPT_DIR}/test_poom_flock_core.c" \
    -o "${OUT_DIR}/test_poom_flock_core"

"${OUT_DIR}/test_poom_flock_core"
