# poom_flock_detector

`poom_flock_detector` is POOM's passive, dual-radio Flock Safety
surveillance detector — BLE scan and WiFi promiscuous sniffing running
concurrently, both strictly receive-only. It's the hardware glue around
[`modules/poom_flock_core`](../../modules/poom_flock_core/README.md); see
that module's README for the full detection methodology and attribution.

Port of the "Flock You" WiFi Pineapple Pager payload
(`hak5/wifipineapplepager-payloads`, `library/user/reconnaissance/Flock_Detect`),
rebuilt against POOM's ESP-IDF BLE + WiFi stack and re-verified against the
currently-maintained descendant of the tool that payload already credited.

## Strictly passive

- BLE: `poom_ble_gatt_client` GAP scan (receive only).
- WiFi: `poom_wifi_ctrl` in `NULL` mode with promiscuous RX enabled — the
  radio never associates, never scans actively (which would transmit probe
  requests), never transmits at all. Only `esp_wifi_set_channel` is used,
  to step through receive channels.

Neither radio ever builds or sends a frame. This is a counter-surveillance
awareness tool, not an offensive one.

## Deployment model (confirmed from this repo, not assumed)

POOM ships as a single monolithic firmware image (`partitions.csv`: dual
OTA slots, ~3.7 MB each) — every application component compiles into that
one image; there's no per-app flash slot and no "load code from SD"
mechanism. The SD card (`drivers/sd_card`, SPI-mode FATFS, mounted at
`/sdcard`, wired on both ESP32-C6 and ESP32-C5 in `board/include/bsp_pong.h`)
is data only: signature files this module can load at boot, and the loot
log it writes. No app in this repo auto-mounts the SD card at boot — each
mounts it itself, on demand, tolerating its absence (same pattern
`poom_sd_browser` and `poom_wifi_captive` already use). `poom_flock_detector`
follows that convention.

This firmware has no wall-clock time source (no RTC, no SNTP wired
anywhere in the tree as of this port) — loot timestamps are boot-relative
milliseconds (`uptime_ms`), not wall-clock time. Flagging this explicitly
rather than assuming a clock that isn't there.

## Signature files (SD-editable, no reflash needed)

At `poom_flock_detector_start()`, the SD card is mounted best-effort and
these files are read from `/sdcard/flock_you/`:

| File | Format | Loads into |
|---|---|---|
| `ble_names.txt` | `keyword\|category` per line | BLE name rules |
| `wifi_ouis.txt` | `xx:xx:xx\|label` per line (label optional) | WiFi OUI table |
| `wifi_ie_sigs.txt` | one fingerprint string per line | WiFi IE fingerprint table |

Shared conventions: blank lines and lines starting with `#` are ignored.
`category` in `ble_names.txt` is one of `battery`, `penguin`, `pigvision`,
`falcon`, `raven`, `other`. A malformed line is skipped, not fatal — the
rest of the file still loads. If a file is missing, or present but every
line in it is malformed (zero valid entries parsed), that specific list
falls back to the compiled-in default table from `poom_flock_core_defaults`
— a bad file can never crash the detector or silently leave it running
with no signatures at all. Call `poom_flock_detector_get_status()` to see,
per list, whether SD or compiled defaults are active and how many entries
are loaded.

Example `wifi_ouis.txt`:

```text
# label is optional
70:C9:4E|flock_wifi_oui
B4:1E:52
```

## Loot

Each detection (after the same debounce/dedup that suppresses repeat
alerts for a MAC already reported) is appended as one JSON line to
`/sdcard/flock_you/detections.jsonl`:

```json
{"uptime_ms":123456,"radio":"wifi","mac":"70:c9:4e:aa:bb:cc","label":"","rssi":-52,"confidence":2,"reason":"oui_wildcard_probe_ie_sig"}
```

`confidence` is `poom_flock_confidence_t` (0=LOW, 1=MEDIUM, 2=HIGH).
`label` is the BLE advertising name or WiFi SSID when the alert carries
one, JSON-escaped since it's untrusted radio-supplied text.

Detections are handed off through a FreeRTOS queue and written from a
dedicated drain task, not from the BLE GAP callback or the WiFi
promiscuous RX callback directly: ESP-IDF documents the promiscuous
callback as needing to return fast, and blocking SPI/SD writes there risk
stalling the radio driver. This mirrors the same rationale behind
`enqueueAlert()`/`drainAlertQueue()` in `colonelpanichacks/flock-you`'s
`main.cpp` — a lock-free ring buffer there, a FreeRTOS queue here.

## Structure

```text
applications/poom_flock_detector/
├── CMakeLists.txt
├── component.mk
├── poom_flock_detector.c
├── README.md
└── include/
    └── poom_flock_detector.h
```

## Runtime Flow

```mermaid
flowchart TD
    A[poom_flock_detector_start] --> B[Mount SD, best-effort]
    B --> C[Load ble_names.txt / wifi_ouis.txt / wifi_ie_sigs.txt]
    C --> D{Parsed >0 valid entries?}
    D -- No --> E[Use compiled-in defaults for that list]
    D -- Yes --> F[Use SD-loaded table for that list]
    E --> G[Create detect queue + drain task]
    F --> G
    G --> H[Start BLE GAP scan]
    G --> I[Start WiFi promiscuous RX, channel-hop task]
    H --> J[BLE GAP callback: resolve name / company ID, match]
    I --> K[WiFi RX callback: match raw frame]
    J --> L{New MAC+category?}
    K --> M{New MAC+alert type?}
    L -- Yes --> N[Enqueue detection]
    M -- Yes --> N
    N --> O[Drain task: write loot line, invoke user callback]
```

## Public API

- `poom_flock_detector_register_detect_callback`
- `poom_flock_detector_start` / `_stop` / `_is_active`
- `poom_flock_detector_set_wifi_medium_tier` / `_set_wifi_ssid_keyword` / `_set_ble_company_id`
- `poom_flock_detector_get_status`

## Wiring into `main.c`

No application in this repo is currently auto-started from `main/main.c`
(applications are compiled into the shared firmware image but not
dispatched from a central menu yet) — this module follows that existing
convention rather than special-casing itself. To run it at boot:

```c
#include "poom_flock_detector.h"

static void on_flock_detection(poom_flock_detector_detection_t d) {
    // drive a buzzer/LED/display here
}

void app_main(void) {
    /* ...existing init... */
    poom_flock_detector_register_detect_callback(on_flock_detection);
    poom_flock_detector_start();
    /* ...existing loop... */
}
```

## Dependencies

Defined in `applications/poom_flock_detector/CMakeLists.txt`:

- `bt`, `esp_wifi`
- `poom_ble_gatt_client`, `poom_flock_core`, `poom_wifi_ctrl`, `sd_card`

## Security and Legal

Strictly passive BLE/WiFi monitoring, for authorized security research,
counter-surveillance awareness, and educational purposes. Ensure
compliance with all applicable local and international laws.
