# poom_flock_detector

`poom_flock_detector` is a BLE scanner component that detects Flock Safety
surveillance infrastructure (ALPR cameras, Penguin backup batteries, and
Pigvision devices) by their BLE advertising name, and streams parsed
detections through a callback.

This is a port of the [Flock You](https://github.com/hak5/wifipineapplepager-payloads/tree/main/library/user/reconnaissance/Flock_Detect)
WiFi Pineapple Pager payload (a `hcitool lescan` bash script) to POOM's
ESP-IDF BLE stack.

## Features

- Starts and stops BLE scanning through `poom_ble_gatt_client`.
- Resolves the BLE advertising name (Complete or Shortened Local Name) from
  each scan result.
- Categorizes detections against known Flock device name patterns:
  - `FS Ext Battery` → `POOM_FLOCK_DETECTOR_CATEGORY_BATTERY`
  - `Penguin*` → `POOM_FLOCK_DETECTOR_CATEGORY_PENGUIN`
  - `Pigvision` → `POOM_FLOCK_DETECTOR_CATEGORY_PIGVISION`
  - `*flock*` (any other match) → `POOM_FLOCK_DETECTOR_CATEGORY_OTHER`
- Deduplicates repeat detections of the same MAC+name pair.
- Provides parsed records with MAC address, advertising name, RSSI, and
  category through a callback, for the caller to drive its own UI/alert
  (buzzer, LED, screen) — mirrors the original payload's vibration + LED
  flash + color-coded log behavior, without hard-coding board-specific pins.
- Exposes a MAC OUI lookup table (`poom_flock_detector_match_oui`) ported
  from the original payload's `oui_list.txt`, reserved for future
  WiFi-based detection (Flock Falcon cameras, LTE modems, and SOM boards do
  not advertise over BLE, so this table is not consulted by the scan
  pipeline above).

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
    A[Application calls poom_flock_detector_register_detect_callback] --> B[Application calls poom_flock_detector_start]
    B --> C[Configure poom_ble_gatt_client scan params]
    C --> D[Register GAP callback handler]
    D --> E[Start BLE scanning]
    E --> F[Receive ESP_GAP_BLE_SCAN_RESULT_EVT]
    F --> G{Is scanner active and ADV data available?}
    G -- No --> F
    G -- Yes --> H[Resolve Complete/Shortened Local Name from ADV data]
    H --> I{Name resolved?}
    I -- No --> F
    I -- Yes --> J[Match name against Flock patterns]
    J --> K{Matched?}
    K -- No --> F
    K -- Yes --> L{Already seen this MAC+name?}
    L -- Yes --> F
    L -- No --> M[Build poom_flock_detector_detection_t]
    M --> N[Emit detection through callback]
    N --> F
```

## Public API

- `poom_flock_detector_register_detect_callback`
- `poom_flock_detector_start`
- `poom_flock_detector_stop`
- `poom_flock_detector_is_active`
- `poom_flock_detector_match_oui`

## Dependencies

Defined in `applications/poom_flock_detector/CMakeLists.txt`:

- `bt`
- `poom_ble_gatt_client`

## Attribution

Ported from the Hak5 [wifipineapplepager-payloads](https://github.com/hak5/wifipineapplepager-payloads)
"Flock You" payload. Original detection patterns, OUI research, and data
sources:

| Source | Contribution |
|--------|-------------|
| [colonelpanichacks/flock-you](https://github.com/colonelpanichacks/flock-you) | WiGLE wardriving datasets, BLE device captures, Pigvision location data |
| [deflock.me](https://deflock.me) | Crowdsourced ALPR camera location database |
| [GainSec](https://github.com/gainsec) | ShotSpotter Raven BLE service UUID configurations |
| Ryan O'Horo | FCC filing research, Falcon V2 hardware teardown |
| Will Greenberg (@wgreenberg) | BLE manufacturer ID research (Flock Penguin batteries) |

## Security and Legal

Passive BLE monitoring only, for authorized security research and
educational purposes. Ensure compliance with all applicable local and
international laws.
