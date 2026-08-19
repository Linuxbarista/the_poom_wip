# poom_flock_core

`poom_flock_core` is a pure-C, hardware-independent library for matching BLE
advertisements and raw 802.11 frames against known Flock Safety surveillance
signatures. It has zero ESP-IDF, FreeRTOS, or radio dependencies — only
standard C headers — so it builds and runs with a plain host compiler. See
`test/build_and_run.sh`.

Hardware access (BLE GAP scan, WiFi promiscuous sniffing, SD card signature
loading, loot writing) lives in `applications/poom_flock_detector`, which
feeds already-received bytes into this module.

## Why this exists

This is a port of the "Flock You" WiFi Pineapple Pager payload
(`hak5/wifipineapplepager-payloads`, `library/user/reconnaissance/Flock_Detect`)
to POOM's dual-radio (BLE + WiFi) ESP-IDF firmware. During the port, the
detection methodology was re-verified against the actively-maintained
descendant of the tool that payload's own README already credits —
[`colonelpanichacks/flock-you`](https://github.com/colonelpanichacks/flock-you)
(WiFi) and [`colonelpanichacks/oui-spy-unified-blue`](https://github.com/colonelpanichacks/oui-spy-unified-blue)
(BLE) — because parts of the original payload's approach had since been
superseded upstream for false-positive reasons. Every signature below is
attributed to where it actually came from.

## Detection tiers

Every match carries a confidence tier:

- **HIGH** — field-validated, safe to auto-alert on.
- **MEDIUM** — a broader, less specific version of a HIGH signature. Off by
  default in `poom_flock_detector`, opt-in.
- **LOW** — a bare keyword heuristic. Off by default, opt-in.

### BLE (`poom_flock_core_ble`)

Name-substring matching, ported directly from `payload.sh`'s if/elif
cascade (specific device families checked before the generic "flock"
fallback), extended with "falcon" and "raven": both are confirmed current
in `oui-spy-unified-blue`'s BLE `flock` detector preset
(`src/raw/blesniff.cpp`: `names: ['Flock','Falcon','Raven']`), which the
original payload's name list didn't include.

| Keyword | Category | Confidence |
|---|---|---|
| `fs ext battery` | Battery | HIGH |
| `penguin` | Penguin | HIGH |
| `pigvision` | Pigvision | HIGH |
| `falcon` | Falcon | HIGH |
| `raven` | Raven (ShotSpotter) | HIGH |
| `flock` (fallback) | Other | HIGH |

**Experimental, off by default:** BT SIG company ID `0x09C8` (XUNTONG),
cited by the original payload's own credits (Will Greenberg's research) as
associated with Flock Penguin battery packs. This module could not
independently re-verify that provenance against a primary source, and the
actively-maintained `oui-spy-unified-blue` BLE detector does not wire this
signal in either (its "flock" preset has empty company-ID/service-UUID
lists — name matching only). Included anyway, clearly labeled, since the
original project already vouched for it; treat MEDIUM-confidence matches
on this as a lead to verify, not a confirmed hit.

**Known gap:** a Raven/ShotSpotter BLE service UUID is cited in the
original payload's credits (GainSec's research) but no exact UUID value
could be found in any primary source during this port. Not implemented —
left as a documented gap rather than a guessed value.

### WiFi (`poom_flock_core_wifi`)

This is where the methodology changed most. The original `oui_list.txt`
this project ported from is 69 entries, ~55 of them generic bulk "Lite-On
Technology" MAC ranges — Lite-On makes WiFi/BT chipsets for countless
non-Flock devices, so matching on those alone is exactly the kind of
false-positive risk a passive alerting tool must avoid. The
actively-maintained `colonelpanichacks/flock-you` project reached the same
conclusion: it **removed bare OUI matching as a standalone alert**
(kept only as commented-out, disabled code in `main.cpp`) after field
testing, replacing it with an OUI-gated, IE-fingerprint-verified path.

- **HIGH — `POOM_FLOCK_WIFI_ALERT_OUI_PROBE_IE_SIG`.** Transmitter (addr2)
  OUI in the 31-entry field-validated table (ported verbatim from
  `target_ouis[]` in `colonelpanichacks/flock-you` `main.cpp`) **and** the
  frame is a Probe Request **and** its SSID IE is wildcard (zero-length,
  broadcast) **and** its other information elements build the exact
  fingerprint string the upstream author drive-tested:
  `2,12,127,221:506f9a16030103,45,191,221:0050f208000000` — IE tags 2, 12,
  127, then a vendor IE (221) with OUI `50:6f:9a` (Lite-On's WCBN3510A
  WiFi/BT stack — matches the hardware teardown research the original
  payload's README already cites), tags 45 and 191, then a vendor IE with
  OUI `00:50:f2` (Microsoft/WFA WMM). This is receive-only: we only parse a
  frame the camera itself transmitted, we never send anything.

- **MEDIUM — `POOM_FLOCK_WIFI_ALERT_OUI_WILDCARD_PROBE`, off by default.**
  Same OUI + wildcard-probe gate, without the fingerprint match. Upstream
  explicitly removed this as a standalone alert; kept here only as an
  opt-in fallback in case a Flock unit's fingerprint differs from the one
  drive-tested signature currently known.

- **HIGH — `POOM_FLOCK_WIFI_ALERT_CVE_2025_59409_SSID`.** A directed Probe
  Request naming the SSID `test_flck`. `CVE-2025-59409` (NVD-confirmed) —
  Flock Falcon/Sparrow firmware ships this as a hardcoded development WiFi
  credential in cleartext. A directed probe request always carries its
  target SSID in cleartext (normal, well-understood 802.11 behavior) — the
  passive-observability inference here is this module's own, not a claim
  the CVE writeup itself makes. Independent of OUI: the credential string
  is the signal.

- **LOW — `POOM_FLOCK_WIFI_ALERT_SSID_KEYWORD`, off by default.** SSID
  contains "flock", "falcon", or "raven". Matches upstream's own
  `ENABLE_SSID_MATCH = 0` default — even the reference implementation
  doesn't trust this enough to enable it out of the box.

One additional OUI, `B4:1E:52`, is included in the default table separate
from the 31 field-validated entries: it's corroborated across three
independent sources as Flock-Safety-specific rather than a shared chipset
vendor range (`oui-spy-unified-blue`'s own "FLOCK SAFETY" vendor DB entry,
the `JakeSwiz/flock-you-wifi-recon` README, and a field report in
`colonelpanichacks/flock-you` issue #28) — but it has not been drive-tested
by the upstream project the way the other 31 have, and this module has not
independently confirmed its IEEE registrant name.

Never implemented: addr1 (receiver) and addr3 (BSSID) OUI matching.
Upstream documents both as disabled by design — addr1 hits are mostly
second-hand fallout from AP replies to a probe already caught on addr2,
and addr3-only matching has no probe/IE behavioral gate, so it's exactly
the kind of bare-OUI false-positive risk this whole redesign moved away
from.

**Hygiene applied everywhere:** locally-administered (randomized) MAC
addresses are rejected before any OUI compare — fixed infrastructure
hardware doesn't randomize, so bit 1 of the first octet being set can
never legitimately match a real OUI. A configurable RSSI floor
(`-95 dBm` by default) drops noise-floor garbage.

## Robustness

IE (information element) parsing walks attacker-observable radio bytes, so
it's bounds-checked throughout: `poom_flock_core_wifi_build_ie_signature`
never reads past the buffer it's given, and on a truncated/malformed TLV
it slides forward a bounded distance looking for the next plausible header
rather than failing outright — reporting what it built so far as
"incomplete" instead of crashing. This is intentionally simpler than
upstream's frame-corruption-specific "phantom overflow" heuristics; those
compensate for a documented Arduino/ESP32-S3 USB-CDC driver `sig_len`
quirk that doesn't apply to POOM (which reads frames from ESP-IDF's native
promiscuous callback, a different code path). The primary-signature exact
match and the FCS-trailer retry (some drivers include the 4-byte FCS in
`sig_len`, some don't) are both kept, since those are general concerns,
not platform-specific workarounds.

All parsing paths are exercised under AddressSanitizer/UBSan in the test
suite (`test/build_and_run.sh`), including deliberately malformed/truncated
frames.

## Structure

```text
modules/poom_flock_core/
├── CMakeLists.txt
├── component.mk
├── README.md
├── poom_flock_core_ble.c
├── poom_flock_core_wifi.c
├── poom_flock_core_defaults.c
├── poom_flock_core_sig.c
├── include/
│   ├── poom_flock_core_common.h
│   ├── poom_flock_core_ble.h
│   ├── poom_flock_core_wifi.h
│   ├── poom_flock_core_defaults.h
│   └── poom_flock_core_sig.h
└── test/
    ├── test_poom_flock_core.c
    └── build_and_run.sh
```

## Signature lists are data, not just code

Every matcher takes an explicit table (BLE name rules, WiFi OUI entries,
WiFi IE fingerprint strings) rather than only matching against a hardcoded
table — `poom_flock_core_defaults.c` provides the compiled-in fallback
tables, and `poom_flock_core_sig.c` parses the same table types from
editable text files. `applications/poom_flock_detector` uses this to load
signature lists from an SD card at boot, falling back to the compiled-in
defaults documented above when the card, file, or parse result isn't
usable. See that application's README for the file formats.

## Testing

```bash
modules/poom_flock_core/test/build_and_run.sh
```

No ESP-IDF, no target toolchain, no hardware — just a host C compiler.
Covers: BLE name/company-ID matching, WiFi OUI matching (including the
randomized-MAC guard), the primary IE fingerprint built from a synthetic
802.11 frame and matched end-to-end, the opt-in MEDIUM/LOW tiers, the RSSI
floor, malformed/truncated frame safety, and the signature-file parser
(valid input, malformed lines skipped and counted, a fully-malformed file
parsing to zero entries so the caller knows to fall back).

## Public API

- `poom_flock_core_ble_match_name` / `_match_name_against`
- `poom_flock_core_ble_match_company_id`
- `poom_flock_core_wifi_match_oui` / `_match_oui_against`
- `poom_flock_core_wifi_build_ie_signature`
- `poom_flock_core_wifi_ie_signature_is_primary` / `_matches_any`
- `poom_flock_core_wifi_match_frame`
- `poom_flock_core_sig_parse_ble_names` / `_parse_wifi_ouis` / `_parse_wifi_ie_sigs`
- `poom_flock_core_defaults_ble_name_rules` / `_wifi_ouis` / `_wifi_ie_sigs`

## Security and Legal

Passive matching only — this module never constructs or transmits a frame.
For authorized security research, counter-surveillance awareness, and
educational purposes. Ensure compliance with all applicable local and
international laws.
