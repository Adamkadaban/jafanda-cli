# jafanda-cli

Python CLI for reading Jafanda JF260S air purifier telemetry through the Tuya local protocol after you supply your own device ID, LAN IP, protocol version, and Tuya `localKey`.

The project is intentionally secret-safe: local runtime state is written under `.jafanda/`, and reports redact localKeys, tokens, passwords, and device identifiers by default.

## Status

- Verified target: Jafanda JF260S using Tuya local protocol `3.4`.
- Primary route: LAN status polling with TinyTuya and a user-supplied `localKey`.
- Optional route: Tuya mobile MQTT pv `2.2` subscription when you separately provide broker credentials captured from your own authenticated app session.
- Not included: proprietary APKs, decoded vendor source, packet captures, private notes, recovered secrets, or project planning files.

## Install

```sh
uv sync
uv run jafanda --help
```

## Quick Start

Replace the placeholders with values for your own device.

```sh
uv run jafanda key import \
  --device YOUR_DEVICE_ID \
  --ip 192.0.2.10 \
  --protocol-version 3.4

uv run jafanda key validate --device YOUR_DEVICE_ID
uv run jafanda status --device YOUR_DEVICE_ID --json
uv run jafanda air --device YOUR_DEVICE_ID --json
```

`key import` prompts for the raw 16-character Tuya `localKey` without echoing it and writes `.jafanda/config.toml` with restrictive file permissions where supported.

## Getting A localKey

A Tuya `localKey` is a per-device secret. It is not shared across all Jafanda devices, all JF260S units, or all Tuya devices. You cannot derive it from encrypted Tuya LAN traffic.

Supported and realistic recovery options:

1. **Tuya IoT Cloud account linking.** Link the app account that owns the device to a Tuya developer project in the correct data center, then fetch device metadata using Tuya's documented APIs or TinyTuya's cloud wizard.
2. **Official app metadata on your own account.** Some Thing/Tuya SDK app flows load `localKey` into Java objects after login. The included Frida script in `scripts/frida/tuya-localkey-generic-hook.js` targets shared SDK accessors for authorized analysis.
3. **Rooted Android logs or app storage.** Some vendor app builds may log or store device metadata. Treat this as opportunistic and app-specific, not guaranteed behavior.
4. **Pairing or activation flows.** Re-pairing may expose or rotate a key, but it can disrupt the device setup and must be done only on devices you own or are authorized to test.

What does not work:

- Brute-forcing or deriving `localKey` from Tuya protocol `3.4` ciphertext.
- Reusing another person's `localKey`.
- Assuming a product ID or model number implies a shared key.

See `docs/localkey-extraction.md` for a fuller playbook and validation checklist.

## Configuration

Runtime state defaults to `.jafanda/`. Override it with `JAFANDA_HOME=/path/to/state`.

Example config shape:

```toml
[device."YOUR_DEVICE_ID"]
ip = "192.0.2.10"
protocol_version = "3.4"
local_key = "<16-character-local-key>"
source = "manual"

[cloud."YOUR_DEVICE_ID"]
broker_host = "m1-us.iotbing.com"
broker_port = 8883
mqtt_username = "<mqtt-username>"
mqtt_password = "<mqtt-password>"
mqtt_client_id = "<mqtt-client-id>"
will_topic = "tuya/smart/will"
source = "manual"
```

Never commit `.jafanda/`, packet captures, APKs, decoded APK output, localKeys, Tuya tokens, or MQTT credentials.

## Commands

```sh
uv run jafanda key import --device YOUR_DEVICE_ID --ip 192.0.2.10 --protocol-version 3.4
uv run jafanda key validate --device YOUR_DEVICE_ID
uv run jafanda status --device YOUR_DEVICE_ID --json
uv run jafanda air --device YOUR_DEVICE_ID --json
uv run jafanda dps map --json
```

APK/capture scaffolding is included for authorized research workflows:

```sh
uv run jafanda apk scan --apk path/to/app.apk --out .jafanda/reports/apk-static.json
uv run jafanda report apk --input .jafanda/reports/apk-static.json --markdown .jafanda/reports/apk-static.md
```

## DPS Map

The built-in JF260S mapping is evidence-backed for the tested device family, but product IDs can be reused across variants. Revalidate DPS meanings before applying the map to another model.

Key fields:

| DPS | Field | Meaning |
|---|---|---|
| `1` | `power` | Power |
| `2` | `pm25` | PM2.5 |
| `3` | `mode` | Mode |
| `5` | `filter_life` | Filter life |
| `21` | `air_quality` | Air quality enum |
| `102` | `fan_speed` | Fan speed |

## Development

```sh
uv run ruff check .
uv run ruff format --check .
uv run ty check
uv run pytest
```

## License

MIT
