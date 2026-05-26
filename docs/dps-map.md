# Jafanda JF260S DPS Map

The CLI includes a JF260S mapping for common Tuya DPS values. Treat it as a starting point and revalidate against your own device and firmware.

| DPS | Field | Meaning | Unit |
|---|---|---|---|
| `1` | `power` | Power | |
| `2` | `pm25` | PM2.5 | `ug/m^3` |
| `3` | `mode` | Mode | |
| `5` | `filter_life` | Filter life | `%` |
| `7` | `child_lock` | Child lock | |
| `8` | `display_light` | Display/light | |
| `11` | `filter_reset` | Filter reset | |
| `21` | `air_quality` | Air quality enum | |
| `101` | `atmosphere_lamp` | Atmosphere lamp | |
| `102` | `fan_speed` | Fan speed | |
| `103` | `countdown` | Countdown | minutes |

`jafanda air --json` emits labeled fields and preserves unknown DPS values under `unresolved_dps` plus the original dictionary under `raw_dps`.

Product IDs and DPS schemas can collide across branded Tuya devices. Confirm mappings by changing safe controls and observing the raw DPS response.
