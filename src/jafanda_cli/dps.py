from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from jafanda_cli.tuya_local import LocalTuyaStatus


@dataclass(frozen=True)
class DpsField:
    dps: str
    name: str
    label: str
    unit: str | None = None
    source: str = "live-tuya-local"
    confidence: str = "verified"


JF260S_FIELDS: tuple[DpsField, ...] = (
    DpsField("1", "power", "Power"),
    DpsField("2", "pm25", "PM2.5", "ug/m^3"),
    DpsField("3", "mode", "Mode"),
    DpsField("5", "filter_life", "Filter life", "%"),
    DpsField("7", "child_lock", "Child lock"),
    DpsField("8", "display_light", "Display light"),
    DpsField("11", "filter_reset", "Filter reset"),
    DpsField("21", "air_quality", "Air quality"),
    DpsField("101", "atmosphere_lamp", "Atmosphere lamp"),
    DpsField("102", "fan_speed", "Fan speed"),
    DpsField("103", "countdown", "Countdown", "minutes"),
)

JF260S_FIELD_BY_DPS = {field.dps: field for field in JF260S_FIELDS}


def map_status(status: LocalTuyaStatus) -> dict[str, Any]:
    fields: dict[str, dict[str, Any]] = {}
    unresolved: dict[str, Any] = {}
    for dps_id, value in status.dps.items():
        field = JF260S_FIELD_BY_DPS.get(str(dps_id))
        if field is None:
            unresolved[str(dps_id)] = value
            continue
        field_value: dict[str, Any] = {
            "value": value,
            "dps": field.dps,
            "label": field.label,
            "confidence": field.confidence,
            "source": field.source,
        }
        if field.unit is not None:
            field_value["unit"] = field.unit
        fields[field.name] = field_value
    return {
        "device_id": status.device_id,
        "route": status.route,
        "protocol_version": status.protocol_version,
        "ip": status.ip,
        "fields": fields,
        "unresolved_dps": unresolved,
        "raw_dps": status.dps,
    }


def mapping_as_dict() -> dict[str, Any]:
    return {
        field.dps: {
            "name": field.name,
            "label": field.label,
            "unit": field.unit,
            "confidence": field.confidence,
            "source": field.source,
        }
        for field in JF260S_FIELDS
    }
