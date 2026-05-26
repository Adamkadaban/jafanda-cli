from __future__ import annotations

import os
import tomllib
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jafanda_cli.config import (
    DEFAULT_PROTOCOL_VERSION,
    StatePaths,
    ensure_state_dirs,
    redact_secret,
    state_paths,
)


@dataclass(frozen=True)
class DeviceCredential:
    device_id: str
    ip: str
    protocol_version: str
    local_key: str
    source: str = "manual"

    def __post_init__(self) -> None:
        if not self.device_id:
            raise ValueError("device id must not be empty")
        if not self.ip:
            raise ValueError("device ip must not be empty")
        if not self.protocol_version:
            raise ValueError("protocol version must not be empty")
        if len(self.local_key) != 16:
            raise ValueError("localKey must be exactly 16 characters")

    def redacted_summary(self) -> dict[str, str]:
        return {
            "device_id": self.device_id,
            "ip": self.ip,
            "protocol_version": self.protocol_version,
            "local_key": redact_secret(self.local_key),
            "source": self.source,
        }


@dataclass(frozen=True)
class CloudCredential:
    device_id: str
    broker_host: str
    broker_port: int
    mqtt_username: str
    mqtt_password: str
    mqtt_client_id: str
    will_topic: str = "tuya/smart/will"
    source: str = "frida-mqttconnect"

    def __post_init__(self) -> None:
        if not self.device_id:
            raise ValueError("device id must not be empty")
        if not self.broker_host:
            raise ValueError("broker host must not be empty")
        if self.broker_port <= 0 or self.broker_port > 65535:
            raise ValueError("broker port must be in 1..65535")
        if not self.mqtt_username:
            raise ValueError("mqtt username must not be empty")
        if not self.mqtt_password:
            raise ValueError("mqtt password must not be empty")
        if not self.mqtt_client_id:
            raise ValueError("mqtt clientId must not be empty")

    def redacted_summary(self) -> dict[str, str | int]:
        return {
            "device_id": self.device_id,
            "broker_host": self.broker_host,
            "broker_port": self.broker_port,
            "mqtt_username": redact_secret(self.mqtt_username),
            "mqtt_password": redact_secret(self.mqtt_password),
            "mqtt_client_id": redact_secret(self.mqtt_client_id),
            "will_topic": self.will_topic,
            "source": self.source,
        }


def config_path(paths: StatePaths | None = None) -> Path:
    return (paths or state_paths()).root / "config.toml"


def write_device_credential(
    credential: DeviceCredential, *, paths: StatePaths | None = None
) -> Path:
    state = paths or ensure_state_dirs()
    path = config_path(state)
    existing = _load_config(path)
    devices = _ensure_section(existing, "device")
    devices[credential.device_id] = {
        "ip": credential.ip,
        "protocol_version": credential.protocol_version,
        "local_key": credential.local_key,
        "source": credential.source,
    }
    _write_config_atomic(path, existing)
    return path


def write_cloud_credential(credential: CloudCredential, *, paths: StatePaths | None = None) -> Path:
    state = paths or ensure_state_dirs()
    path = config_path(state)
    existing = _load_config(path)
    cloud = _ensure_section(existing, "cloud")
    cloud[credential.device_id] = {
        "broker_host": credential.broker_host,
        "broker_port": credential.broker_port,
        "mqtt_username": credential.mqtt_username,
        "mqtt_password": credential.mqtt_password,
        "mqtt_client_id": credential.mqtt_client_id,
        "will_topic": credential.will_topic,
        "source": credential.source,
    }
    _write_config_atomic(path, existing)
    return path


def read_device_credential(*, device_id: str, paths: StatePaths | None = None) -> DeviceCredential:
    raw = _read_entry(paths, "device", device_id)
    local_key = raw.get("local_key")
    if not isinstance(local_key, str):
        raise ValueError(f"config device {device_id} does not contain local_key")
    return DeviceCredential(
        device_id=device_id,
        ip=_string_field(raw, "ip", ""),
        protocol_version=_string_field(raw, "protocol_version", DEFAULT_PROTOCOL_VERSION),
        local_key=local_key,
        source=_string_field(raw, "source", "manual"),
    )


def read_cloud_credential(*, device_id: str, paths: StatePaths | None = None) -> CloudCredential:
    raw = _read_entry(paths, "cloud", device_id)
    port = raw.get("broker_port", 8883)
    if not isinstance(port, int):
        raise ValueError("broker_port must be an integer")
    return CloudCredential(
        device_id=device_id,
        broker_host=_string_field(raw, "broker_host", ""),
        broker_port=port,
        mqtt_username=_string_field(raw, "mqtt_username", ""),
        mqtt_password=_string_field(raw, "mqtt_password", ""),
        mqtt_client_id=_string_field(raw, "mqtt_client_id", ""),
        will_topic=_string_field(raw, "will_topic", "tuya/smart/will"),
        source=_string_field(raw, "source", "manual"),
    )


def _read_entry(paths: StatePaths | None, section: str, device_id: str) -> dict[str, Any]:
    path = config_path(paths)
    if not path.exists():
        raise FileNotFoundError(f"config not found: {path}")
    data = _load_config(path)
    section_data = data.get(section)
    if not isinstance(section_data, dict):
        raise ValueError(f"config does not contain a [{section}] table")
    raw = section_data.get(device_id)
    if not isinstance(raw, dict):
        raise ValueError(f"config does not contain {section} entry for {device_id}")
    return raw


def _ensure_section(data: dict[str, Any], section: str) -> dict[str, Any]:
    current = data.get(section)
    if current is None:
        new_section: dict[str, Any] = {}
        data[section] = new_section
        return new_section
    if not isinstance(current, dict):
        raise ValueError(f"config [{section}] section is not a table")
    return current


def _string_field(raw: dict[str, Any], name: str, default: str) -> str:
    value = raw.get(name, default)
    if not isinstance(value, str):
        raise ValueError(f"config field {name} must be a string")
    return value


def _load_config(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"unable to parse {path}: {exc}") from exc


def _write_config_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = _dump_config(data)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(body)
    with suppress(OSError):
        path.chmod(0o600)


def _dump_config(data: dict[str, Any]) -> str:
    lines: list[str] = []
    for top_key in sorted(data.keys()):
        section = data[top_key]
        if not isinstance(section, dict):
            continue
        for entry_key in sorted(section.keys()):
            entry = section[entry_key]
            if not isinstance(entry, dict):
                continue
            lines.append(f'[{top_key}."{_escape_toml_string(entry_key)}"]')
            for field in sorted(entry.keys()):
                value = entry[field]
                lines.append(f"{field} = {_format_value(value)}")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _format_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    return f'"{_escape_toml_string(str(value))}"'


def _escape_toml_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')
