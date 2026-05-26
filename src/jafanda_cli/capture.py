from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jafanda_cli.config import redact_secret
from jafanda_cli.runner import CommandResult, CommandSpec

SECRET_METADATA_TOKENS = (
    "authorization",
    "credential",
    "devid",
    "deviceid",
    "device_id",
    "key",
    "localkey",
    "local_key",
    "password",
    "secret",
    "token",
)


@dataclass(frozen=True)
class CaptureMarker:
    name: str
    timestamp_utc: str
    note: str | None = None

    def to_dict(self, *, redact: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = {"name": self.name, "timestamp_utc": self.timestamp_utc}
        if self.note is not None:
            data["note"] = redact_note(self.note) if redact else self.note
        return data


@dataclass(frozen=True)
class CaptureSessionMetadata:
    device_id: str
    app_package: str
    output_pcapng: str
    marker_manifest: str
    interfaces: tuple[str, ...] = field(default_factory=tuple)
    notes: tuple[str, ...] = field(default_factory=tuple)
    extra: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "extra", dict(self.extra))

    def to_dict(self, *, redact: bool = True) -> dict[str, Any]:
        return {
            "device_id": redact_secret(self.device_id) if redact else self.device_id,
            "app_package": self.app_package,
            "output_pcapng": _redacted_path(self.output_pcapng) if redact else self.output_pcapng,
            "marker_manifest": _redacted_path(self.marker_manifest)
            if redact
            else self.marker_manifest,
            "interfaces": list(self.interfaces),
            "notes": [redact_note(note) for note in self.notes] if redact else list(self.notes),
            "extra": _redacted_extra(self.extra) if redact else dict(sorted(self.extra.items())),
        }


@dataclass(frozen=True)
class CaptureSessionResult:
    metadata: CaptureSessionMetadata
    markers: tuple[CaptureMarker, ...]
    command: CommandResult
    pcapng_bytes: int | None = None

    @property
    def ok(self) -> bool:
        return self.command.ok and self.pcapng_bytes is not None and self.pcapng_bytes > 0

    def to_dict(self, *, redact: bool = True) -> dict[str, Any]:
        return {
            "metadata": self.metadata.to_dict(redact=redact),
            "markers": [marker.to_dict(redact=redact) for marker in self.markers],
            "command": self.command.to_dict(redact=redact),
            "pcapng_bytes": self.pcapng_bytes,
            "ok": self.ok,
        }

    def marker_manifest_dict(self, *, redact: bool = True) -> dict[str, Any]:
        return {
            "metadata": self.metadata.to_dict(redact=redact),
            "markers": [marker.to_dict(redact=redact) for marker in self.markers],
        }

    def marker_manifest_json(self, *, redact: bool = True) -> str:
        return json.dumps(self.marker_manifest_dict(redact=redact), indent=2, sort_keys=True)


def new_marker(name: str, note: str | None = None, *, at: datetime | None = None) -> CaptureMarker:
    timestamp = at or datetime.now(UTC)
    if timestamp.tzinfo is None or timestamp.tzinfo.utcoffset(timestamp) is None:
        raise ValueError("marker timestamp must be timezone-aware")
    timestamp = timestamp.astimezone(UTC).replace(microsecond=0)
    return CaptureMarker(
        name=name, timestamp_utc=timestamp.isoformat().replace("+00:00", "Z"), note=note
    )


def write_marker_manifest(result: CaptureSessionResult, path: Path, *, redact: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(result.marker_manifest_json(redact=redact) + "\n", encoding="utf-8")


def capture_command(
    output_pcapng: str,
    *,
    interfaces: tuple[str, ...] = (),
    timeout_seconds: float = 600,
) -> CommandSpec:
    argv = ["dumpcap", "-w", output_pcapng]
    for interface in interfaces:
        argv.extend(("-i", interface))
    return CommandSpec(argv=tuple(argv), timeout_seconds=timeout_seconds)


def redact_note(note: str) -> str:
    return re.sub(
        r"(?i)\b(localKey|local_key|token|password|authorization)=([^\s,;]+)",
        lambda match: f"{match.group(1)}={redact_secret(match.group(2))}",
        note,
    )


def _redacted_extra(extra: dict[str, str]) -> dict[str, str]:
    return {
        key: redact_secret(value) if value and _looks_secret_metadata_key(key) else value
        for key, value in sorted(extra.items())
    }


def _redacted_path(path: str) -> str:
    return Path(path).name if path else path


def _looks_secret_metadata_key(key: str) -> bool:
    lowered = key.lower()
    segments = tuple(segment for segment in re.split(r"[^a-z0-9]+", lowered) if segment)
    return (
        lowered in SECRET_METADATA_TOKENS
        or any(segment in SECRET_METADATA_TOKENS for segment in segments)
        or lowered in {"devid", "localkey"}
    )
