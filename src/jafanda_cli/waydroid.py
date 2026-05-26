from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from jafanda_cli.config import redact_secret
from jafanda_cli.runner import CommandResult, CommandSpec

JAFANDA_PACKAGE = "com.jafanda.airpurifier"


@dataclass(frozen=True)
class WaydroidStatus:
    available: bool
    session_running: bool
    adb_available: bool
    network_available: bool
    version: str | None = None
    details: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "details", dict(self.details))

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "session_running": self.session_running,
            "adb_available": self.adb_available,
            "network_available": self.network_available,
            "version": self.version,
            "details": dict(sorted(self.details.items())),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


@dataclass(frozen=True)
class WaydroidInstallResult:
    apk_path: str
    package_name: str
    version_name: str | None
    version_code: str | None
    command: CommandResult
    verified: bool = False

    def to_dict(self, *, redact: bool = True) -> dict[str, Any]:
        return {
            "apk_path": redact_secret(self.apk_path) if redact else self.apk_path,
            "package_name": self.package_name,
            "version_name": self.version_name,
            "version_code": self.version_code,
            "verified": self.verified,
            "command": self.command.to_dict(redact=redact),
        }


@dataclass(frozen=True)
class WaydroidLaunchResult:
    package_name: str
    activity: str | None
    manual_actions: tuple[str, ...]
    command: CommandResult
    launched: bool = False

    def to_dict(self, *, redact: bool = True) -> dict[str, Any]:
        return {
            "package_name": self.package_name,
            "activity": self.activity,
            "manual_actions": list(self.manual_actions),
            "launched": self.launched,
            "command": self.command.to_dict(redact=redact),
        }


def waydroid_status_command(timeout_seconds: float = 10) -> CommandSpec:
    return CommandSpec(argv=("waydroid", "status"), timeout_seconds=timeout_seconds)


def waydroid_install_command(apk_path: str, timeout_seconds: float = 120) -> CommandSpec:
    return CommandSpec(
        argv=("waydroid", "app", "install", apk_path),
        timeout_seconds=timeout_seconds,
        secret_args=(apk_path,),
    )


def waydroid_launch_command(
    package_name: str = JAFANDA_PACKAGE, timeout_seconds: float = 30
) -> CommandSpec:
    return CommandSpec(
        argv=("waydroid", "app", "launch", package_name),
        timeout_seconds=timeout_seconds,
    )


def default_manual_actions() -> tuple[str, ...]:
    return (
        "Log in to the Jafanda app.",
        "Select the JF260S purifier.",
        "Change fan level once while capture markers are recorded.",
    )
