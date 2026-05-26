from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PROTOCOL_VERSION = "3.4"
REDACTED = "<redacted>"


@dataclass(frozen=True)
class StatePaths:
    root: Path
    captures: Path
    reports: Path


def state_paths(base: Path | None = None) -> StatePaths:
    root = base or Path(os.environ.get("JAFANDA_HOME", ".jafanda"))
    return StatePaths(root=root, captures=root / "captures", reports=root / "reports")


def ensure_state_dirs(base: Path | None = None) -> StatePaths:
    paths = state_paths(base)
    paths.captures.mkdir(parents=True, exist_ok=True)
    paths.reports.mkdir(parents=True, exist_ok=True)
    return paths


def redact_secret(value: object) -> str:
    text = "" if value is None else str(value)
    if not text:
        return REDACTED
    if len(text) <= 4:
        return REDACTED
    return f"{text[:2]}{REDACTED}{text[-2:]}"
