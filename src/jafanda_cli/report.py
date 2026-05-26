from __future__ import annotations

import json
from dataclasses import dataclass, field
from html import escape
from pathlib import Path
from typing import Any, cast

from jafanda_cli.apk import ApkEvidence, ApkMetadata, ApkSourceRef, ApkStaticInventory


@dataclass(frozen=True)
class ApkEvidenceReport:
    inventory: ApkStaticInventory
    direct_observations: tuple[str, ...] = field(default_factory=tuple)
    hypotheses: tuple[str, ...] = field(default_factory=tuple)
    blocked_routes: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self, *, redact: bool = True) -> dict[str, Any]:
        return {
            "report_type": "apk-static-evidence",
            "inventory": self.inventory.to_dict(redact=redact),
            "direct_observations": list(self.direct_observations),
            "hypotheses": list(self.hypotheses),
            "blocked_routes": list(self.blocked_routes),
        }

    def to_json(self, *, redact: bool = True) -> str:
        return json.dumps(self.to_dict(redact=redact), indent=2, sort_keys=True)

    def to_markdown(self, *, redact: bool = True) -> str:
        inventory = self.inventory.to_dict(redact=redact)
        metadata = inventory["metadata"]
        sections = [
            "# APK Evidence Report",
            "",
            "## Package",
            "",
            "| Field | Value |",
            "|---|---|",
        ]
        for field_name in (
            "path",
            "sha256",
            "package_name",
            "version_code",
            "version_name",
            "min_sdk",
            "target_sdk",
            "application_class",
        ):
            sections.append(f"| `{field_name}` | {markdown_value(metadata.get(field_name))} |")

        sections.extend(
            [
                "",
                "## Direct Observations",
                "",
                markdown_list(self.direct_observations),
                "",
                "## Hypotheses",
                "",
                markdown_list(self.hypotheses),
                "",
                "## Blocked Routes",
                "",
                markdown_list(self.blocked_routes),
                "",
                "## Permissions",
                "",
                markdown_list(tuple(f"`{item}`" for item in inventory["permissions"])),
            ]
        )

        evidence_groups = (
            ("Network Security Evidence", inventory["network_security"]),
            ("ThingClips/Tuya Evidence", inventory["tuya_evidence"]),
            ("Route Evidence", inventory["route_evidence"]),
            ("Placeholder Files", inventory["placeholder_files"]),
            ("String Evidence", inventory["string_evidence"]),
        )
        for title, items in evidence_groups:
            sections.extend(["", f"## {title}", "", markdown_evidence_table(items)])

        return "\n".join(sections).rstrip() + "\n"


def load_apk_report(path: Path) -> ApkEvidenceReport:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("APK report input must be a JSON object")
    return apk_report_from_dict(data)


def write_apk_markdown_report(
    report: ApkEvidenceReport, path: Path, *, redact: bool = True
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report.to_markdown(redact=redact), encoding="utf-8")


def write_apk_json_report(report: ApkEvidenceReport, path: Path, *, redact: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report.to_json(redact=redact) + "\n", encoding="utf-8")


def apk_report_from_dict(data: dict[str, Any]) -> ApkEvidenceReport:
    inventory_data = data.get("inventory", data)
    if not isinstance(inventory_data, dict):
        raise ValueError("APK report input must include an inventory object")
    return ApkEvidenceReport(
        inventory=apk_inventory_from_dict(inventory_data),
        direct_observations=required_string_tuple(
            data.get("direct_observations", []), "direct_observations"
        ),
        hypotheses=required_string_tuple(data.get("hypotheses", []), "hypotheses"),
        blocked_routes=required_string_tuple(data.get("blocked_routes", []), "blocked_routes"),
    )


def apk_inventory_from_dict(data: dict[str, Any]) -> ApkStaticInventory:
    metadata_data = data.get("metadata")
    if not isinstance(metadata_data, dict):
        raise ValueError("APK inventory input must include metadata")
    return ApkStaticInventory(
        metadata=ApkMetadata(
            path=str(metadata_data.get("path", "")),
            sha256=str(metadata_data.get("sha256", "")),
            package_name=str(metadata_data.get("package_name", "")),
            version_code=str(metadata_data.get("version_code", "")),
            version_name=str(metadata_data.get("version_name", "")),
            min_sdk=optional_str(metadata_data.get("min_sdk")),
            target_sdk=optional_str(metadata_data.get("target_sdk")),
            application_class=optional_str(metadata_data.get("application_class")),
        ),
        permissions=string_tuple(data.get("permissions", ())),
        network_security=evidence_group_from_dict(data.get("network_security", ())),
        tuya_evidence=evidence_group_from_dict(data.get("tuya_evidence", ())),
        route_evidence=evidence_group_from_dict(data.get("route_evidence", ())),
        placeholder_files=evidence_group_from_dict(data.get("placeholder_files", ())),
        string_evidence=evidence_group_from_dict(data.get("string_evidence", ())),
    )


def evidence_group_from_dict(items: object) -> tuple[ApkEvidence, ...]:
    if not isinstance(items, list):
        return ()
    return tuple(
        evidence_from_dict(cast("dict[str, Any]", item)) for item in items if isinstance(item, dict)
    )


def evidence_from_dict(data: dict[str, Any]) -> ApkEvidence:
    source_data = data.get("source", {})
    if not isinstance(source_data, dict):
        source_data = {}
    return ApkEvidence(
        category=str(data.get("category", "")),
        name=str(data.get("name", "")),
        value=data.get("value"),
        source=ApkSourceRef(
            path=str(source_data.get("path", "")),
            line=optional_int(source_data.get("line")),
        ),
        confidence=str(data.get("confidence", "observed")),
        secret=bool(data.get("secret", False)),
        notes=string_tuple(data.get("notes", ())),
    )


def optional_str(value: object) -> str | None:
    return None if value is None else str(value)


def optional_int(value: object) -> int | None:
    if value is None:
        return None
    return int(cast("str | bytes | bytearray", value))


def string_tuple(value: object) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(str(item) for item in value)


def required_string_tuple(value: object, field_name: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"APK report field {field_name} must be a list")
    return tuple(str(item) for item in value)


def markdown_list(items: tuple[str, ...]) -> str:
    if not items:
        return "- None recorded."
    return "\n".join(f"- {markdown_value(item)}" for item in items)


def markdown_evidence_table(items: list[dict[str, Any]]) -> str:
    if not items:
        return "No evidence recorded."
    rows = [
        "| Category | Name | Value | Source | Confidence | Notes |",
        "|---|---|---|---|---|---|",
    ]
    for item in items:
        rows.append(
            "| "
            + " | ".join(
                (
                    markdown_value(item.get("category")),
                    markdown_value(item.get("name")),
                    markdown_value(item.get("value")),
                    markdown_source(item.get("source")),
                    markdown_value(item.get("confidence")),
                    markdown_value("; ".join(string_tuple(item.get("notes", ())))),
                )
            )
            + " |"
        )
    return "\n".join(rows)


def markdown_source(source: object) -> str:
    if not isinstance(source, dict):
        return ""
    source_data = cast("dict[str, Any]", source)
    path = str(source_data.get("path", ""))
    line = source_data.get("line")
    suffix = f":{line}" if line is not None else ""
    return markdown_value(f"{path}{suffix}")


def markdown_value(value: object) -> str:
    if value is None:
        return ""
    text = escape(str(value), quote=False).replace("|", "\\|").replace("\n", " ")
    return text
