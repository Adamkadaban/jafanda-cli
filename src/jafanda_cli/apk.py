from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field, replace
from hashlib import sha256
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as ET
from yaml import YAMLError, safe_load

from jafanda_cli.config import redact_secret

ANDROID_NS = "http://schemas.android.com/apk/res/android"
DEFAULT_APKTOOL_CACHE_ROOT = Path(
    os.environ.get("JAFANDA_APKTOOL_CACHE") or Path.home() / ".cache" / "jafanda" / "apktool"
)
DEFAULT_APKTOOL_TIMEOUT_SECONDS = 300
MAX_PLUGIN_FIELD_DEPTH = 32
MAX_PLUGIN_FIELD_COUNT = 2_000
MAX_STATIC_TEXT_FILE_BYTES = 1_000_000
MAX_TUYA_COMPONENT_EVIDENCE = 50
MAX_TUYA_STRING_EVIDENCE = 50
TEXT_SCAN_SUFFIXES = {
    ".json",
    ".meta",
    ".properties",
    ".smali",
    ".txt",
    ".xml",
    ".yml",
    ".yaml",
}
PROTOCOL_34_PATTERN = re.compile(
    r"\b(?:protocol|pv|version|tuya|thingclips|local)[^\n]{0,80}3\.4(?![\d.])",
    re.IGNORECASE,
)
THINGCLIPS_TUYA_PATH_TOKENS = (
    "thingclips",
    "tuya",
    "thing_uni_plugins",
    "meta-inf/thing",
)
HIGH_VALUE_DEVICE_ROUTE = "TUNIDeviceControlManager.getDeviceInfo"
HIGH_VALUE_DEVICE_ROUTE_FIELDS = (
    "localKey",
    "schema",
    "dps",
    "dpName",
    "devId",
    "productId",
    "pv",
)
SECONDARY_ROUTE_FILES = (
    "TUNIActivationManager.json",
    "TUNIGroupManager.json",
)
EMPTY_PLACEHOLDER_PATHS = (
    "assets/api_key.txt",
    "res/raw/credential.bat",
    "res/raw/credential_smartlife.bat",
)
PUBLIC_JF260S_DPS_PRIOR = {
    "1": "power",
    "2": "PM2.5",
    "3": "mode",
    "5": "filter life",
    "7": "child lock",
    "8": "display/light",
    "11": "filter reset",
    "21": "air quality",
    "101": "atmosphere lamp",
    "102": "wind speed",
    "103": "countdown",
}


def _android_attr(name: str) -> str:
    return f"{{{ANDROID_NS}}}{name}"


@dataclass(frozen=True)
class ApkMetadata:
    path: str
    sha256: str
    package_name: str
    version_code: str
    version_name: str
    min_sdk: str | None = None
    target_sdk: str | None = None
    application_class: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "package_name": self.package_name,
            "version_code": self.version_code,
            "version_name": self.version_name,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "application_class": self.application_class,
        }

    def redacted_dict(self) -> dict[str, Any]:
        data = self.to_dict()
        data["path"] = str(Path(self.path).name)
        return data


@dataclass(frozen=True)
class ApkSourceRef:
    path: str
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"path": self.path}
        if self.line is not None:
            data["line"] = self.line
        return data


@dataclass(frozen=True)
class ApkEvidence:
    category: str
    name: str
    value: str | int | bool | None
    source: ApkSourceRef
    confidence: str = "observed"
    secret: bool = False
    notes: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self, *, redact: bool = True) -> dict[str, Any]:
        value = redact_secret(self.value) if redact and self.secret else self.value
        data: dict[str, Any] = {
            "category": self.category,
            "name": self.name,
            "value": value,
            "source": self.source.to_dict(),
            "confidence": self.confidence,
            "secret": self.secret,
        }
        if self.notes:
            data["notes"] = list(self.notes)
        return data


@dataclass(frozen=True)
class ApkStaticInventory:
    metadata: ApkMetadata
    permissions: tuple[str, ...] = field(default_factory=tuple)
    network_security: tuple[ApkEvidence, ...] = field(default_factory=tuple)
    tuya_evidence: tuple[ApkEvidence, ...] = field(default_factory=tuple)
    route_evidence: tuple[ApkEvidence, ...] = field(default_factory=tuple)
    placeholder_files: tuple[ApkEvidence, ...] = field(default_factory=tuple)
    string_evidence: tuple[ApkEvidence, ...] = field(default_factory=tuple)

    def to_dict(self, *, redact: bool = True) -> dict[str, Any]:
        return {
            "metadata": self.metadata.redacted_dict() if redact else self.metadata.to_dict(),
            "permissions": list(self.permissions),
            "network_security": [item.to_dict(redact=redact) for item in self.network_security],
            "tuya_evidence": [item.to_dict(redact=redact) for item in self.tuya_evidence],
            "route_evidence": [item.to_dict(redact=redact) for item in self.route_evidence],
            "placeholder_files": [item.to_dict(redact=redact) for item in self.placeholder_files],
            "string_evidence": [item.to_dict(redact=redact) for item in self.string_evidence],
        }


@dataclass(frozen=True)
class ApkTuyaEvidenceGroups:
    tuya_evidence: tuple[ApkEvidence, ...] = field(default_factory=tuple)
    route_evidence: tuple[ApkEvidence, ...] = field(default_factory=tuple)
    placeholder_files: tuple[ApkEvidence, ...] = field(default_factory=tuple)
    string_evidence: tuple[ApkEvidence, ...] = field(default_factory=tuple)


def parse_apktool_output(apktool_dir: Path) -> ApkStaticInventory:
    """Parse authored apktool-like output into a static inventory."""
    root = apktool_dir.resolve()
    manifest_path = root / "AndroidManifest.xml"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"AndroidManifest.xml not found under {apktool_dir}")

    manifest = _parse_manifest(manifest_path)
    apktool_metadata = _parse_apktool_yml(root / "apktool.yml")
    version_code = manifest.get("version_code") or apktool_metadata.get("version_code") or ""
    version_name = manifest.get("version_name") or apktool_metadata.get("version_name") or ""
    metadata = ApkMetadata(
        path=str(root),
        sha256="",
        package_name=manifest["package_name"],
        version_code=str(version_code),
        version_name=str(version_name),
        min_sdk=manifest.get("min_sdk") or apktool_metadata.get("min_sdk"),
        target_sdk=manifest.get("target_sdk") or apktool_metadata.get("target_sdk"),
        application_class=manifest.get("application_class"),
    )
    return ApkStaticInventory(
        metadata=metadata,
        permissions=tuple(manifest["permissions"]),
        network_security=tuple(manifest["network_security"]),
        tuya_evidence=tuple(
            _parse_thing_plugin_assets(root / "assets" / "thing_uni_plugins", root)
        ),
    )


def scan_apk(
    apk_path: Path,
    *,
    decoded_root: Path | None = None,
    apktool_timeout_seconds: int = DEFAULT_APKTOOL_TIMEOUT_SECONDS,
    cache_root: Path = DEFAULT_APKTOOL_CACHE_ROOT,
) -> ApkStaticInventory:
    apk = validate_apk_path(apk_path)
    apk_sha256 = file_sha256(apk)
    decoded = (
        validate_decoded_root(decoded_root)
        if decoded_root is not None
        else decode_apktool_output(
            apk,
            apk_sha256=apk_sha256,
            timeout_seconds=apktool_timeout_seconds,
            cache_root=cache_root,
        )
    )
    parsed = parse_apktool_output(decoded)
    parsed = replace(
        parsed,
        metadata=replace(parsed.metadata, path=str(apk), sha256=apk_sha256),
    )
    return inventory_with_tuya_evidence(parsed, decoded)


def validate_apk_path(apk_path: Path) -> Path:
    apk = apk_path.expanduser().resolve()
    if not apk.exists():
        raise FileNotFoundError(f"APK not found: {apk_path}")
    if not apk.is_file():
        raise ValueError(f"APK path is not a file: {apk_path}")
    if apk.suffix.lower() != ".apk":
        raise ValueError(f"APK path must end with .apk: {apk_path}")
    return apk


def validate_decoded_root(decoded_root: Path) -> Path:
    root = decoded_root.expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Decoded APK root not found: {decoded_root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Decoded APK root is not a directory: {decoded_root}")
    return root


def file_sha256(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as apk_file:
        for chunk in iter(lambda: apk_file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def decode_apktool_output(
    apk_path: Path,
    *,
    apk_sha256: str,
    timeout_seconds: int,
    cache_root: Path,
) -> Path:
    if timeout_seconds <= 0:
        raise ValueError("apktool timeout must be greater than zero")
    resolved_cache_root = cache_root.expanduser().resolve()
    if resolved_cache_root.exists() and not resolved_cache_root.is_dir():
        raise NotADirectoryError(
            f"apktool cache root must be a directory: {resolved_cache_root} "
            "(set JAFANDA_APKTOOL_CACHE to override)"
        )
    decoded_root = resolved_cache_root / f"{apk_path.stem}-{apk_sha256[:16]}"
    if (decoded_root / "AndroidManifest.xml").is_file():
        return decoded_root

    decoded_root.parent.mkdir(parents=True, exist_ok=True)
    temp_parent = decoded_root.parent / ".tmp"
    temp_parent.mkdir(parents=True, exist_ok=True)
    temp_root = Path(tempfile.mkdtemp(prefix=f"{decoded_root.name}-", dir=temp_parent))
    try:
        subprocess.run(
            ["apktool", "d", str(apk_path), "-o", str(temp_root), "-f"],
            check=True,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
        if decoded_root.exists():
            if decoded_root.is_dir() and not decoded_root.is_symlink():
                shutil.rmtree(decoded_root)
            else:
                decoded_root.unlink()
        temp_root.replace(decoded_root)
    except FileNotFoundError as exc:
        raise RuntimeError("apktool executable not found on PATH") from exc
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"apktool decode exceeded {timeout_seconds} seconds") from exc
    except subprocess.CalledProcessError as exc:
        details = (exc.stderr or exc.stdout or "apktool exited with an error").strip()
        raise RuntimeError(f"apktool decode failed: {details}") from exc
    finally:
        if temp_root.exists():
            shutil.rmtree(temp_root, ignore_errors=True)
    return decoded_root


def scan_tuya_evidence(decoded_root: Path) -> ApkTuyaEvidenceGroups:
    root = decoded_root.resolve()
    if not root.exists():
        raise FileNotFoundError(f"Decoded APK root not found: {decoded_root}")
    if not root.is_dir():
        raise NotADirectoryError(f"Decoded APK root is not a directory: {decoded_root}")

    tuya, routes, protocol = _scan_static_text_evidence(root)
    placeholders = _find_empty_placeholders(root)
    strings = protocol + public_prior_work_evidence()
    return ApkTuyaEvidenceGroups(
        tuya_evidence=tuya,
        route_evidence=routes,
        placeholder_files=placeholders,
        string_evidence=strings,
    )


def _scan_static_text_evidence(
    root: Path,
) -> tuple[tuple[ApkEvidence, ...], tuple[ApkEvidence, ...], tuple[ApkEvidence, ...]]:
    tuya: list[ApkEvidence] = []
    routes: list[ApkEvidence] = []
    protocol: tuple[ApkEvidence, ...] = ()
    path_count = 0
    string_count = 0
    for path in sorted(_iter_static_text_files(root), key=lambda item: _relative_path(root, item)):
        text = _read_text(path)
        relative = _relative_path(root, path)
        relative_lower = relative.lower()
        text_lower = text.lower()
        if any(token in relative_lower for token in THINGCLIPS_TUYA_PATH_TOKENS):
            path_count += 1
            if path_count <= MAX_TUYA_COMPONENT_EVIDENCE:
                tuya.append(
                    ApkEvidence(
                        category="tuya-component",
                        name="ThingClips/Tuya path",
                        value=relative,
                        source=ApkSourceRef(relative),
                    )
                )
        elif "thingclips" in text_lower or "tuya" in text_lower:
            string_count += 1
            if string_count <= MAX_TUYA_STRING_EVIDENCE:
                tuya.append(
                    ApkEvidence(
                        category="tuya-component",
                        name="ThingClips/Tuya string",
                        value=_matched_token(text, ("thingclips", "tuya")),
                        source=ApkSourceRef(
                            relative, _first_line_containing(text, ("thingclips", "tuya"))
                        ),
                    )
                )
        routes.extend(_route_evidence_for_file(path, relative, text))
        if not protocol:
            protocol = _protocol_evidence_for_file(relative, text)
    if path_count > MAX_TUYA_COMPONENT_EVIDENCE:
        tuya.append(_truncated_evidence(root, "path", path_count, MAX_TUYA_COMPONENT_EVIDENCE))
    if string_count > MAX_TUYA_STRING_EVIDENCE:
        tuya.append(_truncated_evidence(root, "string", string_count, MAX_TUYA_STRING_EVIDENCE))
    return tuple(tuya), tuple(routes), protocol


def _truncated_evidence(root: Path, match_type: str, count: int, limit: int) -> ApkEvidence:
    return ApkEvidence(
        category="tuya-component",
        name=f"ThingClips/Tuya {match_type} results truncated",
        value=count,
        source=ApkSourceRef(str(root.name)),
        confidence="truncated",
        notes=(f"Only first {limit} {match_type} matches are reported.",),
    )


def _route_evidence_for_file(path: Path, relative: str, text: str) -> tuple[ApkEvidence, ...]:
    evidence: list[ApkEvidence] = []
    if path.name == "TUNIDeviceControlManager.json" and "getDeviceInfo" in text:
        present_fields = tuple(field for field in HIGH_VALUE_DEVICE_ROUTE_FIELDS if field in text)
        if present_fields:
            evidence.append(
                ApkEvidence(
                    category="route",
                    name=HIGH_VALUE_DEVICE_ROUTE,
                    value=",".join(present_fields),
                    source=ApkSourceRef(relative, _first_line_containing(text, ("getDeviceInfo",))),
                    confidence="high-value-route",
                    notes=(
                        "Success metadata can expose key, schema, DPS, device, "
                        "and protocol fields after app login.",
                    ),
                )
            )
            evidence.extend(
                _field_evidence(relative, text, present_fields, "high-value-route-field")
            )
    if path.name in SECONDARY_ROUTE_FILES and ("localKey" in text or "pv" in text):
        present_fields = tuple(
            field for field in ("localKey", "pv", "devId", "productId") if field in text
        )
        evidence.append(
            ApkEvidence(
                category="route",
                name=path.stem,
                value=",".join(present_fields),
                source=ApkSourceRef(relative, _first_line_containing(text, present_fields)),
                confidence="secondary-route",
                notes=(
                    "Activation/group metadata can identify local-key "
                    "and protocol-version surfaces.",
                ),
            )
        )
        evidence.extend(_field_evidence(relative, text, present_fields, "secondary-route-field"))
    return tuple(evidence)


def _protocol_evidence_for_file(relative: str, text: str) -> tuple[ApkEvidence, ...]:
    if PROTOCOL_34_PATTERN.search(text) is None:
        return ()
    return (
        ApkEvidence(
            category="protocol",
            name="Tuya local protocol",
            value="3.4",
            source=ApkSourceRef(relative, _first_line_containing(text, ("3.4",))),
            confidence="static-evidence",
            notes=(
                "Protocol 3.4 evidence does not recover localKey; "
                "it only informs later local polling/decryption.",
            ),
        ),
    )


def inventory_with_tuya_evidence(
    inventory: ApkStaticInventory,
    decoded_root: Path,
) -> ApkStaticInventory:
    groups = scan_tuya_evidence(decoded_root)
    return replace(
        inventory,
        tuya_evidence=inventory.tuya_evidence + groups.tuya_evidence,
        route_evidence=inventory.route_evidence + groups.route_evidence,
        placeholder_files=inventory.placeholder_files + groups.placeholder_files,
        string_evidence=inventory.string_evidence + groups.string_evidence,
    )


def public_prior_work_evidence() -> tuple[ApkEvidence, ...]:
    return (
        ApkEvidence(
            category="public-prior-work",
            name="Jafanda JF260S DPS map",
            value=", ".join(f"{dps}={label}" for dps, label in PUBLIC_JF260S_DPS_PRIOR.items()),
            source=ApkSourceRef("public-prior-work/make-all-tuya-local"),
            confidence="needs-live-confirmation",
            notes=("Product ID vpb3fd5rhtgd7b4t also appears in conflicting JF500 prior art.",),
        ),
        ApkEvidence(
            category="public-prior-work",
            name="JF260S product/model prior art",
            value="productId=vpb3fd5rhtgd7b4t, modelId=000003y43j",
            source=ApkSourceRef("public-prior-work/make-all-tuya-local"),
            confidence="needs-live-confirmation",
        ),
    )


def _parse_manifest(manifest_path: Path) -> dict[str, Any]:
    try:
        tree = ET.parse(manifest_path)
    except (ET.ParseError, OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Unable to parse AndroidManifest.xml at {manifest_path}: {exc}") from exc
    manifest = tree.getroot()
    package_name = manifest.attrib.get("package", "")
    if not package_name:
        raise ValueError(f"AndroidManifest.xml missing package attribute: {manifest_path}")

    application = manifest.find("application")
    application_name = None
    network_security: list[ApkEvidence] = []
    if application is not None:
        application_name = _qualify_android_name(
            package_name, application.attrib.get(_android_attr("name"))
        )
        network_config = application.attrib.get(_android_attr("networkSecurityConfig"))
        if network_config is not None:
            network_security.append(
                ApkEvidence(
                    category="network-security",
                    name="networkSecurityConfig",
                    value=network_config,
                    source=ApkSourceRef(_relative_source_path(manifest_path)),
                )
            )
        cleartext = application.attrib.get(_android_attr("usesCleartextTraffic"))
        if cleartext is not None:
            network_security.append(
                ApkEvidence(
                    category="network-security",
                    name="usesCleartextTraffic",
                    value=cleartext.lower() == "true",
                    source=ApkSourceRef(_relative_source_path(manifest_path)),
                )
            )

    permissions = sorted(_manifest_permissions(manifest))

    return {
        "package_name": package_name,
        "version_code": manifest.attrib.get(_android_attr("versionCode")),
        "version_name": manifest.attrib.get(_android_attr("versionName")),
        "min_sdk": _sdk_value(manifest, "minSdkVersion"),
        "target_sdk": _sdk_value(manifest, "targetSdkVersion"),
        "application_class": application_name,
        "permissions": permissions,
        "network_security": network_security,
    }


def _parse_apktool_yml(apktool_yml: Path) -> dict[str, str | None]:
    if not apktool_yml.is_file():
        return {}

    try:
        data = safe_load(_apktool_yml_text(apktool_yml)) or {}
    except (YAMLError, UnicodeDecodeError, OSError):
        return {}
    if not isinstance(data, dict):
        return {}
    version_info = data.get("versionInfo")
    sdk_info = data.get("sdkInfo")
    if not isinstance(version_info, dict):
        version_info = {}
    if not isinstance(sdk_info, dict):
        sdk_info = {}

    return {
        "version_code": _optional_string(version_info.get("versionCode"), default=""),
        "version_name": _optional_string(version_info.get("versionName"), default=""),
        "min_sdk": _optional_string(sdk_info.get("minSdkVersion")),
        "target_sdk": _optional_string(sdk_info.get("targetSdkVersion")),
    }


def _apktool_yml_text(apktool_yml: Path) -> str:
    text = apktool_yml.read_text(encoding="utf-8")
    return re.sub(r"\A\ufeff?\s*!!brut\.androlib\.meta\.MetaInfo\s*\r?\n", "", text, count=1)


def _manifest_permissions(manifest: Any) -> set[str]:
    permissions: set[str] = set()
    for child in list(manifest):
        tag_name = str(child.tag).rsplit("}", 1)[-1]
        if not tag_name.startswith("uses-permission"):
            continue
        name = child.attrib.get(_android_attr("name"))
        if name:
            permissions.add(name)
    return permissions


def _optional_string(value: Any, *, default: str | None = None) -> str | None:
    if value is None:
        return default
    return str(value)


def _parse_thing_plugin_assets(plugin_dir: Path, root: Path) -> list[ApkEvidence]:
    if not plugin_dir.is_dir():
        return []

    evidence: list[ApkEvidence] = []
    for plugin_path in sorted(plugin_dir.glob("*.json")):
        source = ApkSourceRef(str(plugin_path.relative_to(root)))
        try:
            data = json.loads(plugin_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            evidence.append(
                ApkEvidence(
                    category="thing-plugin",
                    name=plugin_path.stem,
                    value="invalid-json",
                    source=source,
                    confidence="parse-error",
                    notes=(str(exc),),
                )
            )
            continue
        evidence.append(
            ApkEvidence(
                category="thing-plugin",
                name=plugin_path.stem,
                value=_plugin_module_value(data, plugin_path.stem),
                source=source,
            )
        )
        try:
            evidence.extend(_plugin_field_evidence(data, source, plugin_path.stem))
        except ValueError as exc:
            evidence.append(
                ApkEvidence(
                    category="thing-plugin-field",
                    name=f"{plugin_path.stem}.parse_error",
                    value="invalid-structure",
                    source=source,
                    confidence="parse-error",
                    notes=(str(exc),),
                )
            )
    return evidence


def _plugin_module_value(data: Any, fallback: str) -> str | int | bool | None:
    if not isinstance(data, dict):
        return fallback
    value = data.get("module", fallback)
    if isinstance(value, (str, int, bool)) or value is None:
        return value
    return fallback


def _plugin_field_evidence(data: Any, source: ApkSourceRef, plugin_name: str) -> list[ApkEvidence]:
    evidence: list[ApkEvidence] = []
    for field_path, value in _iter_plugin_scalars(data):
        if not field_path:
            continue
        field_name = field_path[-1]
        evidence.append(
            ApkEvidence(
                category="thing-plugin-field",
                name=".".join((plugin_name, *field_path)),
                value=value,
                source=source,
                secret=field_name.lower() in {"localkey", "token", "secret", "password"},
            )
        )
    return evidence


def _iter_plugin_scalars(
    data: Any, prefix: tuple[str, ...] = ()
) -> list[tuple[tuple[str, ...], str | int | bool | None]]:
    if len(prefix) > MAX_PLUGIN_FIELD_DEPTH:
        raise ValueError("plugin JSON nesting exceeds maximum depth")
    if isinstance(data, dict):
        items: list[tuple[tuple[str, ...], str | int | bool | None]] = []
        for key, value in data.items():
            items.extend(_iter_plugin_scalars(value, (*prefix, str(key))))
            if len(items) > MAX_PLUGIN_FIELD_COUNT:
                raise ValueError("plugin JSON scalar count exceeds maximum")
        return items
    if isinstance(data, list):
        if all(not isinstance(item, (dict, list)) for item in data):
            return [(prefix, ",".join(str(item) for item in data))]
        items = []
        for index, value in enumerate(data):
            items.extend(_iter_plugin_scalars(value, (*prefix, str(index))))
            if len(items) > MAX_PLUGIN_FIELD_COUNT:
                raise ValueError("plugin JSON scalar count exceeds maximum")
        return items
    if isinstance(data, (str, int, bool)) or data is None:
        return [(prefix, data)]
    return []


def _find_empty_placeholders(root: Path) -> tuple[ApkEvidence, ...]:
    evidence: list[ApkEvidence] = []
    for relative in EMPTY_PLACEHOLDER_PATHS:
        path = root / relative
        try:
            is_empty_placeholder = path.is_file() and path.read_bytes() == b""
        except OSError:
            continue
        if is_empty_placeholder:
            evidence.append(
                ApkEvidence(
                    category="placeholder-file",
                    name=relative,
                    value="empty",
                    source=ApkSourceRef(relative),
                    confidence="observed-empty",
                    notes=(
                        "Known placeholder; do not treat as a credential source "
                        "unless a future APK changes.",
                    ),
                )
            )
    return tuple(evidence)


def _field_evidence(
    relative: str,
    text: str,
    fields: tuple[str, ...],
    confidence: str,
) -> tuple[ApkEvidence, ...]:
    return tuple(
        ApkEvidence(
            category="route-field",
            name=field,
            value="declared",
            source=ApkSourceRef(relative, _first_line_containing(text, (field,))),
            confidence=confidence,
        )
        for field in fields
    )


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _iter_static_text_files(root: Path) -> tuple[Path, ...]:
    files: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in TEXT_SCAN_SUFFIXES:
            continue
        try:
            if path.stat().st_size > MAX_STATIC_TEXT_FILE_BYTES:
                continue
        except OSError:
            continue
        files.append(path)
    return tuple(files)


def _relative_path(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _first_line_containing(text: str, needles: tuple[str, ...]) -> int | None:
    lowered_needles = tuple(needle.lower() for needle in needles)
    for line_number, line in enumerate(text.splitlines(), start=1):
        lowered_line = line.lower()
        if any(needle in lowered_line for needle in lowered_needles):
            return line_number
    return None


def _matched_token(text: str, tokens: tuple[str, ...]) -> str:
    lowered_text = text.lower()
    for token in tokens:
        if token.lower() in lowered_text:
            return token
    return tokens[0]


def _sdk_value(manifest: Any, attr_name: str) -> str | None:
    uses_sdk = manifest.find("uses-sdk")
    if uses_sdk is None:
        return None
    return uses_sdk.attrib.get(_android_attr(attr_name))


def _qualify_android_name(package_name: str, name: str | None) -> str | None:
    if name is None:
        return None
    if name.startswith("."):
        return f"{package_name}{name}"
    if "." not in name and package_name:
        return f"{package_name}.{name}"
    return name


def _relative_source_path(path: Path) -> str:
    return path.name
