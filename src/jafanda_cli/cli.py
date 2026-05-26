from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import click

from jafanda_cli import __version__
from jafanda_cli.apk import DEFAULT_APKTOOL_TIMEOUT_SECONDS, ApkStaticInventory, scan_apk
from jafanda_cli.cloud import CloudSubscribeResult, subscribe_once
from jafanda_cli.config import ensure_state_dirs
from jafanda_cli.dps import JF260S_FIELD_BY_DPS, map_status, mapping_as_dict
from jafanda_cli.keys import (
    CloudCredential,
    DeviceCredential,
    read_cloud_credential,
    read_device_credential,
    write_cloud_credential,
    write_device_credential,
)
from jafanda_cli.report import (
    ApkEvidenceReport,
    load_apk_report,
    write_apk_json_report,
    write_apk_markdown_report,
)
from jafanda_cli.tuya_local import read_status, validate_credential


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__)
def main() -> None:
    """Analyze Jafanda air purifier APK, captures, and telemetry routes."""


@main.group()
def apk() -> None:
    """Inspect the Jafanda APK without committing decoded vendor output."""


@apk.command()
@click.option("--apk", "apk_path", type=click.Path(path_type=Path), required=True)
@click.option(
    "--decoded-root",
    type=click.Path(path_type=Path),
    help="Use an existing apktool decoded directory instead of invoking apktool.",
)
@click.option("--out", type=click.Path(path_type=Path), required=True)
@click.option("--apktool-timeout", default=DEFAULT_APKTOOL_TIMEOUT_SECONDS, show_default=True)
def scan(apk_path: Path, decoded_root: Path | None, out: Path, apktool_timeout: int) -> None:
    """Decode or parse the APK and write a redacted static evidence report."""
    try:
        inventory = scan_apk(
            apk_path,
            decoded_root=decoded_root,
            apktool_timeout_seconds=apktool_timeout,
        )
    except (
        OSError,
        RuntimeError,
        ValueError,
    ) as exc:
        raise click.ClickException(str(exc)) from exc

    report = ApkEvidenceReport(
        inventory=inventory,
        direct_observations=apk_scan_direct_observations(inventory),
        hypotheses=(
            "Authenticated app state may expose schema and DPS metadata through getDeviceInfo.",
            "Group or activation metadata may expose local-key and protocol-version "
            "surfaces after login.",
        ),
        blocked_routes=(
            "APK static evidence alone does not recover a live localKey.",
            "Tuya protocol 3.4 traffic remains encrypted without a valid localKey and handshake.",
        ),
    )
    try:
        write_apk_json_report(report, out)
    except OSError as exc:
        raise click.ClickException(f"Unable to write APK report: {exc}") from exc
    click.echo(f"Wrote APK static report: {out}")


def apk_scan_direct_observations(inventory: ApkStaticInventory) -> tuple[str, ...]:
    metadata = inventory.metadata
    observations = [
        f"The analyzed APK package is {metadata.package_name}.",
        f"The APK version is {metadata.version_name} with versionCode {metadata.version_code}.",
    ]
    if metadata.application_class:
        observations.append(f"The application class is {metadata.application_class}.")
    if inventory.tuya_evidence:
        observations.append("ThingClips/Tuya static evidence is present in the decoded APK.")
    if any(
        item.name == "TUNIDeviceControlManager.getDeviceInfo" for item in inventory.route_evidence
    ):
        observations.append(
            "TUNIDeviceControlManager.getDeviceInfo declares schema, DPS, device, "
            "or protocol fields."
        )
    if inventory.placeholder_files:
        observations.append("Known credential placeholder files are present and empty.")
    return tuple(observations)


@main.group()
def waydroid() -> None:
    """Install and launch the APK in Waydroid for live capture."""


@waydroid.command("install")
@click.option("--apk", "apk_path", type=click.Path(path_type=Path), required=True)
def waydroid_install(apk_path: Path) -> None:
    """Placeholder Waydroid install command."""
    if not apk_path.exists():
        raise click.ClickException(f"APK not found: {apk_path}")
    click.echo(f"Waydroid install scaffold ready for {apk_path}")


@main.group()
def capture() -> None:
    """Capture Waydroid app traffic with operator markers."""


@capture.command("session")
@click.option("--device", required=True, help="Tuya/Jafanda device ID.")
@click.option("--markers", default="login,device_select,fan_level", show_default=True)
@click.option("--out", type=click.Path(path_type=Path), required=True)
def capture_session(device: str, markers: str, out: Path) -> None:
    """Placeholder capture command for the bootstrap scaffold."""
    ensure_state_dirs()
    click.echo(f"Capture scaffold ready for {device} with markers {markers} -> {out}")


@main.group()
def traffic() -> None:
    """Analyze packet captures for Tuya, HTTP, MQTT, and subscription behavior."""


@traffic.command("analyze")
@click.option("--capture", "capture_path", type=click.Path(path_type=Path), required=True)
@click.option("--markers", type=click.Path(path_type=Path))
@click.option("--out", type=click.Path(path_type=Path), required=True)
def traffic_analyze(capture_path: Path, markers: Path | None, out: Path) -> None:
    """Placeholder traffic analysis command."""
    click.echo(f"Traffic analysis scaffold ready for {capture_path} -> {out}")
    if markers is not None:
        click.echo(f"Marker scaffold ready for {markers}")


@main.group()
def report() -> None:
    """Generate redacted evidence reports."""


@report.command("apk")
@click.option("--input", "input_path", type=click.Path(path_type=Path), required=True)
@click.option("--markdown", "markdown_path", type=click.Path(path_type=Path))
@click.option("--json-out", "json_path", type=click.Path(path_type=Path))
@click.option("--unredacted", is_flag=True, help="Include secret values in generated reports.")
def report_apk(
    input_path: Path, markdown_path: Path | None, json_path: Path | None, unredacted: bool
) -> None:
    """Generate APK evidence reports from scan JSON."""
    if not input_path.exists():
        raise click.ClickException(f"APK report input not found: {input_path}")
    try:
        apk_report = load_apk_report(input_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise click.ClickException(f"Invalid APK report input: {exc}") from exc
    redact = not unredacted
    if markdown_path is None and json_path is None:
        click.echo(apk_report.to_json(redact=redact))
        return
    if markdown_path is not None:
        write_apk_markdown_report(apk_report, markdown_path, redact=redact)
        click.echo(f"Wrote APK markdown report: {markdown_path}")
    if json_path is not None:
        write_apk_json_report(apk_report, json_path, redact=redact)
        click.echo(f"Wrote APK JSON report: {json_path}")


@main.group()
def local() -> None:
    """Discover and query Tuya local protocol endpoints."""


@local.command("discover")
@click.option("--target", required=True, help="Device IP address or discovery target.")
@click.option("--json", "as_json", is_flag=True)
def local_discover(target: str, as_json: bool) -> None:
    """Placeholder local discovery command."""
    suffix = " as JSON" if as_json else ""
    click.echo(f"Local discovery scaffold ready for {target}{suffix}")


@main.command()
@click.option("--device", required=True, help="Tuya/Jafanda device ID.")
@click.option("--json", "as_json", is_flag=True)
@click.option("--out", type=click.Path(path_type=Path))
def status(device: str, as_json: bool, out: Path | None) -> None:
    """Fetch current raw status through the selected route."""
    try:
        credential = read_device_credential(device_id=device)
        payload = read_status(credential).to_dict()
        _emit_payload(payload, as_json=as_json, out=out)
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc


@main.group()
def key() -> None:
    """Import and validate localKey candidates without printing secrets."""


@key.command("import")
@click.option("--device", required=True, help="Tuya/Jafanda device ID.")
@click.option("--ip", required=True, help="LAN IP address for the device.")
@click.option("--protocol-version", default="3.4", show_default=True)
@click.option("--local-key", prompt=True, hide_input=True, confirmation_prompt=False)
def key_import(device: str, ip: str, protocol_version: str, local_key: str) -> None:
    """Store a local Tuya key in ignored local state."""
    try:
        credential = DeviceCredential(
            device_id=device,
            ip=ip,
            protocol_version=protocol_version,
            local_key=local_key,
        )
        path = write_device_credential(credential)
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Stored local Tuya credential for {device} in {path}")
    click.echo(json.dumps(credential.redacted_summary(), sort_keys=True))


@key.command("validate")
@click.option("--device", required=True, help="Tuya/Jafanda device ID.")
def key_validate(device: str) -> None:
    """Validate the stored localKey with a bounded Tuya local status probe."""
    try:
        credential = read_device_credential(device_id=device)
        result = validate_credential(credential)
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(
        json.dumps(
            {
                "device_id": result.device_id,
                "ip": result.ip,
                "protocol_version": result.protocol_version,
                "route": result.route,
                "source_method": result.source_method,
                "valid": True,
            },
            sort_keys=True,
        )
    )


@main.group()
def dps() -> None:
    """Infer and validate JF260S DPS mappings."""


@dps.command("map")
@click.option("--json", "as_json", is_flag=True)
def dps_map(as_json: bool) -> None:
    """Print the live-confirmed JF260S DPS mapping."""
    payload = mapping_as_dict()
    if as_json:
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return
    for dps_id, field in payload.items():
        unit = f" {field['unit']}" if field["unit"] else ""
        click.echo(f"{dps_id}: {field['name']} ({field['confidence']}){unit}")


@main.group()
def routes() -> None:
    """Rank and run evidence-backed extraction routes."""


@main.group()
def cloud() -> None:
    """Receive purifier telemetry over the Tuya cloud broker."""


@cloud.command("import")
@click.option("--device", required=True, help="Tuya/Jafanda device ID.")
@click.option("--broker-host", default="m1-us.iotbing.com", show_default=True)
@click.option("--broker-port", default=8883, show_default=True, type=int)
@click.option(
    "--mqtt-username",
    prompt="MQTT username",
    hide_input=True,
    confirmation_prompt=False,
)
@click.option(
    "--mqtt-password",
    prompt="MQTT password",
    hide_input=True,
    confirmation_prompt=False,
)
@click.option(
    "--mqtt-client-id",
    prompt="MQTT clientId",
    hide_input=True,
    confirmation_prompt=False,
)
@click.option("--will-topic", default="tuya/smart/will", show_default=True)
def cloud_import(
    device: str,
    broker_host: str,
    broker_port: int,
    mqtt_username: str,
    mqtt_password: str,
    mqtt_client_id: str,
    will_topic: str,
) -> None:
    """Store Tuya cloud MQTT credentials (captured from the official app)."""
    try:
        credential = CloudCredential(
            device_id=device,
            broker_host=broker_host,
            broker_port=broker_port,
            mqtt_username=mqtt_username,
            mqtt_password=mqtt_password,
            mqtt_client_id=mqtt_client_id,
            will_topic=will_topic,
        )
        path = write_cloud_credential(credential)
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Stored cloud credential for {device} in {path}")
    click.echo(json.dumps(credential.redacted_summary(), sort_keys=True))


@cloud.command("subscribe")
@click.option("--device", required=True, help="Tuya/Jafanda device ID.")
@click.option("--messages", default=1, show_default=True, type=int)
@click.option("--timeout", default=30.0, show_default=True, type=float)
@click.option("--json", "as_json", is_flag=True)
@click.option("--out", type=click.Path(path_type=Path))
def cloud_subscribe(
    device: str, messages: int, timeout: float, as_json: bool, out: Path | None
) -> None:
    """Subscribe to cloud DPS updates and decrypt them with the local key."""
    try:
        cloud_cred = read_cloud_credential(device_id=device)
        device_cred = read_device_credential(device_id=device)
    except (FileNotFoundError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    try:
        result = subscribe_once(
            cloud_cred,
            device_cred,
            timeout_seconds=timeout,
            max_messages=messages,
        )
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    payload = _cloud_result_payload(result)
    _emit_payload(payload, as_json=as_json, out=out)
    if not result.messages:
        raise click.ClickException(result.error or "no cloud DPS messages received")


@cloud.command("air")
@click.option("--device", required=True, help="Tuya/Jafanda device ID.")
@click.option("--timeout", default=30.0, show_default=True, type=float)
@click.option("--json", "as_json", is_flag=True)
@click.option("--out", type=click.Path(path_type=Path))
def cloud_air(device: str, timeout: float, as_json: bool, out: Path | None) -> None:
    """Wait for one cloud DPS update and emit it as labeled air telemetry."""
    try:
        cloud_cred = read_cloud_credential(device_id=device)
        device_cred = read_device_credential(device_id=device)
        result = subscribe_once(cloud_cred, device_cred, timeout_seconds=timeout, max_messages=1)
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    if not result.messages:
        raise click.ClickException(result.error or "no cloud DPS messages received")
    payload = _cloud_air_payload(device_cred.device_id, result.messages[-1])
    _emit_payload(payload, as_json=as_json, out=out)


def _cloud_result_payload(result: CloudSubscribeResult) -> dict[str, Any]:
    return {
        "route": "tuya-cloud-mqtt",
        "connected": result.connected,
        "messages": [m.to_dict() for m in result.messages],
        "error": result.error,
    }


def _cloud_air_payload(device_id: str, message: Any) -> dict[str, Any]:
    raw_dps = message.dps
    fields: dict[str, dict[str, Any]] = {}
    unresolved: dict[str, Any] = {}
    for dps_id, value in raw_dps.items():
        field = JF260S_FIELD_BY_DPS.get(str(dps_id))
        if field is None:
            unresolved[str(dps_id)] = value
            continue
        info: dict[str, Any] = {
            "value": value,
            "dps": field.dps,
            "label": field.label,
            "confidence": field.confidence,
            "source": field.source,
        }
        if field.unit is not None:
            info["unit"] = field.unit
        fields[field.name] = info
    return {
        "device_id": device_id,
        "route": "tuya-cloud-mqtt",
        "topic": message.topic,
        "seq": message.seq,
        "origin": message.origin,
        "crc_ok": message.crc_ok,
        "t": message.timestamp,
        "fields": fields,
        "unresolved_dps": unresolved,
        "raw_dps": raw_dps,
    }


@main.command()
@click.option("--device", required=True, help="Tuya/Jafanda device ID.")
@click.option("--json", "as_json", is_flag=True)
@click.option("--out", type=click.Path(path_type=Path))
def air(device: str, as_json: bool, out: Path | None) -> None:
    """Print current labeled air-quality telemetry."""
    try:
        credential = read_device_credential(device_id=device)
        payload = map_status(read_status(credential))
        _emit_payload(payload, as_json=as_json, out=out)
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc


def _emit_payload(payload: dict[str, Any], *, as_json: bool, out: Path | None) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True) if as_json else _human_status(payload)
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + "\n", encoding="utf-8")
        click.echo(f"Wrote status output: {out}")
        return
    click.echo(text)


def _human_status(payload: dict[str, Any]) -> str:
    fields = payload.get("fields")
    if isinstance(fields, dict):
        lines = [f"{payload.get('device_id', 'device')} via {payload.get('route', 'unknown')}"]
        for name, field in fields.items():
            if not isinstance(field, dict):
                continue
            unit = f" {field['unit']}" if field.get("unit") else ""
            lines.append(f"{name}: {field.get('value')}{unit}")
        return "\n".join(lines)
    dps_payload = payload.get("dps", {})
    return json.dumps(dps_payload, indent=2, sort_keys=True)
