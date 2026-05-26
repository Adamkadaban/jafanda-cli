from datetime import UTC, datetime, timedelta, timezone

from jafanda_cli.capture import (
    CaptureMarker,
    CaptureSessionMetadata,
    CaptureSessionResult,
    capture_command,
    new_marker,
    redact_note,
    write_marker_manifest,
)
from jafanda_cli.config import REDACTED
from jafanda_cli.runner import CommandResult, CommandSpec


def test_capture_models_serialize_redacted_session() -> None:
    extra = {
        "devId": "example-device-id-1234",
        "deviceId": "example-device-id-1234",
        "device_id": "example-device-id-1234",
        "local_key": "0123456789abcdef",
        "model": "JF260S",
    }
    command = CommandSpec(
        argv=("dumpcap", "-w", ".jafanda/captures/live.pcapng"),
        timeout_seconds=600,
        env={"TUYA_TOKEN": "abcdef123456"},
    )
    result = CaptureSessionResult(
        metadata=CaptureSessionMetadata(
            device_id="example-device-id-1234",
            app_package="com.jafanda.airpurifier",
            output_pcapng="/tmp/private/live.pcapng",
            marker_manifest="/tmp/private/live.markers.json",
            interfaces=("waydroid0",),
            notes=("localKey=0123456789abcdef observed from fixture",),
            extra=extra,
        ),
        markers=(CaptureMarker("login", "2026-05-25T00:00:00Z", "token=abcdef123456"),),
        command=CommandResult(command=command, returncode=0, stdout="capture complete"),
        pcapng_bytes=42,
    )
    extra["model"] = "mutated"

    data = result.to_dict()

    assert data["ok"] is True
    assert data["metadata"]["output_pcapng"] == "live.pcapng"
    assert data["metadata"]["marker_manifest"] == "live.markers.json"
    assert data["metadata"]["device_id"] == f"ex{REDACTED}34"
    assert data["metadata"]["extra"]["devId"] == f"ex{REDACTED}34"
    assert data["metadata"]["extra"]["deviceId"] == f"ex{REDACTED}34"
    assert data["metadata"]["extra"]["device_id"] == f"ex{REDACTED}34"
    assert data["metadata"]["extra"]["local_key"] == f"01{REDACTED}ef"
    assert data["metadata"]["extra"]["model"] == "JF260S"
    assert (
        CaptureSessionMetadata(
            device_id="device",
            app_package="pkg",
            output_pcapng="out",
            marker_manifest="markers",
            extra={"local_key": "", "monkey": "visible"},
        ).to_dict()["extra"]["monkey"]
        == "visible"
    )
    assert (
        CaptureSessionMetadata(
            device_id="device",
            app_package="pkg",
            output_pcapng="out",
            marker_manifest="markers",
            extra={"local_key": ""},
        ).to_dict()["extra"]["local_key"]
        == ""
    )
    assert data["command"]["command"]["env"]["TUYA_TOKEN"] == f"ab{REDACTED}56"
    assert "0123456789abcdef" not in result.marker_manifest_json()
    assert "abcdef123456" not in result.marker_manifest_json()


def test_capture_command_builds_dumpcap_boundary() -> None:
    command = capture_command("out.pcapng", interfaces=("waydroid0", "wlan0"), timeout_seconds=30)

    assert command.argv == ("dumpcap", "-w", "out.pcapng", "-i", "waydroid0", "-i", "wlan0")
    assert command.timeout_seconds == 30


def test_marker_timestamp_can_be_fixed_for_fixtures() -> None:
    marker = new_marker("fan_level_after", at=datetime(2026, 5, 25, 1, 2, 3, tzinfo=UTC))

    assert marker.to_dict() == {
        "name": "fan_level_after",
        "timestamp_utc": "2026-05-25T01:02:03Z",
    }


def test_marker_timestamp_normalizes_to_utc() -> None:
    eastern = timezone(timedelta(hours=-4))
    marker = new_marker("login", at=datetime(2026, 5, 24, 21, 2, 3, tzinfo=eastern))

    assert marker.timestamp_utc == "2026-05-25T01:02:03Z"


def test_marker_timestamp_drops_microseconds() -> None:
    marker = new_marker("login", at=datetime(2026, 5, 25, 1, 2, 3, 123456, tzinfo=UTC))

    assert marker.timestamp_utc == "2026-05-25T01:02:03Z"


def test_marker_rejects_naive_datetime() -> None:
    try:
        new_marker("login", at=datetime(2026, 5, 25, 1, 2, 3))
    except ValueError as exc:
        assert "timezone-aware" in str(exc)
    else:
        raise AssertionError("naive marker timestamps should be rejected")


def test_write_marker_manifest_creates_redacted_json(tmp_path) -> None:
    output = tmp_path / "captures" / "live.markers.json"
    command = CommandSpec(argv=("dumpcap", "-w", "live.pcapng"), timeout_seconds=10)
    result = CaptureSessionResult(
        metadata=CaptureSessionMetadata(
            device_id="example-device-id-1234",
            app_package="com.jafanda.airpurifier",
            output_pcapng="live.pcapng",
            marker_manifest=str(output),
        ),
        markers=(CaptureMarker("stop", "2026-05-25T00:00:01Z"),),
        command=CommandResult(command=command, returncode=0),
    )

    write_marker_manifest(result, output)

    text = output.read_text(encoding="utf-8")
    assert '"stop"' in text
    assert "example-device-id-1234" not in text


def test_redact_note_redacts_common_inline_secret_forms() -> None:
    assert redact_note("token=abcdef123456 ready") == f"token=ab{REDACTED}56 ready"
    assert redact_note("local_key=0123456789abcdef ready") == f"local_key=01{REDACTED}ef ready"
    assert redact_note("token=abcdef, token=123456; password=qwerty") == (
        f"token=ab{REDACTED}ef, token=12{REDACTED}56; password=qw{REDACTED}ty"
    )
    assert redact_note("safe note") == "safe note"


def test_failed_capture_result_is_not_ok() -> None:
    command = CommandSpec(argv=("dumpcap", "-w", "live.pcapng"), timeout_seconds=10)
    result = CaptureSessionResult(
        metadata=CaptureSessionMetadata(
            device_id="device",
            app_package="com.jafanda.airpurifier",
            output_pcapng="live.pcapng",
            marker_manifest="live.markers.json",
        ),
        markers=(),
        command=CommandResult(command=command, returncode=1, stderr="permission denied"),
        pcapng_bytes=0,
    )

    assert result.ok is False
    assert result.to_dict()["command"]["stderr"] == "permission denied"
