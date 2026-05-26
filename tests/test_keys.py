from __future__ import annotations

import stat
from pathlib import Path

import pytest

from jafanda_cli.config import StatePaths, ensure_state_dirs
from jafanda_cli.keys import (
    CloudCredential,
    DeviceCredential,
    read_cloud_credential,
    read_device_credential,
    write_cloud_credential,
    write_device_credential,
)


def test_write_and_read_device_credential(tmp_path: Path) -> None:
    credential = DeviceCredential(
        device_id="device-1",
        ip="192.0.2.10",
        protocol_version="3.4",
        local_key="abcdefghijklmnop",
    )

    path = write_device_credential(credential, paths=_paths(tmp_path))
    loaded = read_device_credential(device_id="device-1", paths=_paths(tmp_path))

    assert loaded == credential
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_device_credential_rejects_invalid_key_length() -> None:
    with pytest.raises(ValueError, match="exactly 16"):
        DeviceCredential(
            device_id="device-1",
            ip="192.0.2.10",
            protocol_version="3.4",
            local_key="short",
        )


def test_device_credential_redacted_summary_hides_key() -> None:
    credential = DeviceCredential(
        device_id="device-1",
        ip="192.0.2.10",
        protocol_version="3.4",
        local_key="abcdefghijklmnop",
    )

    summary = credential.redacted_summary()

    assert summary["local_key"] == "ab<redacted>op"
    assert "abcdefghijklmnop" not in str(summary)


def test_cloud_credential_round_trip_preserves_secrets(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    write_device_credential(
        DeviceCredential(
            device_id="device-1",
            ip="192.0.2.10",
            protocol_version="3.4",
            local_key="abcdefghijklmnop",
        ),
        paths=paths,
    )
    cloud = CloudCredential(
        device_id="device-1",
        broker_host="m1-us.iotbing.com",
        broker_port=8883,
        mqtt_username="user-token-fixture",
        mqtt_password="pwd-fixture-1234",
        mqtt_client_id="client-fixture-abcdef",
    )

    write_cloud_credential(cloud, paths=paths)
    loaded = read_cloud_credential(device_id="device-1", paths=paths)

    assert loaded == cloud
    device_again = read_device_credential(device_id="device-1", paths=paths)
    assert device_again.local_key == "abcdefghijklmnop"


def test_cloud_credential_redacted_summary_hides_user_pass() -> None:
    cloud = CloudCredential(
        device_id="device-1",
        broker_host="m1-us.iotbing.com",
        broker_port=8883,
        mqtt_username="user-token-fixture",
        mqtt_password="pwd-fixture-1234",
        mqtt_client_id="client-fixture-abcdef",
    )

    summary = cloud.redacted_summary()

    assert "user-token-fixture" not in str(summary)
    assert "pwd-fixture-1234" not in str(summary)
    assert "client-fixture-abcdef" not in str(summary)
    password_summary = summary["mqtt_password"]
    assert isinstance(password_summary, str)
    assert password_summary.startswith("pw")
    assert "<redacted>" in password_summary


def test_cloud_credential_rejects_empty_fields() -> None:
    with pytest.raises(ValueError, match="username"):
        CloudCredential(
            device_id="device-1",
            broker_host="m1-us.iotbing.com",
            broker_port=8883,
            mqtt_username="",
            mqtt_password="pwd",
            mqtt_client_id="client",
        )


def _paths(tmp_path: Path) -> StatePaths:
    return ensure_state_dirs(tmp_path / "state")
