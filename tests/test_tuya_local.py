from __future__ import annotations

from typing import Any

import pytest

from jafanda_cli.keys import DeviceCredential
from jafanda_cli.tuya_local import read_status


class FakeTinyTuyaDevice:
    def __init__(self, responses: dict[str, Any]) -> None:
        self.responses = responses
        self.version: float | str | None = None
        self.persistent: bool | None = None
        self.timeout: float | None = None

    def set_version(self, version: float | str) -> None:
        self.version = version

    def set_socketPersistent(self, persistent: bool) -> None:
        self.persistent = persistent

    def set_socketTimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def status(self) -> dict[str, Any]:
        response = self.responses["status"]
        if isinstance(response, Exception):
            raise response
        return response

    def updatedps(self) -> dict[str, Any]:
        response = self.responses["updatedps"]
        if isinstance(response, Exception):
            raise response
        return response


def test_read_status_returns_normalized_dps() -> None:
    fake = FakeTinyTuyaDevice({"status": {"dps": {2: 4, "21": "great"}}, "updatedps": {}})

    status = read_status(_credential(), device_factory=lambda *_: fake)

    assert status.dps == {"2": 4, "21": "great"}
    assert status.source_method == "status"
    assert fake.version == 3.4
    assert fake.persistent is True
    assert fake.timeout == 5.0


def test_read_status_uses_updatedps_fallback() -> None:
    fake = FakeTinyTuyaDevice({"status": {"error": "empty"}, "updatedps": {"dps": {"2": 5}}})

    status = read_status(_credential(), device_factory=lambda *_: fake)

    assert status.dps == {"2": 5}
    assert status.source_method == "updatedps"


def test_read_status_reports_failed_probe() -> None:
    fake = FakeTinyTuyaDevice(
        {"status": RuntimeError("wrong key"), "updatedps": RuntimeError("wrong version")}
    )

    with pytest.raises(RuntimeError, match="wrong key"):
        read_status(_credential(), device_factory=lambda *_: fake)


def _credential() -> DeviceCredential:
    return DeviceCredential(
        device_id="device-1",
        ip="192.0.2.10",
        protocol_version="3.4",
        local_key="abcdefghijklmnop",
    )
