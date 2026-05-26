from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from jafanda_cli.keys import DeviceCredential


class TinyTuyaDevice(Protocol):
    def set_version(self, version: float | str, /) -> None: ...

    def set_socketPersistent(self, persist: bool, /) -> None: ...

    def set_socketTimeout(self, timeout: float, /) -> None: ...

    def status(self) -> dict[str, Any]: ...

    def updatedps(self) -> dict[str, Any]: ...


TinyTuyaFactory = Callable[[str, str, str], TinyTuyaDevice]


@dataclass(frozen=True)
class LocalTuyaStatus:
    device_id: str
    ip: str
    protocol_version: str
    route: str = "tuya-local"
    dps: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)
    source_method: str = "status"

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "ip": self.ip,
            "protocol_version": self.protocol_version,
            "route": self.route,
            "source_method": self.source_method,
            "dps": self.dps,
            "raw": self.raw,
        }


def read_status(
    credential: DeviceCredential,
    *,
    timeout_seconds: float = 5.0,
    device_factory: TinyTuyaFactory | None = None,
) -> LocalTuyaStatus:
    device = _build_device(credential, timeout_seconds, device_factory)
    response = _call_with_fallback(device)
    dps = _extract_dps(response)
    if not dps:
        raise RuntimeError(f"Tuya local response did not contain DPS: {response!r}")
    return LocalTuyaStatus(
        device_id=credential.device_id,
        ip=credential.ip,
        protocol_version=credential.protocol_version,
        dps=dps,
        raw=response,
        source_method=response.get("_source_method", "status")
        if isinstance(response.get("_source_method"), str)
        else "status",
    )


def validate_credential(
    credential: DeviceCredential,
    *,
    timeout_seconds: float = 5.0,
    device_factory: TinyTuyaFactory | None = None,
) -> LocalTuyaStatus:
    return read_status(credential, timeout_seconds=timeout_seconds, device_factory=device_factory)


def _build_device(
    credential: DeviceCredential,
    timeout_seconds: float,
    device_factory: TinyTuyaFactory | None,
) -> TinyTuyaDevice:
    factory = device_factory or _tinytuya_device
    device = factory(credential.device_id, credential.ip, credential.local_key)
    device.set_version(_protocol_version_value(credential.protocol_version))
    device.set_socketPersistent(True)
    device.set_socketTimeout(timeout_seconds)
    return device


def _tinytuya_device(device_id: str, ip: str, local_key: str) -> TinyTuyaDevice:
    import tinytuya

    return tinytuya.Device(device_id, ip, local_key)


def _protocol_version_value(version: str) -> float | str:
    try:
        return float(version)
    except ValueError:
        return version


def _call_with_fallback(device: TinyTuyaDevice) -> dict[str, Any]:
    errors: list[str] = []
    for method_name in ("status", "updatedps"):
        method = getattr(device, method_name)
        try:
            response = method()
        except Exception as exc:  # TinyTuya surfaces socket/protocol failures broadly.
            errors.append(f"{method_name}: {exc}")
            continue
        if _extract_dps(response):
            response = dict(response)
            response["_source_method"] = method_name
            return response
        errors.append(f"{method_name}: no dps")
    raise RuntimeError("Tuya local status failed; " + "; ".join(errors))


def _extract_dps(response: dict[str, Any]) -> dict[str, Any]:
    raw_dps = response.get("dps")
    if not isinstance(raw_dps, dict):
        return {}
    return {str(key): value for key, value in raw_dps.items()}
