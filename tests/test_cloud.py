from __future__ import annotations

import json
import struct
import zlib

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

from jafanda_cli.cloud import (
    CloudPv22Message,
    Pv22DecodeError,
    decode_pv22,
    device_topic,
    subscribe_once,
)
from jafanda_cli.keys import CloudCredential, DeviceCredential

LOCAL_KEY = "abcdefghijklmnop"


def _encode_pv22(plaintext: bytes, seq: int, origin: int, key: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    padder = PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    ciphertext = cipher.update(padded) + cipher.finalize()
    body = struct.pack(">II", seq, origin) + ciphertext
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return b"2.2" + struct.pack(">I", crc) + body


def test_decode_pv22_round_trips_real_format() -> None:
    plain = json.dumps({"protocol": 4, "t": 1779700000, "data": {"dps": {"2": 7}}}).encode()
    frame = _encode_pv22(plain, seq=1234, origin=1, key=LOCAL_KEY.encode())

    msg = decode_pv22(frame, LOCAL_KEY.encode())

    assert isinstance(msg, CloudPv22Message)
    assert msg.seq == 1234
    assert msg.origin == 1
    assert msg.crc_ok is True
    assert msg.protocol == 4
    assert msg.dps == {"2": 7}


def test_decode_pv22_returns_none_for_unknown_version() -> None:
    assert decode_pv22(b"4.0xxx", LOCAL_KEY.encode()) is None
    assert decode_pv22(b"short", LOCAL_KEY.encode()) is None


def test_decode_pv22_raises_when_plaintext_is_not_json() -> None:
    # Encrypt random bytes that are valid PKCS7 but not valid JSON.
    plain = b"\x00\xff" * 16
    frame = _encode_pv22(plain, seq=2, origin=1, key=LOCAL_KEY.encode())

    with pytest.raises(Pv22DecodeError):
        decode_pv22(frame, LOCAL_KEY.encode())


def test_device_topic_format() -> None:
    assert device_topic("example-device-id") == "smart/mb/in/example-device-id"


class _FakeClient:
    """Minimal stand-in for paho.mqtt.client.Client used by subscribe_once."""

    def __init__(self, frames: list[tuple[str, bytes]]) -> None:
        self._frames = frames
        self.on_connect = None
        self.on_disconnect = None
        self.on_message = None
        self._connected_args: tuple[str, int, int] | None = None

    def connect(self, host: str, port: int, keepalive: int) -> None:
        self._connected_args = (host, port, keepalive)

    def loop_start(self) -> None:
        if self.on_connect is not None:
            self.on_connect(self, None, {}, 0)
        for topic, payload in self._frames:
            if self.on_message is None:
                break

            class _Msg:
                def __init__(self, t: str, p: bytes) -> None:
                    self.topic = t
                    self.payload = p
                    self.qos = 1

            self.on_message(self, None, _Msg(topic, payload))

    def loop_stop(self) -> None: ...
    def disconnect(self) -> None: ...
    def subscribe(self, topic: str, qos: int = 0) -> None: ...


def test_subscribe_once_decodes_received_pv22_messages() -> None:
    cloud = _cloud_credential()
    device = _device_credential()
    plain = json.dumps(
        {"protocol": 4, "t": 1779700001, "data": {"dps": {"2": 3, "102": 5}}}
    ).encode()
    frame = _encode_pv22(plain, seq=42, origin=1, key=LOCAL_KEY.encode())
    fake = _FakeClient([(device_topic(device.device_id), frame)])

    result = subscribe_once(
        cloud,
        device,
        timeout_seconds=2.0,
        max_messages=1,
        client_factory=lambda *args, **kwargs: fake,
    )

    assert result.connected is True
    assert len(result.messages) == 1
    assert result.messages[0].dps == {"2": 3, "102": 5}
    assert result.messages[0].topic == device_topic(device.device_id)


def test_subscribe_once_rejects_zero_messages() -> None:
    with pytest.raises(ValueError, match="max_messages"):
        subscribe_once(
            _cloud_credential(),
            _device_credential(),
            timeout_seconds=1.0,
            max_messages=0,
            client_factory=lambda *args, **kwargs: _FakeClient([]),
        )


def _cloud_credential() -> CloudCredential:
    return CloudCredential(
        device_id="device-1",
        broker_host="broker.test",
        broker_port=8883,
        mqtt_username="u",
        mqtt_password="p",
        mqtt_client_id="c",
    )


def _device_credential() -> DeviceCredential:
    return DeviceCredential(
        device_id="device-1",
        ip="192.0.2.10",
        protocol_version="3.4",
        local_key=LOCAL_KEY,
    )
