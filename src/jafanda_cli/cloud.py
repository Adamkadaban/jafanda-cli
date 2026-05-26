"""Live Tuya cloud MQTT subscriber.

Connects to the mobile-broker endpoint we recovered from the live app via
Frida, subscribes to ``smart/mb/in/<deviceId>``, and decrypts incoming pv 2.2
payloads with the locally-stored device localKey. This route works without LAN
access to the purifier.

The transport credentials (mqUsername/mqPassword/clientId/broker) come from a
``CloudCredential`` written by ``jafanda cloud import``. The DPS encryption key
is the same 16-byte localKey already used by the LAN protocol; the cloud and
LAN routes share their plaintext schema.
"""

from __future__ import annotations

import json
import ssl
import struct
import threading
import time
import zlib
from collections.abc import Callable, Iterable
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import paho.mqtt.client as mqtt
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

from jafanda_cli.keys import CloudCredential, DeviceCredential

MessageHandler = Callable[[dict[str, Any]], None]


class MqttClientLike(Protocol):
    """Subset of paho-mqtt's Client API we depend on; lets tests substitute fakes."""

    on_connect: Any
    on_disconnect: Any
    on_message: Any

    def connect(self, host: str, port: int, keepalive: int) -> Any: ...
    def loop_start(self) -> Any: ...
    def loop_stop(self) -> Any: ...
    def disconnect(self) -> Any: ...
    def subscribe(self, topic: str, qos: int = 0) -> Any: ...


@dataclass
class CloudPv22Message:
    topic: str
    seq: int
    origin: int
    crc_ok: bool
    protocol: int | None
    timestamp: int | None
    dps: dict[str, Any]
    raw_plaintext: bytes = field(repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "topic": self.topic,
            "seq": self.seq,
            "origin": self.origin,
            "crc_ok": self.crc_ok,
            "protocol": self.protocol,
            "t": self.timestamp,
            "dps": self.dps,
        }


class Pv22DecodeError(RuntimeError):
    pass


def decode_pv22(payload: bytes, local_key: bytes) -> CloudPv22Message | None:
    """Decrypt a Tuya cloud MQTT pv 2.2 payload.

    Returns None for non-pv2.2 frames (heartbeats, presence pings, etc).
    Raises Pv22DecodeError if the version header is right but decryption fails.
    """
    if len(payload) < 15 or payload[:3] != b"2.2":
        return None
    crc_expected = struct.unpack(">I", payload[3:7])[0]
    seq = struct.unpack(">I", payload[7:11])[0]
    origin = struct.unpack(">I", payload[11:15])[0]
    ciphertext = payload[15:]
    crc_actual = zlib.crc32(payload[7:]) & 0xFFFFFFFF
    plain = _aes_ecb_pkcs7_decrypt(ciphertext, local_key)
    try:
        decoded = json.loads(plain.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Pv22DecodeError(f"plaintext is not JSON: {exc}") from exc
    data = decoded.get("data") if isinstance(decoded, dict) else None
    dps = data.get("dps", {}) if isinstance(data, dict) else {}
    if not isinstance(dps, dict):
        dps = {}
    return CloudPv22Message(
        topic="",
        seq=seq,
        origin=origin,
        crc_ok=crc_expected == crc_actual,
        protocol=decoded.get("protocol") if isinstance(decoded, dict) else None,
        timestamp=decoded.get("t") if isinstance(decoded, dict) else None,
        dps={str(k): v for k, v in dps.items()},
        raw_plaintext=plain,
    )


def _aes_ecb_pkcs7_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    padded = cipher.update(ciphertext) + cipher.finalize()
    unpadder = PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def device_topic(device_id: str) -> str:
    return f"smart/mb/in/{device_id}"


@dataclass
class CloudSubscribeResult:
    connected: bool
    messages: list[CloudPv22Message]
    error: str | None = None


def subscribe_once(
    cloud: CloudCredential,
    device: DeviceCredential,
    *,
    timeout_seconds: float = 30.0,
    max_messages: int = 1,
    client_factory: Callable[..., MqttClientLike] | None = None,
    tls_verify: bool = False,
) -> CloudSubscribeResult:
    """Connect, subscribe, and return after ``max_messages`` pv 2.2 messages.

    Tuya's mobile broker presents a Tuya-signed cert by default; we skip CA
    validation when ``tls_verify`` is False, matching the official app's
    behaviour. Hostname verification is also disabled because the cert CN is
    set per data center, not per host.
    """
    if max_messages < 1:
        raise ValueError("max_messages must be >= 1")
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be > 0")
    local_key = device.local_key.encode("ascii")
    if len(local_key) != 16:
        raise ValueError("device localKey must be 16 ASCII bytes")

    messages: list[CloudPv22Message] = []
    error: list[str] = []
    stop_event = threading.Event()
    connect_event = threading.Event()
    lock = threading.Lock()

    def on_connect(client, userdata, flags, reason_code, properties=None):
        if _reason_ok(reason_code):
            client.subscribe(device_topic(device.device_id), qos=1)
            connect_event.set()
        else:
            error.append(f"connect refused: {reason_code}")
            stop_event.set()

    def on_disconnect(client, userdata, flags, reason_code, properties=None):
        if not _reason_ok(reason_code) and not stop_event.is_set():
            error.append(f"disconnect: {reason_code}")
        stop_event.set()

    def on_message(client, userdata, msg):
        try:
            decoded = decode_pv22(msg.payload, local_key)
        except Pv22DecodeError as exc:
            error.append(f"pv22 decode: {exc}")
            return
        if decoded is None:
            return
        decoded.topic = msg.topic
        with lock:
            messages.append(decoded)
            if len(messages) >= max_messages:
                stop_event.set()

    factory = client_factory or _default_client_factory
    client = factory(cloud, tls_verify=tls_verify)
    client.on_connect = on_connect
    client.on_disconnect = on_disconnect
    client.on_message = on_message
    try:
        client.connect(cloud.broker_host, cloud.broker_port, keepalive=60)
    except (OSError, ssl.SSLError) as exc:
        return CloudSubscribeResult(connected=False, messages=[], error=f"connect: {exc}")

    client.loop_start()
    stop_event.wait(timeout=timeout_seconds)
    client.loop_stop()
    with suppress(Exception):
        client.disconnect()

    return CloudSubscribeResult(
        connected=connect_event.is_set(),
        messages=messages,
        error=error[0] if error and not messages else None,
    )


def _default_client_factory(cloud: CloudCredential, *, tls_verify: bool) -> MqttClientLike:
    client = mqtt.Client(
        client_id=cloud.mqtt_client_id,
        protocol=mqtt.MQTTv311,
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        clean_session=True,
    )
    client.username_pw_set(cloud.mqtt_username, cloud.mqtt_password)
    client.will_set(cloud.will_topic, payload=b"", qos=0, retain=False)
    ctx = ssl.create_default_context()
    if not tls_verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    client.tls_set_context(ctx)
    return client


def _reason_ok(reason_code: Any) -> bool:
    """Treat paho v2 reason_code objects and plain ints uniformly as success/failure."""
    if hasattr(reason_code, "is_failure"):
        try:
            return not bool(reason_code.is_failure)
        except Exception:
            pass
    try:
        return int(reason_code) == 0
    except (TypeError, ValueError):
        return False


def append_messages(out_path: Path, messages: Iterable[CloudPv22Message]) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("a", encoding="utf-8") as handle:
        for msg in messages:
            handle.write(json.dumps(msg.to_dict(), sort_keys=True) + "\n")


def utc_now() -> int:
    return int(time.time())
