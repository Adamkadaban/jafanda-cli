# Changelog

## Unreleased

- Publish a sanitized private CLI repo with general-purpose localKey instructions and no private planning artifacts.
- Add a reusable Frida hook script for authorized Thing/Tuya SDK localKey extraction from shared Java SDK accessors.
- Document localKey portability, non-logcat recovery alternatives, and which Jafanda cloud/local findings generalize to other Tuya devices.
- Add `jafanda cloud import`, `jafanda cloud subscribe`, and `jafanda cloud air` commands that subscribe to the Tuya cloud broker over the WAN and decrypt pv 2.2 DPS payloads with the locally-stored device localKey.
- Add `paho-mqtt` dependency for cloud-route MQTT transport.
- Add local Tuya key import, validation, raw status, and labeled air-quality CLI output for the verified JF260S route.
- Wire `jafanda apk scan` to validate APK input, hash it, parse or decode apktool output, and write redacted JSON reports.
- Add redacted APK evidence JSON and markdown report generation.
- Bootstrap project planning, safety rules, and Python CLI scaffold for Jafanda telemetry analysis.
