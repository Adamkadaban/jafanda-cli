from pathlib import Path

from click.testing import CliRunner

from jafanda_cli import cli
from jafanda_cli.cli import main
from jafanda_cli.tuya_local import LocalTuyaStatus

FIXTURES = Path(__file__).parent / "fixtures" / "apktool" / "manifest_assets"


def test_help_lists_core_commands() -> None:
    result = CliRunner().invoke(main, ["--help"])

    assert result.exit_code == 0
    assert "apk" in result.output
    assert "capture" in result.output
    assert "traffic" in result.output
    assert "waydroid" in result.output


def test_missing_apk_fails_cleanly() -> None:
    result = CliRunner().invoke(
        main, ["apk", "scan", "--apk", "missing.apk", "--out", "apk-static.json"]
    )

    assert result.exit_code != 0
    assert "APK not found" in result.output


def test_apk_scan_writes_redacted_report_from_existing_decoded_output(tmp_path) -> None:
    apk_path = tmp_path / "com.jafanda.airpurifier.apk"
    output_path = tmp_path / "reports" / "apk-static.json"
    apk_path.write_bytes(b"apk bytes")

    result = CliRunner().invoke(
        main,
        [
            "apk",
            "scan",
            "--apk",
            str(apk_path),
            "--decoded-root",
            str(FIXTURES),
            "--out",
            str(output_path),
        ],
    )

    assert result.exit_code == 0
    output = output_path.read_text(encoding="utf-8")
    assert "apk-static-evidence" in output
    assert "com.jafanda.airpurifier" in output
    assert "localKey" in output


def test_report_apk_writes_markdown_from_scan_json(tmp_path) -> None:
    input_path = tmp_path / "apk-static.json"
    markdown_path = tmp_path / "apk-findings.md"
    input_path.write_text(
        """
        {
          "metadata": {
            "path": "/analysis/com.jafanda.airpurifier.apk",
            "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "package_name": "com.jafanda.airpurifier",
            "version_code": "3",
            "version_name": "1.0.2"
          },
          "direct_observations": ["ThingClips plugin metadata exists."],
          "hypotheses": ["getDeviceInfo may expose DPS after login."],
          "blocked_routes": ["Static APK evidence does not recover a live localKey."],
          "inventory": {
            "metadata": {
              "path": "/analysis/com.jafanda.airpurifier.apk",
              "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "package_name": "com.jafanda.airpurifier",
              "version_code": "3",
              "version_name": "1.0.2"
            },
            "route_evidence": [
              {
                "category": "route-field",
                "name": "localKey",
                "value": "fedcba9876543210",
                "source": {"path": "assets/thing_uni_plugins/TUNIDeviceControlManager.json"},
                "secret": true
              }
            ]
          }
        }
        """
    )

    result = CliRunner().invoke(
        main,
        ["report", "apk", "--input", str(input_path), "--markdown", str(markdown_path)],
    )

    assert result.exit_code == 0
    markdown = markdown_path.read_text(encoding="utf-8")
    assert "## Direct Observations" in markdown
    assert "## Hypotheses" in markdown
    assert "## Blocked Routes" in markdown
    assert "fe&lt;redacted&gt;10" in markdown
    assert "fedcba9876543210" not in markdown


def test_report_apk_fails_cleanly_on_malformed_json(tmp_path) -> None:
    input_path = tmp_path / "apk-static.json"
    input_path.write_text("{", encoding="utf-8")

    result = CliRunner().invoke(main, ["report", "apk", "--input", str(input_path)])

    assert result.exit_code != 0
    assert "Invalid APK report input" in result.output


def test_key_import_stores_redacted_local_key(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("JAFANDA_HOME", str(tmp_path / "state"))

    result = CliRunner().invoke(
        main,
        [
            "key",
            "import",
            "--device",
            "device-1",
            "--ip",
            "192.0.2.10",
            "--protocol-version",
            "3.4",
            "--local-key",
            "abcdefghijklmnop",
        ],
    )

    assert result.exit_code == 0
    assert "ab<redacted>op" in result.output
    assert "abcdefghijklmnop" not in result.output
    assert (tmp_path / "state" / "config.toml").is_file()


def test_status_outputs_json_from_local_tuya_config(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("JAFANDA_HOME", str(tmp_path / "state"))
    _import_test_key(tmp_path)
    monkeypatch.setattr(cli, "read_status", _fake_read_status)
    output_path = tmp_path / "status.json"

    result = CliRunner().invoke(
        main, ["status", "--device", "device-1", "--json", "--out", str(output_path)]
    )

    assert result.exit_code == 0
    assert "Wrote status output" in result.output
    output = output_path.read_text(encoding="utf-8")
    assert '"route": "tuya-local"' in output
    assert '"2": 4' in output


def test_air_outputs_mapped_fields(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("JAFANDA_HOME", str(tmp_path / "state"))
    _import_test_key(tmp_path)
    monkeypatch.setattr(cli, "read_status", _fake_read_status)

    result = CliRunner().invoke(main, ["air", "--device", "device-1", "--json"])

    assert result.exit_code == 0
    assert '"pm25"' in result.output
    assert '"air_quality"' in result.output


def test_key_validate_uses_stored_config(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("JAFANDA_HOME", str(tmp_path / "state"))
    _import_test_key(tmp_path)
    monkeypatch.setattr(cli, "validate_credential", _fake_read_status)

    result = CliRunner().invoke(main, ["key", "validate", "--device", "device-1"])

    assert result.exit_code == 0
    assert '"valid": true' in result.output


def test_dps_map_outputs_json() -> None:
    result = CliRunner().invoke(main, ["dps", "map", "--json"])

    assert result.exit_code == 0
    assert '"2"' in result.output
    assert '"pm25"' in result.output


def _import_test_key(tmp_path) -> None:
    result = CliRunner().invoke(
        main,
        [
            "key",
            "import",
            "--device",
            "device-1",
            "--ip",
            "192.0.2.10",
            "--protocol-version",
            "3.4",
            "--local-key",
            "abcdefghijklmnop",
        ],
    )
    assert result.exit_code == 0, result.output


def _fake_read_status(*_args, **_kwargs) -> LocalTuyaStatus:
    return LocalTuyaStatus(
        device_id="device-1",
        ip="192.0.2.10",
        protocol_version="3.4",
        dps={"2": 4, "21": "great", "102": 5},
    )


def test_cloud_import_stores_redacted_credentials(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("JAFANDA_HOME", str(tmp_path / "state"))
    _import_test_key(tmp_path)

    result = CliRunner().invoke(
        main,
        [
            "cloud",
            "import",
            "--device",
            "device-1",
            "--broker-host",
            "broker.test",
            "--broker-port",
            "8883",
            "--mqtt-username",
            "u-secret",
            "--mqtt-password",
            "p-secret",
            "--mqtt-client-id",
            "c-secret",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "u-secret" not in result.output
    assert "p-secret" not in result.output
    assert "c-secret" not in result.output
    config_text = (tmp_path / "state" / "config.toml").read_text(encoding="utf-8")
    assert 'mqtt_username = "u-secret"' in config_text


def test_cloud_subscribe_uses_fake_subscribe(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("JAFANDA_HOME", str(tmp_path / "state"))
    _import_test_key(tmp_path)
    _import_test_cloud(tmp_path)

    from jafanda_cli.cloud import CloudPv22Message, CloudSubscribeResult

    fake_message = CloudPv22Message(
        topic="smart/mb/in/device-1",
        seq=1,
        origin=2,
        crc_ok=True,
        protocol=4,
        timestamp=1779700000,
        dps={"2": 4, "21": "great"},
        raw_plaintext=b"{}",
    )

    def fake_subscribe(*_args, **_kwargs) -> CloudSubscribeResult:
        return CloudSubscribeResult(connected=True, messages=[fake_message])

    monkeypatch.setattr(cli, "subscribe_once", fake_subscribe)
    output_path = tmp_path / "cloud.json"

    result = CliRunner().invoke(
        main,
        [
            "cloud",
            "subscribe",
            "--device",
            "device-1",
            "--messages",
            "1",
            "--json",
            "--out",
            str(output_path),
        ],
    )

    assert result.exit_code == 0, result.output
    body = output_path.read_text(encoding="utf-8")
    assert '"route": "tuya-cloud-mqtt"' in body
    assert '"2": 4' in body


def test_cloud_air_maps_fields(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("JAFANDA_HOME", str(tmp_path / "state"))
    _import_test_key(tmp_path)
    _import_test_cloud(tmp_path)

    from jafanda_cli.cloud import CloudPv22Message, CloudSubscribeResult

    fake_message = CloudPv22Message(
        topic="smart/mb/in/device-1",
        seq=99,
        origin=1,
        crc_ok=True,
        protocol=4,
        timestamp=1779700000,
        dps={"2": 12, "102": 3},
        raw_plaintext=b"{}",
    )

    monkeypatch.setattr(
        cli,
        "subscribe_once",
        lambda *_a, **_k: CloudSubscribeResult(connected=True, messages=[fake_message]),
    )

    result = CliRunner().invoke(main, ["cloud", "air", "--device", "device-1", "--json"])

    assert result.exit_code == 0, result.output
    assert '"pm25"' in result.output
    assert '"fan_speed"' in result.output
    assert '"value": 12' in result.output


def test_cloud_subscribe_reports_no_messages(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("JAFANDA_HOME", str(tmp_path / "state"))
    _import_test_key(tmp_path)
    _import_test_cloud(tmp_path)

    from jafanda_cli.cloud import CloudSubscribeResult

    monkeypatch.setattr(
        cli,
        "subscribe_once",
        lambda *_a, **_k: CloudSubscribeResult(connected=False, messages=[], error="connect: nope"),
    )

    result = CliRunner().invoke(main, ["cloud", "subscribe", "--device", "device-1"])

    assert result.exit_code != 0
    assert "connect: nope" in result.output


def _import_test_cloud(tmp_path) -> None:
    result = CliRunner().invoke(
        main,
        [
            "cloud",
            "import",
            "--device",
            "device-1",
            "--broker-host",
            "broker.test",
            "--broker-port",
            "8883",
            "--mqtt-username",
            "user-test",
            "--mqtt-password",
            "pass-test",
            "--mqtt-client-id",
            "client-test",
        ],
    )
    assert result.exit_code == 0, result.output
