import subprocess
from pathlib import Path

from jafanda_cli.apk import (
    ApkEvidence,
    ApkMetadata,
    ApkSourceRef,
    ApkStaticInventory,
    decode_apktool_output,
    file_sha256,
    inventory_with_tuya_evidence,
    parse_apktool_output,
    public_prior_work_evidence,
    scan_apk,
    scan_tuya_evidence,
    validate_apk_path,
)
from jafanda_cli.config import REDACTED

FIXTURES = Path(__file__).parent / "fixtures" / "apktool"


def test_apk_metadata_serializes_static_facts() -> None:
    metadata = ApkMetadata(
        path="/tmp/com.jafanda.airpurifier.apk",
        sha256="f" * 64,
        package_name="com.jafanda.airpurifier",
        version_code="3",
        version_name="1.0.2",
        min_sdk="23",
        target_sdk="35",
        application_class="com.smart.app.SmartApplication",
    )

    assert metadata.to_dict() == {
        "path": "/tmp/com.jafanda.airpurifier.apk",
        "sha256": "f" * 64,
        "package_name": "com.jafanda.airpurifier",
        "version_code": "3",
        "version_name": "1.0.2",
        "min_sdk": "23",
        "target_sdk": "35",
        "application_class": "com.smart.app.SmartApplication",
    }
    assert metadata.redacted_dict()["path"] == "com.jafanda.airpurifier.apk"


def test_apk_static_inventory_serializes_evidence_groups() -> None:
    metadata = ApkMetadata(
        path="com.jafanda.airpurifier.apk",
        sha256="a" * 64,
        package_name="com.jafanda.airpurifier",
        version_code="3",
        version_name="1.0.2",
    )
    route = ApkEvidence(
        category="route",
        name="TUNIDeviceControlManager.getDeviceInfo",
        value="schema,dps,dpName,devId,localKey,pv",
        source=ApkSourceRef("assets/thing_uni_plugins/TUNIDeviceControlManager.json"),
        confidence="high-value-route",
    )
    placeholder = ApkEvidence(
        category="placeholder-file",
        name="assets/api_key.txt",
        value="empty",
        source=ApkSourceRef("assets/api_key.txt"),
    )
    inventory = ApkStaticInventory(
        metadata=metadata,
        permissions=("android.permission.INTERNET",),
        route_evidence=(route,),
        placeholder_files=(placeholder,),
    )

    data = inventory.to_dict()

    assert data["metadata"]["package_name"] == "com.jafanda.airpurifier"
    assert data["permissions"] == ["android.permission.INTERNET"]
    assert data["route_evidence"][0]["name"] == "TUNIDeviceControlManager.getDeviceInfo"
    assert data["placeholder_files"][0]["value"] == "empty"


def test_secret_evidence_redacts_values() -> None:
    evidence = ApkEvidence(
        category="route-field",
        name="localKey",
        value="0123456789abcdef",
        source=ApkSourceRef("assets/thing_uni_plugins/TUNIActivationManager.json", line=12),
        secret=True,
    )

    assert evidence.to_dict()["value"] == f"01{REDACTED}ef"
    assert evidence.to_dict(redact=False)["value"] == "0123456789abcdef"
    assert evidence.to_dict(redact=True)["value"] == f"01{REDACTED}ef"
    assert evidence.to_dict(redact=True)["source"] == {
        "path": "assets/thing_uni_plugins/TUNIActivationManager.json",
        "line": 12,
    }


def test_parse_apktool_output_records_manifest_and_metadata_facts() -> None:
    inventory = parse_apktool_output(FIXTURES / "manifest_assets")

    assert inventory.metadata.package_name == "com.jafanda.airpurifier"
    assert inventory.metadata.version_code == "3"
    assert inventory.metadata.version_name == "1.0.2"
    assert inventory.metadata.min_sdk == "23"
    assert inventory.metadata.target_sdk == "35"
    assert inventory.metadata.application_class == "com.smart.app.SmartApplication"
    assert inventory.permissions == (
        "android.permission.ACCESS_NETWORK_STATE",
        "android.permission.BLUETOOTH_SCAN",
        "android.permission.INTERNET",
    )
    assert [item.to_dict(redact=False) for item in inventory.network_security] == [
        {
            "category": "network-security",
            "name": "networkSecurityConfig",
            "value": "@xml/network_security_config",
            "source": {"path": "AndroidManifest.xml"},
            "confidence": "observed",
            "secret": False,
        },
        {
            "category": "network-security",
            "name": "usesCleartextTraffic",
            "value": False,
            "source": {"path": "AndroidManifest.xml"},
            "confidence": "observed",
            "secret": False,
        },
    ]


def test_parse_apktool_output_records_thing_plugin_fields() -> None:
    inventory = parse_apktool_output(FIXTURES / "manifest_assets")
    fields = {item.name: item for item in inventory.tuya_evidence}

    assert fields["TUNIActivationManager"].value == "TUNIActivationManager"
    assert fields["TUNIDeviceControlManager.module"].value == "TUNIDeviceControlManager"
    assert fields["TUNIDeviceControlManager.methods.0.name"].value == "getDeviceInfo"
    assert fields["TUNIDeviceControlManager.methods.0.success"].value == (
        "schema,dps,dpName,devId,productId,pv,localKey"
    )
    assert fields["TUNIDeviceControlManager.methods.0.success"].source.path == (
        "assets/thing_uni_plugins/TUNIDeviceControlManager.json"
    )


def test_parse_apktool_output_skips_root_scalar_plugin_json(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decoded"
    plugin_dir = apktool_dir / "assets" / "thing_uni_plugins"
    plugin_dir.mkdir(parents=True)
    (apktool_dir / "AndroidManifest.xml").write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.jafanda.airpurifier" />',
        encoding="utf-8",
    )
    (plugin_dir / "ScalarPlugin.json").write_text('"scalar"', encoding="utf-8")

    inventory = parse_apktool_output(apktool_dir)

    assert [item.name for item in inventory.tuya_evidence] == ["ScalarPlugin"]


def test_parse_apktool_output_rejects_manifest_without_package(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decoded"
    apktool_dir.mkdir()
    (apktool_dir / "AndroidManifest.xml").write_text("<manifest />", encoding="utf-8")

    try:
        parse_apktool_output(apktool_dir)
    except ValueError as exc:
        assert "missing package" in str(exc)
    else:
        raise AssertionError("missing package should fail fast")


def test_parse_apktool_output_wraps_malformed_manifest(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decoded"
    apktool_dir.mkdir()
    (apktool_dir / "AndroidManifest.xml").write_text("<manifest", encoding="utf-8")

    try:
        parse_apktool_output(apktool_dir)
    except ValueError as exc:
        assert "Unable to parse AndroidManifest.xml" in str(exc)
        assert "AndroidManifest.xml" in str(exc)
    else:
        raise AssertionError("malformed manifest should fail deterministically")


def test_parse_apktool_output_ignores_malformed_apktool_yml(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decoded"
    apktool_dir.mkdir()
    (apktool_dir / "AndroidManifest.xml").write_text(
        """
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.jafanda.airpurifier"
    android:versionCode="3"
    android:versionName="1.0.2" />
""".strip(),
        encoding="utf-8",
    )
    (apktool_dir / "apktool.yml").write_text("versionInfo: [", encoding="utf-8")

    inventory = parse_apktool_output(apktool_dir)

    assert inventory.metadata.version_code == "3"
    assert inventory.metadata.version_name == "1.0.2"


def test_parse_apktool_output_continues_after_invalid_plugin_json(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decoded"
    plugin_dir = apktool_dir / "assets" / "thing_uni_plugins"
    plugin_dir.mkdir(parents=True)
    (apktool_dir / "AndroidManifest.xml").write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.jafanda.airpurifier" />',
        encoding="utf-8",
    )
    (plugin_dir / "BadPlugin.json").write_text("{", encoding="utf-8")
    (plugin_dir / "GoodPlugin.json").write_text(
        '{"module": {"unexpected": "object"}, "field": "value"}',
        encoding="utf-8",
    )

    inventory = parse_apktool_output(apktool_dir)
    fields = {item.name: item for item in inventory.tuya_evidence}

    assert fields["BadPlugin"].value == "invalid-json"
    assert fields["BadPlugin"].confidence == "parse-error"
    assert fields["GoodPlugin"].value == "GoodPlugin"
    assert fields["GoodPlugin.field"].value == "value"


def test_parse_apktool_output_reports_pathological_plugin_structure(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decoded"
    plugin_dir = apktool_dir / "assets" / "thing_uni_plugins"
    plugin_dir.mkdir(parents=True)
    (apktool_dir / "AndroidManifest.xml").write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.jafanda.airpurifier" />',
        encoding="utf-8",
    )
    nested = "1"
    for _ in range(40):
        nested = f'{{"child": {nested}}}'
    (plugin_dir / "DeepPlugin.json").write_text(nested, encoding="utf-8")

    inventory = parse_apktool_output(apktool_dir)
    fields = {item.name: item for item in inventory.tuya_evidence}

    assert fields["DeepPlugin.parse_error"].value == "invalid-structure"
    assert fields["DeepPlugin.parse_error"].confidence == "parse-error"


def test_parse_apktool_output_uses_apktool_yml_metadata_fallback(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decoded"
    apktool_dir.mkdir()
    (apktool_dir / "AndroidManifest.xml").write_text(
        """
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.jafanda.airpurifier">
    <application android:name=".SmartApplication" />
</manifest>
""".strip(),
        encoding="utf-8",
    )
    (apktool_dir / "apktool.yml").write_text(
        """
versionInfo:
  versionCode: '3'
  versionName: 1.0.2
sdkInfo:
  minSdkVersion: '23'
  targetSdkVersion: '35'
""".strip(),
        encoding="utf-8",
    )

    inventory = parse_apktool_output(apktool_dir)

    assert inventory.metadata.version_code == "3"
    assert inventory.metadata.version_name == "1.0.2"
    assert inventory.metadata.min_sdk == "23"
    assert inventory.metadata.target_sdk == "35"
    assert inventory.metadata.application_class == "com.jafanda.airpurifier.SmartApplication"


def test_parse_apktool_output_handles_real_apktool_yaml_header(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decoded"
    apktool_dir.mkdir()
    (apktool_dir / "AndroidManifest.xml").write_text(
        """
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.jafanda.airpurifier">
    <application android:name=".SmartApplication" />
</manifest>
""".strip(),
        encoding="utf-8",
    )
    (apktool_dir / "apktool.yml").write_text(
        """
!!brut.androlib.meta.MetaInfo
versionInfo:
  versionCode: '3'
  versionName: 1.0.2
sdkInfo:
  minSdkVersion: '23'
  targetSdkVersion: '35'
""".strip()
        + "\n",
        encoding="utf-8",
    )

    inventory = parse_apktool_output(apktool_dir)

    assert inventory.metadata.version_code == "3"
    assert inventory.metadata.version_name == "1.0.2"
    assert inventory.metadata.min_sdk == "23"
    assert inventory.metadata.target_sdk == "35"


def test_parse_apktool_output_handles_bom_crlf_apktool_yaml_header(tmp_path: Path) -> None:
    apktool_dir = tmp_path / "decoded"
    apktool_dir.mkdir()
    (apktool_dir / "AndroidManifest.xml").write_text(
        """
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.jafanda.airpurifier" />
""".strip(),
        encoding="utf-8",
    )
    (apktool_dir / "apktool.yml").write_text(
        "\ufeff!!brut.androlib.meta.MetaInfo\r\n"
        "versionInfo:\r\n"
        "  versionCode: '3'\r\n"
        "  versionName: 1.0.2\r\n"
        "sdkInfo:\r\n"
        "  minSdkVersion: '23'\r\n"
        "  targetSdkVersion: '35'\r\n",
        encoding="utf-8",
    )

    inventory = parse_apktool_output(apktool_dir)

    assert inventory.metadata.version_code == "3"
    assert inventory.metadata.min_sdk == "23"


def test_decode_apktool_output_uses_temp_dir_then_cache(monkeypatch, tmp_path: Path) -> None:
    apk_path = tmp_path / "app.apk"
    apk_path.write_bytes(b"apk")
    cache_root = tmp_path / "cache"

    def fake_run(command, **kwargs):
        output_index = command.index("-o") + 1
        output_dir = Path(command[output_index])
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "AndroidManifest.xml").write_text(
            '<manifest package="com.jafanda.airpurifier" />', encoding="utf-8"
        )
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    decoded = decode_apktool_output(
        apk_path,
        apk_sha256="a" * 64,
        timeout_seconds=30,
        cache_root=cache_root,
    )

    assert decoded == cache_root.resolve() / "app-aaaaaaaaaaaaaaaa"
    assert (decoded / "AndroidManifest.xml").is_file()
    assert not list((cache_root / ".tmp").glob("*"))


def test_decode_apktool_output_replaces_file_cache_entry(monkeypatch, tmp_path: Path) -> None:
    apk_path = tmp_path / "app.apk"
    apk_path.write_bytes(b"apk")
    cache_root = tmp_path / "cache"
    decoded = cache_root / "app-ffffffffffffffff"
    decoded.parent.mkdir(parents=True)
    decoded.write_text("corrupt cache entry", encoding="utf-8")

    def fake_run(command, **kwargs):
        output_index = command.index("-o") + 1
        output_dir = Path(command[output_index])
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "AndroidManifest.xml").write_text(
            '<manifest package="com.jafanda.airpurifier" />', encoding="utf-8"
        )
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(subprocess, "run", fake_run)

    result = decode_apktool_output(
        apk_path,
        apk_sha256="f" * 64,
        timeout_seconds=30,
        cache_root=cache_root,
    )

    assert result == decoded.resolve()
    assert result.is_dir()
    assert (result / "AndroidManifest.xml").is_file()


def test_decode_apktool_output_maps_subprocess_errors(monkeypatch, tmp_path: Path) -> None:
    apk_path = tmp_path / "app.apk"
    apk_path.write_bytes(b"apk")

    def timeout_run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, 30)

    monkeypatch.setattr(subprocess, "run", timeout_run)
    try:
        decode_apktool_output(
            apk_path,
            apk_sha256="b" * 64,
            timeout_seconds=30,
            cache_root=tmp_path / "cache-timeout",
        )
    except TimeoutError as exc:
        assert "exceeded" in str(exc)
    else:
        raise AssertionError("timeout should be mapped")

    def missing_run(command, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing_run)
    try:
        decode_apktool_output(
            apk_path,
            apk_sha256="c" * 64,
            timeout_seconds=30,
            cache_root=tmp_path / "cache-missing",
        )
    except RuntimeError as exc:
        assert "not found" in str(exc)
    else:
        raise AssertionError("missing apktool should be mapped")

    def failed_run(command, **kwargs):
        raise subprocess.CalledProcessError(1, command, stderr="decode failed")

    monkeypatch.setattr(subprocess, "run", failed_run)
    try:
        decode_apktool_output(
            apk_path,
            apk_sha256="d" * 64,
            timeout_seconds=30,
            cache_root=tmp_path / "cache-failed",
        )
    except RuntimeError as exc:
        assert "decode failed" in str(exc)
    else:
        raise AssertionError("apktool failure should be mapped")


def test_decode_apktool_output_rejects_file_cache_root(tmp_path: Path) -> None:
    apk_path = tmp_path / "app.apk"
    apk_path.write_bytes(b"apk")
    cache_root = tmp_path / "cache-file"
    cache_root.write_text("not a directory", encoding="utf-8")

    try:
        decode_apktool_output(
            apk_path,
            apk_sha256="e" * 64,
            timeout_seconds=30,
            cache_root=cache_root,
        )
    except NotADirectoryError as exc:
        assert "JAFANDA_APKTOOL_CACHE" in str(exc)
    else:
        raise AssertionError("file cache root should be rejected")


def test_scan_tuya_evidence_records_routes_protocol_prior_art_and_placeholders() -> None:
    groups = scan_tuya_evidence(FIXTURES / "tuya-evidence")

    route_names = {item.name for item in groups.route_evidence}
    route_fields = {item.name for item in groups.route_evidence if item.category == "route-field"}
    placeholders = {item.name for item in groups.placeholder_files}
    strings = {(item.category, item.name, item.value) for item in groups.string_evidence}

    assert "ThingClips/Tuya path" in {item.name for item in groups.tuya_evidence}
    assert "TUNIDeviceControlManager.getDeviceInfo" in route_names
    assert {"localKey", "schema", "dps", "dpName", "devId", "productId", "pv"} <= route_fields
    assert "TUNIActivationManager" in route_names
    assert "TUNIGroupManager" in route_names
    assert placeholders == {
        "assets/api_key.txt",
        "res/raw/credential.bat",
        "res/raw/credential_smartlife.bat",
    }
    assert ("protocol", "Tuya local protocol", "3.4") in strings
    assert "Jafanda JF260S DPS map" in {item.name for item in groups.string_evidence}


def test_public_prior_work_marks_dps_map_as_unconfirmed() -> None:
    evidence = next(
        item for item in public_prior_work_evidence() if item.name == "Jafanda JF260S DPS map"
    )

    assert evidence.category == "public-prior-work"
    assert evidence.confidence == "needs-live-confirmation"
    assert "102=wind speed" in str(evidence.value)
    assert evidence.notes == (
        "Product ID vpb3fd5rhtgd7b4t also appears in conflicting JF500 prior art.",
    )


def test_inventory_with_tuya_evidence_extends_existing_model_groups() -> None:
    inventory = ApkStaticInventory(
        metadata=ApkMetadata(
            path="com.jafanda.airpurifier.apk",
            sha256="d" * 64,
            package_name="com.jafanda.airpurifier",
            version_code="3",
            version_name="1.0.2",
        )
    )

    enriched = inventory_with_tuya_evidence(inventory, FIXTURES / "tuya-evidence")

    assert enriched.metadata == inventory.metadata
    assert enriched.route_evidence
    assert enriched.tuya_evidence
    assert enriched.placeholder_files
    assert enriched.string_evidence


def test_validate_apk_path_rejects_non_apk_file(tmp_path: Path) -> None:
    text_file = tmp_path / "input.txt"
    text_file.write_text("not an apk", encoding="utf-8")

    try:
        validate_apk_path(text_file)
    except ValueError as exc:
        assert "must end with .apk" in str(exc)
    else:
        raise AssertionError("non-apk input should fail validation")


def test_file_sha256_hashes_apk_input(tmp_path: Path) -> None:
    apk_path = tmp_path / "sample.apk"
    apk_path.write_bytes(b"apk bytes")

    assert (
        file_sha256(apk_path) == "9379cfb95416438572c33e2c2e03f1fdbdb10e4668cfbdb7bbd0e3049463ac33"
    )


def test_scan_apk_uses_existing_decoded_output_and_records_hash(tmp_path: Path) -> None:
    apk_path = tmp_path / "com.jafanda.airpurifier.apk"
    apk_path.write_bytes(b"apk bytes")

    inventory = scan_apk(apk_path, decoded_root=FIXTURES / "manifest_assets")

    assert inventory.metadata.path == str(apk_path.resolve())
    assert inventory.metadata.sha256 == file_sha256(apk_path)
    assert inventory.metadata.package_name == "com.jafanda.airpurifier"
    assert inventory.tuya_evidence
    assert inventory.route_evidence
