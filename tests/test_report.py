import json

from jafanda_cli.apk import ApkEvidence, ApkMetadata, ApkSourceRef, ApkStaticInventory
from jafanda_cli.config import REDACTED
from jafanda_cli.report import ApkEvidenceReport, load_apk_report, write_apk_json_report


def test_report_json_redacts_secrets_by_default() -> None:
    inventory = ApkStaticInventory(
        metadata=ApkMetadata(
            path="/analysis/com.jafanda.airpurifier.apk",
            sha256="b" * 64,
            package_name="com.jafanda.airpurifier",
            version_code="3",
            version_name="1.0.2",
        ),
        route_evidence=(
            ApkEvidence(
                category="route-field",
                name="localKey",
                value="fedcba9876543210",
                source=ApkSourceRef("assets/thing_uni_plugins/TUNIDeviceControlManager.json"),
                secret=True,
            ),
        ),
    )
    report = ApkEvidenceReport(
        inventory=inventory,
        direct_observations=("ThingClips metadata declares getDeviceInfo fields.",),
        hypotheses=("getDeviceInfo may expose schema and DPS after login.",),
        blocked_routes=("APK static evidence alone does not recover live localKey.",),
    )

    data = json.loads(report.to_json())

    assert data["report_type"] == "apk-static-evidence"
    assert data["inventory"]["metadata"]["path"] == "com.jafanda.airpurifier.apk"
    assert data["inventory"]["route_evidence"][0]["value"] == f"fe{REDACTED}10"
    assert "fedcba9876543210" not in report.to_json()
    assert data["hypotheses"] == ["getDeviceInfo may expose schema and DPS after login."]


def test_report_can_emit_unredacted_machine_artifact_when_requested() -> None:
    inventory = ApkStaticInventory(
        metadata=ApkMetadata(
            path="com.jafanda.airpurifier.apk",
            sha256="c" * 64,
            package_name="com.jafanda.airpurifier",
            version_code="3",
            version_name="1.0.2",
        ),
        string_evidence=(
            ApkEvidence(
                category="device-id",
                name="devId",
                value="example-device-id-1234",
                source=ApkSourceRef("resources.arsc"),
                secret=True,
            ),
        ),
    )
    report = ApkEvidenceReport(inventory=inventory)

    data = report.to_dict(redact=False)

    assert data["inventory"]["string_evidence"][0]["value"] == "example-device-id-1234"


def test_report_markdown_separates_observations_hypotheses_and_blocked_routes() -> None:
    report = ApkEvidenceReport(
        inventory=ApkStaticInventory(
            metadata=ApkMetadata(
                path="/tmp/com.jafanda.airpurifier.apk",
                sha256="d" * 64,
                package_name="com.jafanda.airpurifier",
                version_code="3",
                version_name="1.0.2",
                min_sdk="23",
                target_sdk="35",
                application_class="com.smart.app.SmartApplication",
            ),
            permissions=("android.permission.INTERNET",),
            tuya_evidence=(
                ApkEvidence(
                    category="thingclips-plugin",
                    name="TUNIDeviceControlManager",
                    value="getDeviceInfo",
                    source=ApkSourceRef("assets/thing_uni_plugins/TUNIDeviceControlManager.json"),
                ),
            ),
            route_evidence=(
                ApkEvidence(
                    category="route-field",
                    name="localKey",
                    value="fedcba9876543210",
                    source=ApkSourceRef("assets/thing_uni_plugins/TUNIDeviceControlManager.json"),
                    secret=True,
                ),
            ),
        ),
        direct_observations=("ThingClips metadata declares `getDeviceInfo`.",),
        hypotheses=("Authenticated app state may expose schema and DPS.",),
        blocked_routes=("APK static evidence alone does not recover a live localKey.",),
    )

    markdown = report.to_markdown()

    assert "## Direct Observations" in markdown
    assert "- ThingClips metadata declares `getDeviceInfo`." in markdown
    assert "## Hypotheses" in markdown
    assert "- Authenticated app state may expose schema and DPS." in markdown
    assert "## Blocked Routes" in markdown
    assert "- APK static evidence alone does not recover a live localKey." in markdown
    assert "fe&lt;redacted&gt;10" in markdown
    assert "fedcba9876543210" not in markdown


def test_report_markdown_escapes_html_values() -> None:
    report = ApkEvidenceReport(
        inventory=ApkStaticInventory(
            metadata=ApkMetadata(
                path="com.jafanda.airpurifier.apk",
                sha256="a" * 64,
                package_name="com.jafanda.airpurifier",
                version_code="3",
                version_name="1.0.2",
            ),
            string_evidence=(
                ApkEvidence(
                    category="html",
                    name="raw",
                    value="<script>alert(1)</script>",
                    source=ApkSourceRef("assets/example.json"),
                ),
            ),
        )
    )

    markdown = report.to_markdown()

    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in markdown
    assert "<script>" not in markdown


def test_report_markdown_escapes_list_items() -> None:
    report = ApkEvidenceReport(
        inventory=ApkStaticInventory(
            metadata=ApkMetadata(
                path="com.jafanda.airpurifier.apk",
                sha256="a" * 64,
                package_name="com.jafanda.airpurifier",
                version_code="3",
                version_name="1.0.2",
            ),
        ),
        direct_observations=("<b>raw</b>",),
    )

    markdown = report.to_markdown()

    assert "- &lt;b&gt;raw&lt;/b&gt;" in markdown
    assert "<b>" not in markdown


def test_report_loader_accepts_scan_inventory_json(tmp_path) -> None:
    input_path = tmp_path / "apk-static.json"
    input_path.write_text(
        json.dumps(
            {
                "metadata": {
                    "path": "/evidence/com.jafanda.airpurifier.apk",
                    "sha256": "e" * 64,
                    "package_name": "com.jafanda.airpurifier",
                    "version_code": "3",
                    "version_name": "1.0.2",
                },
                "permissions": ["android.permission.INTERNET"],
                "route_evidence": [
                    {
                        "category": "route",
                        "name": "TUNIDeviceControlManager.getDeviceInfo",
                        "value": "schema,dps,dpName,devId,localKey,pv",
                        "source": {
                            "path": "assets/thing_uni_plugins/TUNIDeviceControlManager.json"
                        },
                        "confidence": "high-value-route",
                        "secret": False,
                    }
                ],
            }
        )
    )

    report = load_apk_report(input_path)

    assert report.inventory.metadata.package_name == "com.jafanda.airpurifier"
    assert report.inventory.permissions == ("android.permission.INTERNET",)
    assert report.inventory.route_evidence[0].name == "TUNIDeviceControlManager.getDeviceInfo"


def test_json_writer_redacts_by_default(tmp_path) -> None:
    output_path = tmp_path / "apk-report.json"
    report = ApkEvidenceReport(
        inventory=ApkStaticInventory(
            metadata=ApkMetadata(
                path="/tmp/com.jafanda.airpurifier.apk",
                sha256="a" * 64,
                package_name="com.jafanda.airpurifier",
                version_code="3",
                version_name="1.0.2",
            ),
            string_evidence=(
                ApkEvidence(
                    category="device-id",
                    name="devId",
                    value="example-device-id-1234",
                    source=ApkSourceRef("resources.arsc"),
                    secret=True,
                ),
            ),
        )
    )

    write_apk_json_report(report, output_path)

    output = output_path.read_text(encoding="utf-8")
    assert "example-device-id-1234" not in output
    assert f"ex{REDACTED}34" in output


def test_report_loader_rejects_string_report_lists(tmp_path) -> None:
    input_path = tmp_path / "apk-static.json"
    input_path.write_text(
        json.dumps(
            {
                "inventory": {
                    "metadata": {
                        "path": "com.jafanda.airpurifier.apk",
                        "sha256": "a" * 64,
                        "package_name": "com.jafanda.airpurifier",
                        "version_code": "3",
                        "version_name": "1.0.2",
                    }
                },
                "direct_observations": "not-a-list",
            }
        ),
        encoding="utf-8",
    )

    try:
        load_apk_report(input_path)
    except ValueError as exc:
        assert "direct_observations" in str(exc)
    else:
        raise AssertionError("string report lists should be rejected")
