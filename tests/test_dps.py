from jafanda_cli.dps import map_status, mapping_as_dict
from jafanda_cli.tuya_local import LocalTuyaStatus


def test_map_status_labels_verified_air_fields() -> None:
    status = LocalTuyaStatus(
        device_id="device-1",
        ip="192.0.2.10",
        protocol_version="3.4",
        dps={"2": 4, "21": "great", "102": 5, "250": "unknown"},
    )

    mapped = map_status(status)

    assert mapped["fields"]["pm25"]["value"] == 4
    assert mapped["fields"]["pm25"]["unit"] == "ug/m^3"
    assert mapped["fields"]["air_quality"]["value"] == "great"
    assert mapped["fields"]["fan_speed"]["value"] == 5
    assert mapped["unresolved_dps"] == {"250": "unknown"}


def test_mapping_as_dict_contains_jf260s_core_fields() -> None:
    mapping = mapping_as_dict()

    assert mapping["2"]["name"] == "pm25"
    assert mapping["21"]["name"] == "air_quality"
    assert mapping["102"]["name"] == "fan_speed"
