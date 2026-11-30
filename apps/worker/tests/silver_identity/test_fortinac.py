"""NB-032: ``silver-fortinac`` on the demo world equals today's reads and the host answer.

- ``silver.events`` and ``silver.inventory``: today's ``fetch_events`` and
  ``fetch_inventory`` output (``support.assert_generic``);
- ``silver.nac_observations``: the devices the ``host`` query kind's result model accepts
  (``kinds.nac.Host``, the model of what the network section reads), with the fields the
  section copies (address, zone, VLAN, quarantine, switch, port, posture); the others
  rejected. For the demo laptop they equal today's ``host`` answer.

Malformed items are added to the world's page (synthetic, fictional), so both sides read
the same bytes.
"""

from pathlib import Path
from typing import Final

from knots.normalise import ip_ref
from pydantic import JsonValue, ValidationError

from vibesoar_connector_sdk.kinds.nac import Host
from vibesoar_contracts.silver import NacHostRecord

from .support import Extra, Silver, Today, assert_generic, assert_storable, read_today, run_silver

SOURCE: Final = "fortinac"
Json = dict[str, JsonValue]


def _host(name: str, **fields: JsonValue) -> Json:
    return {
        "hostName": name,
        "ipAddress": "192.0.2.80",
        "macAddress": "00:00:5E:00:53:80",
        "switch": "SW-ZH-2F-01",
        "port": "Gi1/0/20",
        "vlan": 120,
        "registeredUser": None,
        "posture": "Compliant",
        "zoneId": "zone:office-clients",
        "quarantined": False,
        **fields,
        "@knots.entity": {
            "entityId": f"device:{name.lower()}",
            "kind": "device",
            "displayName": name,
        },
    }


HOSTS: Final = Extra(
    "/host",
    "results",
    after=(
        _host("NB032-QUAR", quarantined=True, zoneId="zone:quarantine", vlan=999),
        _host("NB032-BARE", ipAddress=None, switch=None, port=None, posture=None, zoneId=None),
        _host("NB032-VLAN", vlan="one-twenty"),
        _host("NB032-FLAG", quarantined="perhaps"),
        _host("NB032-PORT", port=17),
        _host("NB032-WIDE", vlan=4095, posture="p" * 120),
        _host("NB032-ZONE", zoneId="device:fs-zh01"),
    ),
)


def project(attributes: Json, device: str) -> NacHostRecord | str:
    """The contract's record of a host the result model accepts, or why it is rejected:
    ``schema`` (the result model refuses it) or ``contract`` (the contract does)."""
    try:
        host = Host.model_validate(attributes)
    except ValidationError:
        return "schema"
    try:
        return NacHostRecord(
            source_id=SOURCE,
            device_id=device,
            ip_id=ip_ref(host.ip_address),
            zone_id=host.zone_id,
            vlan=host.vlan,
            quarantined=host.quarantined,
            switch=host.switch,
            port=host.port,
            posture=host.posture,
        )
    except ValidationError:
        return "contract"


def expected(today: Today) -> tuple[list[NacHostRecord], dict[str, str]]:
    """The hosts' records, and the entity ids of the others with their reason."""
    records: list[NacHostRecord] = []
    rejected: dict[str, str] = {}
    for item in today.inventory:
        if item.kind.value != "device":
            continue
        found = project(item.attributes, item.entity_id)
        if isinstance(found, str):
            rejected[item.entity_id] = found
        else:
            records.append(found)
    return records, rejected


async def _run(tmp_path: Path) -> tuple[Today, Silver]:
    laptop: Json = {"deviceId": "device:laptop-zh-0412"}
    queries: dict[str, tuple[str, Json]] = {"laptop": ("host", laptop)}
    today = await read_today(SOURCE, tmp_path, [HOSTS], queries)
    return today, run_silver(SOURCE, today)


async def test_events_and_inventory_are_todays_reads(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    assert len(today.events) == 0
    assert len(today.inventory) == 11
    assert_generic(SOURCE, silver, today)
    assert_storable(SOURCE, silver)


async def test_hosts_are_what_the_result_model_accepts(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    records, rejected = expected(today)
    found = [NacHostRecord.model_validate(r) for r in silver.records("nac_observations")]
    assert found == records
    assert [r.device_id for r in records] == [
        "device:laptop-zh-0412",
        "device:laptop-zh-0388",
        "device:fs-zh01",
        "device:nb032-quar",
        "device:nb032-bare",
        "device:nb032-wide",
    ]
    assert (records[3].quarantined, records[3].zone_id) == (True, "zone:quarantine")
    assert (records[4].ip_id, records[4].zone_id) == (None, None)
    assert (records[5].vlan, records[5].posture) == (4095, "p" * 120)
    assert rejected == {
        "device:nb032-vlan": "schema",
        "device:nb032-flag": "schema",
        "device:nb032-port": "schema",
        "device:nb032-zone": "contract",
    }
    assert silver.result.rejected == {
        i: reason for e, reason in rejected.items() for i in silver.by_entity[e]
    }
    assert silver.items_of("nac_observations") == [
        silver.by_entity[r.device_id][0] for r in records
    ]
    assert silver.result.ignored == []


async def test_the_demo_laptop_reads_as_todays_host_answer(tmp_path: Path) -> None:
    today, silver = await _run(tmp_path)
    [answer] = today.queries["laptop"].items
    host = Host.model_validate(answer)
    [laptop] = [
        NacHostRecord.model_validate(r)
        for r in silver.records("nac_observations")
        if r["deviceId"] == "device:laptop-zh-0412"
    ]
    assert (laptop.ip_id, laptop.zone_id, laptop.vlan, laptop.quarantined) == (
        ip_ref(host.ip_address),
        host.zone_id,
        host.vlan,
        host.quarantined,
    )
    assert (laptop.switch, laptop.port, laptop.posture) == (host.switch, host.port, host.posture)
    assert laptop.zone_id == "zone:office-clients"
