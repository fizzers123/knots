"""The test of `silver-fortinac.ipynb` (NB-032): sealed items of the two intake reads
become `silver.events`, `silver.inventory` and `silver.nac_observations`, rejects are
reported with field names. Synthetic data only."""

from pathlib import Path
from typing import Final

import pytest
from knots import JsonObject, SealedItem
from knots.testing import Flow, FlowResult, sealed_item

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "silver-fortinac.ipynb")
SOURCE: Final = "fortinac"
NOW: Final = "2026-10-28T09:00:00+00:00"


def nac_event(event_id: str) -> SealedItem:
    record: JsonObject = {
        "id": event_id,
        "kind": "host_quarantined",
        "occurredAt": "2026-10-28T08:52:00Z",
        "entityIds": ["device:LAPTOP-ZH-0412"],
        "payload": {"hostName": "LAPTOP-ZH-0412"},
    }
    return sealed_item({"n": event_id}, request="event", record=record, source=SOURCE)


def host(entity_id: str, attributes: JsonObject, kind: str = "device") -> SealedItem:
    record: JsonObject = {
        "entityId": entity_id,
        "kind": kind,
        "displayName": entity_id.partition(":")[2].upper(),
        "attributes": attributes,
    }
    return sealed_item({"n": entity_id}, request="host", record=record, source=SOURCE)


def run(*items: SealedItem, observed_at: str = NOW) -> FlowResult:
    return FLOW.run(
        inputs={f"bronze.{SOURCE}": list(items)}, parameters={"observed_at": observed_at}
    )


HOST: Final[JsonObject] = {
    "hostName": "LAPTOP-ZH-0412",
    "ipAddress": "192.0.2.45",
    "macAddress": "00:00:5E:00:53:12",
    "switch": "SW-ZH-3F-02",
    "port": "Gi1/0/17",
    "vlan": 120,
    "posture": "Compliant",
    "zoneId": "zone:office-clients",
    "quarantined": False,
}


def test_an_event_is_an_event() -> None:
    [found] = run(nac_event("nac-1")).records("silver.events")
    assert (found["eventId"], found["entityRefs"]) == ("nac-1", ["device:laptop-zh-0412"])


def test_an_event_with_an_unreadable_time_is_a_normaliser_error() -> None:
    record: JsonObject = {
        "id": "e",
        "kind": "host_quarantined",
        "occurredAt": "not a time",
        "entityIds": "not a list",
        "payload": {},
    }
    item = sealed_item({"n": 1}, request="event", record=record, source=SOURCE)
    assert run(item).rejected == {item.id: "normaliser_error"}


def test_a_device_is_inventory_and_an_observation() -> None:
    item = host("device:laptop-zh-0412", HOST)
    result = run(item)
    assert result.records("silver.inventory") == [
        {
            "sourceId": SOURCE,
            "entityId": "device:laptop-zh-0412",
            "kind": "device",
            "displayName": "LAPTOP-ZH-0412",
            "attributes": HOST,
            "observedAt": NOW,
        }
    ]
    assert result.records("silver.nac_observations") == [
        {
            "sourceId": SOURCE,
            "deviceId": "device:laptop-zh-0412",
            "ipId": "ip:192.0.2.45",
            "zoneId": "zone:office-clients",
            "vlan": 120,
            "quarantined": False,
            "switch": "SW-ZH-3F-02",
            "port": "Gi1/0/17",
            "posture": "Compliant",
        }
    ]
    assert {w.item for w in result.written} == {item.id}


def test_a_bare_device_and_a_zone() -> None:
    result = run(host("device:bare", {}), host("zone:quarantine", {"vlan": 999}, kind="zone"))
    [bare] = result.records("silver.nac_observations")
    assert {k: v for k, v in bare.items() if v is not None} == {
        "sourceId": SOURCE,
        "deviceId": "device:bare",
    }
    assert len(result.records("silver.inventory")) == 2


def test_a_host_the_result_model_refuses_is_rejected_and_stays_inventory() -> None:
    vlan = host("device:a", {**HOST, "vlan": "one-twenty"})
    flag = host("device:b", {**HOST, "quarantined": "perhaps"})
    wide = host("device:c", {f"a{n}": n for n in range(65)})
    result = run(vlan, flag, wide)
    assert result.rejected == {vlan.id: "schema", flag.id: "schema", wide.id: "schema"}
    assert [s.fields for s in result.skipped] == [("vlan",), ("quarantined",), ("attributes",)]
    assert len(result.records("silver.inventory")) == 2


def test_what_the_result_model_accepts_is_kept() -> None:
    wide: JsonObject = {**HOST, "vlan": 4095, "port": "p" * 300, "posture": "p" * 51}
    result = run(host("device:wide", wide))
    assert result.rejected == {}
    [found] = result.records("silver.nac_observations")
    assert (found["vlan"], found["posture"]) == (4095, "p" * 51)


@pytest.mark.parametrize(
    ("change", "fields"),
    [
        ({"zoneId": "Office Clients"}, ("zoneId",)),
        ({"zoneId": "device:laptop-zh-0412"}, ("zoneId",)),
        ({"vlan": -1}, ("vlan",)),
        ({"switch": "s" * 301}, ("switch",)),
    ],
)
def test_what_the_contract_cannot_hold_is_a_contract_skip(
    change: JsonObject, fields: tuple[str, ...]
) -> None:
    item = host("device:d", {**HOST, **change})
    result = run(item)
    assert result.rejected == {item.id: "contract"}
    assert [s.fields for s in result.skipped] == [fields]


@pytest.mark.parametrize("observed_at", ["", "2026-10-28T09:00:00"])
def test_inventory_needs_the_time_of_its_read(observed_at: str) -> None:
    with pytest.raises(RuntimeError, match="observed_at"):
        run(host("device:a", HOST), observed_at=observed_at)


def test_items_of_other_requests_yield_nothing() -> None:
    other = sealed_item({"n": 1}, request="health", source=SOURCE)
    unmapped = sealed_item({"n": 2}, request="host", source=SOURCE)
    result = run(other, unmapped)
    assert result.written == []
    assert result.ignored == [other.id, unmapped.id]
