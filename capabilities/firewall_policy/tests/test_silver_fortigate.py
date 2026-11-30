"""The test of `silver-fortigate.ipynb` (NB-032): sealed items of the two intake reads
become `silver.events`, `silver.inventory` and `silver.firewall_policies`, rejects are
reported with field names. Synthetic data only."""

from pathlib import Path
from typing import Final

import pytest
from knots import Json, JsonObject, SealedItem
from knots.testing import Flow, FlowResult, sealed_item

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "silver-fortigate.ipynb")
SOURCE: Final = "fortigate"
NOW: Final = "2026-10-28T09:00:00+00:00"


def traffic(event_id: str, payload: JsonObject) -> SealedItem:
    record: JsonObject = {
        "id": event_id,
        "kind": "traffic",
        "occurredAt": "2026-10-28T08:46:30Z",
        "entityIds": ["device:laptop-zh-0412", "firewall_rule:fw-zh-01-88"],
        "payload": payload,
    }
    return sealed_item({"n": event_id}, request="log_traffic", record=record, source=SOURCE)


def entry(entity_id: str, attributes: JsonObject, kind: str = "firewall_rule") -> SealedItem:
    record: JsonObject = {
        "entityId": entity_id,
        "kind": kind,
        "displayName": entity_id.partition(":")[2],
        "attributes": attributes,
    }
    return sealed_item(
        {"n": entity_id}, request="cmdb_firewall_policy", record=record, source=SOURCE
    )


def run(*items: SealedItem, observed_at: str = NOW) -> FlowResult:
    return FLOW.run(
        inputs={f"bronze.{SOURCE}": list(items)}, parameters={"observed_at": observed_at}
    )


def named(*names: str) -> list[Json]:
    return [{"name": n} for n in names]


RULE: Final[JsonObject] = {
    "policyid": 88,
    "name": "Office-Clients-to-Srv-Finance-SMB",
    "srcintf": named("Office-Clients"),
    "dstintf": named("Srv-Finance"),
    "srcaddr": named("Office-Clients-Net"),
    "dstaddr": named("FS-ZH01"),
    "service": named("SMB"),
    "action": "accept",
    "status": "enable",
    "comments": "FW-REQ-31402: Finance only.",
    "provenance": {
        "requestTicketId": "FW-REQ-31402",
        "businessOwnerId": "rhuber",
        "technicalOwnerGroupId": "network-security",
        "reason": "Finance staff need SMB access to FS-ZH01.",
        "createdAt": "2022-03-14T09:12:00Z",
    },
    "hitCount": 48918,
    "lastHit": "2026-10-28T08:46:30Z",
    "firewall": "fw-zh-01",
}


def test_traffic_is_an_event() -> None:
    payload: JsonObject = {"srcip": "192.0.2.45", "dstip": "198.51.100.20", "dstport": 445}
    [found] = run(traffic("fgt-1", payload)).records("silver.events")
    assert found["entityRefs"] == ["device:laptop-zh-0412", "firewall_rule:fw-zh-01-88"]
    assert found["occurredAt"] == "2026-10-28T08:46:30+00:00"


def test_an_event_with_an_unreadable_time_is_a_normaliser_error() -> None:
    record: JsonObject = {
        "id": "e",
        "kind": "traffic",
        "occurredAt": "not a time",
        "entityIds": "not a list",
        "payload": {},
    }
    item = sealed_item({"n": 1}, request="log_traffic", record=record, source=SOURCE)
    assert run(item).rejected == {item.id: "normaliser_error"}


def test_a_rule_is_inventory_and_a_policy_with_its_provenance() -> None:
    item = entry("firewall_rule:fw-zh-01-88", RULE)
    result = run(item)
    [inventory] = result.records("silver.inventory")
    assert inventory["attributes"] == RULE
    assert result.records("silver.firewall_policies") == [
        {
            "sourceId": SOURCE,
            "ruleId": "firewall_rule:fw-zh-01-88",
            "policyId": 88,
            "name": "Office-Clients-to-Srv-Finance-SMB",
            "firewallId": "device:fw-zh-01",
            "sourceZoneIds": ["zone:office-clients"],
            "destinationZoneIds": ["zone:srv-finance"],
            "sourceAddresses": ["Office-Clients-Net"],
            "destinationAddresses": ["FS-ZH01"],
            "services": ["SMB"],
            "action": "accept",
            "enabled": True,
            "comments": "FW-REQ-31402: Finance only.",
            "hitCount": 48918,
            "lastHitAt": "2026-10-28T08:46:30+00:00",
            "requestTicketId": "FW-REQ-31402",
            "businessOwnerId": "rhuber",
            "technicalOwnerGroupId": "network-security",
            "reason": "Finance staff need SMB access to FS-ZH01.",
        }
    ]
    assert {w.item for w in result.written} == {item.id}


def test_a_rule_without_provenance_is_orphaned() -> None:
    bare: JsonObject = {
        **RULE,
        "srcintf": named("any"),
        "status": "disable",
        "action": "deny",
        "provenance": None,
        "firewall": "",
        "lastHit": None,
    }
    [found] = run(entry("firewall_rule:fw-zh-01-2", bare)).records("silver.firewall_policies")
    assert (found["requestTicketId"], found["businessOwnerId"], found["reason"]) == (
        None,
        None,
        "",
    )
    assert (found["firewallId"], found["lastHitAt"], found["enabled"]) == (None, None, False)
    assert (found["sourceZoneIds"], found["action"]) == (["zone:any"], "deny")


def test_a_rule_the_gateway_refuses_is_rejected_and_stays_inventory() -> None:
    allow = entry("firewall_rule:a", {**RULE, "action": "allow"})
    empty = entry("firewall_rule:b", {**RULE, "srcintf": []})
    result = run(allow, empty)
    assert result.rejected == {allow.id: "schema", empty.id: "schema"}
    assert [s.fields for s in result.skipped] == [("action",), ("srcintf",)]
    assert len(result.records("silver.inventory")) == 2


def test_what_the_firewall_holds_is_kept() -> None:
    held: JsonObject = {
        **RULE,
        "srcaddr": named(*(f"host-{n}" for n in range(101))),
        "provenance": {
            "requestTicketId": "CHG0031402",
            "businessOwnerId": "R. Huber",
            "technicalOwnerGroupId": "Network Security",
        },
    }
    result = run(entry("firewall_rule:held", held))
    assert result.rejected == {}
    [found] = result.records("silver.firewall_policies")
    assert found["sourceAddresses"] == [f"host-{n}" for n in range(101)]
    assert [found[k] for k in ("requestTicketId", "businessOwnerId", "technicalOwnerGroupId")] == [
        "CHG0031402",
        "R. Huber",
        "Network Security",
    ]


@pytest.mark.parametrize(
    ("change", "fields"),
    [
        ({"dstintf": named("!!!")}, ("destinationZoneIds.0",)),
        ({"firewall": "***"}, ("firewallId",)),
    ],
)
def test_what_the_contract_cannot_hold_is_a_contract_skip(
    change: JsonObject, fields: tuple[str, ...]
) -> None:
    item = entry("firewall_rule:c", {**RULE, **change})
    result = run(item)
    assert result.rejected == {item.id: "contract"}
    assert [s.fields for s in result.skipped] == [fields]


def test_a_zone_the_gateway_refuses_is_rejected_and_stays_inventory() -> None:
    good = entry("zone:office-clients", {"network": "192.0.2.0/24"}, kind="zone")
    edge = entry("zone:-edge", {"network": "192.0.2.0/24"}, kind="zone")
    wide = entry("zone:wide", {"network": "n" * 44}, kind="zone")
    result = run(good, edge, wide)
    assert result.rejected == {edge.id: "schema", wide.id: "schema"}
    assert [s.fields for s in result.skipped] == [("entityId",), ("network",)]
    assert len(result.records("silver.inventory")) == 3
    assert result.records("silver.firewall_policies") == []


def test_other_kinds_and_wide_items_are_inventory_only() -> None:
    device = entry("device:fw-zh-01", {"model": "FortiGate"}, kind="device")
    wide = entry("device:wide", {f"a{n}": n for n in range(65)}, kind="device")
    result = run(device, wide)
    assert result.rejected == {wide.id: "schema"}
    assert len(result.records("silver.inventory")) == 1


@pytest.mark.parametrize("observed_at", ["", "2026-10-28T09:00:00"])
def test_inventory_needs_the_time_of_its_read(observed_at: str) -> None:
    with pytest.raises(RuntimeError, match="observed_at"):
        run(entry("firewall_rule:fw-zh-01-88", RULE), observed_at=observed_at)


def test_items_of_other_requests_yield_nothing() -> None:
    other = sealed_item({"n": 1}, request="health", source=SOURCE)
    unmapped = sealed_item({"n": 2}, request="cmdb_firewall_policy", source=SOURCE)
    result = run(other, unmapped)
    assert result.written == []
    assert result.ignored == [other.id, unmapped.id]


def test_an_inventory_item_keeps_its_place_in_the_read() -> None:
    """NB-042: the gateway's order is the read's; events and rejects keep their places."""
    payload: JsonObject = {"srcip": "192.0.2.45", "dstip": "198.51.100.20", "dstport": 445}
    zone = entry("zone:office-clients", {"network": "192.0.2.0/24"}, kind="zone")
    refused = entry("firewall_rule:b", {**RULE, "srcintf": []})
    result = run(entry("firewall_rule:fw-zh-01-88", RULE), traffic("fgt-1", payload), refused, zone)
    found = {r["entityId"]: r["position"] for r in result.records("silver.inventory")}
    assert found == {"firewall_rule:fw-zh-01-88": 0, "firewall_rule:b": 1, "zone:office-clients": 2}


def test_every_inventory_read_is_counted_also_an_empty_one() -> None:
    """NB-042: one ``silver.inventory_reads`` record per inventory read, with its items."""
    zone = entry("zone:office-clients", {"network": "192.0.2.0/24"}, kind="zone")
    full = FLOW.run(
        inputs={f"bronze.{SOURCE}": [entry("firewall_rule:fw-zh-01-88", RULE), zone]},
        parameters={"observed_at": NOW, "read": "inventory"},
    )
    empty = FLOW.run(
        inputs={f"bronze.{SOURCE}": []}, parameters={"observed_at": NOW, "read": "inventory"}
    )
    expected = {"sourceId": SOURCE, "observedAt": NOW}
    assert full.records("silver.inventory_reads") == [{**expected, "items": 2}]
    assert empty.records("silver.inventory_reads") == [{**expected, "items": 0}]
    payload: JsonObject = {"srcip": "192.0.2.45", "dstip": "198.51.100.20", "dstport": 445}
    events = FLOW.run(
        inputs={f"bronze.{SOURCE}": [traffic("fgt-1", payload)]},
        parameters={"observed_at": NOW, "read": "events"},
    )
    assert events.records("silver.inventory_reads") == []
    assert run(zone).records("silver.inventory_reads") == []  # no read named: none
