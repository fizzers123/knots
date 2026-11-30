"""The test of `silver-servicenow-cmdb.ipynb` (NB-031): sealed items of the two intake reads
become `silver.events`, `silver.inventory` and `silver.cmdb_services`, rejects are reported
with field names, a repeated service number as a duplicate. Synthetic data only."""

from pathlib import Path
from typing import Final

import pytest
from knots import JsonObject, SealedItem
from knots.testing import Flow, FlowResult, sealed_item

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "silver-servicenow-cmdb.ipynb")
SOURCE: Final = "servicenow-cmdb"
NOW: Final = "2026-10-28T09:00:00+00:00"


def ci(entity_id: str, kind: str = "service", fields: JsonObject | None = None) -> SealedItem:
    attributes: JsonObject = {
        "sys_class_name": "cmdb_ci_service_business",
        "number": entity_id.partition(":")[2].upper(),
        "name": "Finance File Services",
        "short_description": "File shares of Finance.",
        "busines_criticality": " 2 - Somewhat Critical ",
        "u_data_classification": "Strictly confidential (CID)",
        "owned_by": {"user_name": "rhuber", "name": "R. Huber", "email": "x@privatbank.example"},
        "u_business_unit": "Finance",
    }
    for name, value in (fields or {}).items():
        if value is None:
            del attributes[name]
        else:
            attributes[name] = value
    record: JsonObject = {
        "entityId": entity_id,
        "kind": kind,
        "displayName": "Finance File Services",
        "attributes": attributes,
    }
    return sealed_item(attributes, request="table_cmdb_ci", record=record, source=SOURCE)


def run(*items: SealedItem, observed_at: str = NOW) -> FlowResult:
    return FLOW.run(
        inputs={f"bronze.{SOURCE}": list(items)}, parameters={"observed_at": observed_at}
    )


def test_a_service_is_inventory_and_a_cmdb_service() -> None:
    item = ci("service:aa-1107")
    result = run(item)
    [inventory] = result.records("silver.inventory")
    assert (inventory["entityId"], inventory["observedAt"]) == ("service:aa-1107", NOW)
    assert result.records("silver.cmdb_services") == [
        {
            "sourceId": SOURCE,
            "serviceId": "AA-1107",
            "entityId": "service:aa-1107",
            "name": "Finance File Services",
            "description": "File shares of Finance.",
            "criticality": "tier1",
            "dataClassification": "cid",
            "ownerId": "rhuber",
            "ownerName": "R. Huber",
            "businessUnit": "Finance",
        }
    ]
    assert {w.item for w in result.written} == {item.id}


def test_knots_values_pass_and_a_description_may_be_missing() -> None:
    item = ci("service:aa-1042", fields={"busines_criticality": "tier0", "short_description": None})
    [found] = run(item).records("silver.cmdb_services")
    assert (found["criticality"], found["description"]) == ("tier0", "")


def test_instances_and_hosts_are_inventory_only() -> None:
    result = run(ci("service_instance:at-1107", kind="service_instance"))
    assert len(result.records("silver.inventory")) == 1
    assert result.records("silver.cmdb_services") == []


@pytest.mark.parametrize(
    ("fields", "rejected"),
    [
        ({"busines_criticality": "9 - unheard of"}, ("busines_criticality",)),
        ({"owned_by": {"user_name": "Not Valid", "name": "X"}}, ("owned_by.user_name",)),
        ({"number": "SVC-1"}, ("number",)),
    ],
)
def test_a_broken_service_is_rejected_and_stays_inventory(
    fields: JsonObject, rejected: tuple[str, ...]
) -> None:
    item = ci("service:aa-9001", fields=fields)
    result = run(item)
    assert result.rejected == {item.id: "schema"}
    assert result.skipped[0].fields == rejected
    assert len(result.records("silver.inventory")) == 1


def test_the_first_of_a_repeated_number_wins() -> None:
    first, second = ci("service:aa-1107"), ci("service:aa-1107", fields={"name": "Another name"})
    result = run(first, second)
    assert [s["name"] for s in result.records("silver.cmdb_services")] == ["Finance File Services"]
    assert result.rejected == {second.id: "duplicate"}


def test_an_audit_event_is_an_event() -> None:
    record: JsonObject = {
        "id": "sys-audit-1",
        "kind": "ci.updated",
        "occurredAt": "2026-10-28T08:00:00Z",
        "entityIds": ["service:AA-1107"],
        "payload": {"fieldname": "owned_by"},
    }
    item = sealed_item({"n": 1}, request="table_sys_audit", record=record, source=SOURCE)
    [event] = run(item).records("silver.events")
    assert (event["entityRefs"], event["occurredAt"]) == (
        ["service:aa-1107"],
        "2026-10-28T08:00:00+00:00",
    )


def test_wide_or_unreadable_items_are_rejected() -> None:
    record: JsonObject = {
        "entityId": "device:wide",
        "kind": "device",
        "displayName": "wide",
        "attributes": {f"a{n}": n for n in range(65)},
    }
    wide = sealed_item({"n": 1}, request="table_cmdb_ci", record=record, source=SOURCE)
    late = sealed_item(
        {"n": 2},
        request="table_sys_audit",
        record={"id": "x", "kind": "k", "occurredAt": "later", "entityIds": [], "payload": {}},
        source=SOURCE,
    )
    assert run(wide, late).rejected == {wide.id: "schema", late.id: "normaliser_error"}


@pytest.mark.parametrize("observed_at", ["", "2026-10-28T09:00:00"])
def test_inventory_needs_the_time_of_its_read(observed_at: str) -> None:
    with pytest.raises(RuntimeError, match="observed_at"):
        run(ci("service:aa-1107"), observed_at=observed_at)


def test_items_of_other_requests_yield_nothing() -> None:
    other = sealed_item({"n": 1}, request="query", source=SOURCE)
    unmapped = sealed_item({"n": 2}, request="table_cmdb_ci", source=SOURCE)
    result = run(other, unmapped)
    assert (result.written, result.ignored) == ([], [other.id, unmapped.id])


def test_a_repeated_instance_or_host_is_a_duplicate_and_the_first_stays() -> None:
    first = ci("device:fs-zh01", kind="device", fields={"name": "FS-ZH01"})
    second = ci("device:fs-zh01", kind="device", fields={"name": "FS-ZH01-AGAIN"})
    result = run(first, second)
    [inventory] = result.records("silver.inventory")
    attributes = inventory["attributes"]
    assert isinstance(attributes, dict)
    assert attributes["name"] == "FS-ZH01"
    assert result.rejected == {second.id: "duplicate"}
    assert result.skipped[-1].fields == ("entityId",)
