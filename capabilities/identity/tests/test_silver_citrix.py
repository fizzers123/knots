"""The test of `silver-citrix.ipynb` (NB-032): sealed items of the two intake reads become
`silver.events`, `silver.vdi_sessions` and `silver.inventory`, rejects are reported with
field names. Synthetic data only."""

from pathlib import Path
from typing import Final

import pytest
from knots import JsonObject, SealedItem
from knots.testing import Flow, FlowResult, sealed_item

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "silver-citrix.ipynb")
SOURCE: Final = "citrix"
NOW: Final = "2026-10-28T09:00:00+00:00"


def event(event_id: str, payload: JsonObject) -> SealedItem:
    record: JsonObject = {
        "id": event_id,
        "kind": "session",
        "occurredAt": "2026-10-28T08:47:00Z",
        "entityIds": ["user:jmeier"],
        "payload": payload,
    }
    return sealed_item({"n": event_id}, request="sessions_events", record=record, source=SOURCE)


def machine(entity_id: str, attributes: JsonObject, kind: str = "device") -> SealedItem:
    record: JsonObject = {
        "entityId": entity_id,
        "kind": kind,
        "displayName": entity_id.partition(":")[2].upper(),
        "attributes": attributes,
    }
    return sealed_item({"n": entity_id}, request="machines", record=record, source=SOURCE)


def run(*items: SealedItem, observed_at: str = NOW) -> FlowResult:
    return FLOW.run(
        inputs={f"bronze.{SOURCE}": list(items)}, parameters={"observed_at": observed_at}
    )


SESSION: Final[JsonObject] = {
    "sessionKey": "e1c4a7f2-5b8d-4e3a-9f60-2d7c1b4e8a95",
    "userName": "PRIVATBANK\\JMeier",
    "machineName": "PRIVATBANK\\CTX-ZH-VDA-07",
    "clientName": "LAPTOP-ZH-0412",
    "clientAddress": "192.0.2.45",
    "applicationsInUse": ["Core Banking Workspace"],
    "startTime": "2026-10-27T07:02:11Z",
    "protocol": "HDX",
    "sessionState": "Active",
    "endTime": None,
}


def test_a_session_event_is_an_event_and_a_session() -> None:
    item = event("ctx-1", SESSION)
    result = run(item)
    assert result.records("silver.events") == [
        {
            "sourceId": SOURCE,
            "kind": "session",
            "eventId": "ctx-1",
            "occurredAt": "2026-10-28T08:47:00+00:00",
            "entityRefs": ["user:jmeier"],
            "payload": SESSION,
        }
    ]
    assert result.records("silver.vdi_sessions") == [
        {
            "sourceId": SOURCE,
            "sessionId": "e1c4a7f2-5b8d-4e3a-9f60-2d7c1b4e8a95",
            "userId": "user:jmeier",
            "hostId": "device:ctx-zh-vda-07",
            "clientDeviceId": "device:laptop-zh-0412",
            "clientIpId": "ip:192.0.2.45",
            "applications": ["Core Banking Workspace"],
            "state": "active",
            "protocol": "HDX",
            "startedAt": "2026-10-27T07:02:11+00:00",
            "endedAt": None,
        }
    ]
    assert {w.item for w in result.written} == {item.id}


def test_an_ended_session_and_a_bare_one() -> None:
    ended: JsonObject = {
        **SESSION,
        "userName": "rkeller@privatbank.example",
        "sessionState": "LoggedOff",
        "endTime": "2026-10-27T09:00:00Z",
    }
    bare: JsonObject = {
        "sessionKey": "s-2",
        "userName": "avogel",
        "sessionState": "Disconnected",
        "startTime": "2026-10-27T07:00:00Z",
    }
    first, second = run(event("ctx-2", ended), event("ctx-3", bare)).records("silver.vdi_sessions")
    assert (first["userId"], first["state"], first["endedAt"]) == (
        "user:rkeller",
        "ended",
        "2026-10-27T09:00:00+00:00",
    )
    assert (second["state"], second["hostId"], second["clientDeviceId"]) == (
        "disconnected",
        None,
        None,
    )
    assert (second["clientIpId"], second["applications"]) == (None, [])


def test_a_session_the_shape_refuses_is_rejected_and_stays_an_event() -> None:
    state = event("ctx-4", {**SESSION, "sessionState": "Reconnecting"})
    login = event("ctx-5", {**SESSION, "userName": "PRIVATBANK\\Not Valid"})
    open_end = event("ctx-6", {**SESSION, "sessionState": "LoggedOff"})
    early = event(
        "ctx-7",
        {**SESSION, "sessionState": "LoggedOff", "endTime": "2026-10-26T07:00:00Z"},
    )
    active_end = event("ctx-8", {**SESSION, "endTime": "2026-10-27T09:00:00Z"})
    result = run(state, login, open_end, early, active_end)
    assert [(s.reason, s.fields) for s in result.skipped] == [
        ("schema", ("sessionState",)),
        ("schema", ("userName",)),
        ("contract", ("state", "endedAt")),
        ("contract", ("endedAt",)),
        ("contract", ("state", "endedAt")),
    ]
    assert len(result.records("silver.events")) == 5


def test_an_event_with_an_unreadable_time_is_a_normaliser_error() -> None:
    record: JsonObject = {
        "id": "e",
        "kind": "session",
        "occurredAt": "not a time",
        "entityIds": "not a list",
        "payload": {},
    }
    item = sealed_item({"n": 1}, request="sessions_events", record=record, source=SOURCE)
    result = run(item)
    assert [(s.item, s.reason) for s in result.skipped] == [
        (item.id, "normaliser_error"),
        (item.id, "schema"),
    ]


def test_machines_and_applications_are_inventory() -> None:
    vda: JsonObject = {"ipAddress": "198.51.100.57", "activeUsers": ["jmeier"]}
    app: JsonObject = {"publishedOn": ["CTX-ZH-VDA-07"]}
    result = run(
        machine("device:ctx-zh-vda-07", vda),
        machine("application:core-banking-workspace", app, kind="application"),
    )
    assert [r["entityId"] for r in result.records("silver.inventory")] == [
        "device:ctx-zh-vda-07",
        "application:core-banking-workspace",
    ]
    assert result.records("silver.inventory")[0]["observedAt"] == NOW
    assert result.records("silver.vdi_sessions") == []


def test_a_machine_with_too_many_attributes_is_rejected() -> None:
    wide = machine("device:wide", {f"a{n}": n for n in range(65)})
    result = run(wide)
    assert result.rejected == {wide.id: "schema"}
    assert [s.fields for s in result.skipped] == [("attributes",)]


@pytest.mark.parametrize("observed_at", ["", "2026-10-28T09:00:00"])
def test_inventory_needs_the_time_of_its_read(observed_at: str) -> None:
    with pytest.raises(RuntimeError, match="observed_at"):
        run(machine("device:a", {}), observed_at=observed_at)


def test_items_of_other_requests_yield_nothing() -> None:
    other = sealed_item({"n": 1}, request="health", source=SOURCE)
    unmapped = sealed_item({"n": 2}, request="machines", source=SOURCE)
    result = run(other, unmapped)
    assert result.written == []
    assert result.ignored == [other.id, unmapped.id]
