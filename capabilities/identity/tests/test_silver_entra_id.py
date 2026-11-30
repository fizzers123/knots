"""The test of `silver-entra-id.ipynb` (NB-032): sealed items of the two intake reads
become `silver.events`, `silver.cloud_sign_ins`, `silver.inventory` and
`silver.cloud_accounts`, rejects are reported with field names. Synthetic data only."""

from pathlib import Path
from typing import Final

import pytest
from knots import JsonObject, SealedItem
from knots.testing import Flow, FlowResult, sealed_item

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "silver-entra-id.ipynb")
SOURCE: Final = "entra-id"
NOW: Final = "2026-10-28T09:00:00+00:00"


def event(event_id: str, payload: JsonObject, refs: list[str]) -> SealedItem:
    record: JsonObject = {
        "id": event_id,
        "kind": "risk_detection",
        "occurredAt": "2026-10-28T08:47:00Z",
        "entityIds": list(refs),
        "payload": payload,
    }
    return sealed_item({"n": event_id}, request="audit_logs_sign_ins", record=record, source=SOURCE)


def user(entity_id: str, attributes: JsonObject, kind: str = "user") -> SealedItem:
    record: JsonObject = {
        "entityId": entity_id,
        "kind": kind,
        "displayName": "Jana Meier",
        "attributes": attributes,
    }
    return sealed_item({"n": entity_id}, request="users", record=record, source=SOURCE)


def run(*items: SealedItem, observed_at: str = NOW) -> FlowResult:
    return FLOW.run(
        inputs={f"bronze.{SOURCE}": list(items)}, parameters={"observed_at": observed_at}
    )


SIGN_IN: Final[JsonObject] = {
    "id": "entra-signin-1",
    "createdDateTime": "2026-10-28T08:47:00Z",
    "userPrincipalName": "jmeier@privatbank.example",
    "ipAddress": "203.0.113.88",
    "location": {"city": "Zurich"},
    "status": {"errorCode": 50126},
    "riskLevelDuringSignIn": "high",
}


def test_a_sign_in_is_an_event_and_a_sign_in() -> None:
    item = event("entra-signin-1", SIGN_IN, ["user:JMeier", "ip:203.0.113.88"])
    result = run(item)
    assert result.records("silver.events") == [
        {
            "sourceId": SOURCE,
            "kind": "risk_detection",
            "eventId": "entra-signin-1",
            "occurredAt": "2026-10-28T08:47:00+00:00",
            "entityRefs": ["user:jmeier", "ip:203.0.113.88"],
            "payload": SIGN_IN,
        }
    ]
    assert result.records("silver.cloud_sign_ins") == [
        {
            "sourceId": SOURCE,
            "signInId": "entra-signin-1",
            "userId": "user:jmeier",
            "at": "2026-10-28T08:47:00+00:00",
            "userPrincipalName": "jmeier@privatbank.example",
            "success": False,
            "city": "Zurich",
            "ipId": "ip:203.0.113.88",
            "riskLevel": "high",
        }
    ]
    assert {w.item for w in result.written} == {item.id}


def test_a_successful_sign_in_without_location_or_known_risk() -> None:
    payload: JsonObject = {
        "createdDateTime": "2026-10-28T08:47:00Z",
        "userPrincipalName": "rkeller@privatbank.example",
        "status": {"errorCode": 0},
        "riskLevelDuringSignIn": "hidden",
        "ipAddress": 7,
    }
    [found] = run(event("e-2", payload, ["user:rkeller"])).records("silver.cloud_sign_ins")
    assert (found["success"], found["city"], found["ipId"], found["riskLevel"]) == (
        True,
        None,
        None,
        None,
    )


def test_a_sign_in_uebas_reader_refuses_is_rejected_and_stays_an_event() -> None:
    no_status = event("e-3", {**SIGN_IN, "status": {}}, ["user:jmeier"])
    naive = event("e-4", {**SIGN_IN, "createdDateTime": "2026-10-28T08:47:00"}, ["user:jmeier"])
    result = run(no_status, naive)
    assert result.rejected == {no_status.id: "schema", naive.id: "schema"}
    assert [s.fields for s in result.skipped] == [("status.errorCode",), ("createdDateTime",)]
    assert len(result.records("silver.events")) == 2


def test_a_sign_in_without_a_user_is_rejected() -> None:
    item = event("e-5", SIGN_IN, ["ip:203.0.113.88"])
    result = run(item)
    assert result.rejected == {item.id: "no_user"}
    assert [s.fields for s in result.skipped] == [("entityIds",)]


def test_what_uebas_reader_accepts_is_kept() -> None:
    city = event("e-6", {**SIGN_IN, "location": {"city": "c" * 200}}, ["user:jmeier"])
    spaced = event("e 7", SIGN_IN, ["user:jmeier"])
    result = run(city, spaced)
    assert result.rejected == {}
    first, second = result.records("silver.cloud_sign_ins")
    assert (first["city"], second["signInId"]) == ("c" * 200, "e 7")


def test_an_event_with_an_unreadable_time_is_a_normaliser_error() -> None:
    record: JsonObject = {
        "id": "e",
        "kind": "risk_detection",
        "occurredAt": "not a time",
        "entityIds": "not a list",
        "payload": {},
    }
    item = sealed_item({"n": 1}, request="audit_logs_sign_ins", record=record, source=SOURCE)
    result = run(item)
    assert [(s.item, s.reason) for s in result.skipped] == [
        (item.id, "normaliser_error"),
        (item.id, "schema"),
    ]
    assert result.written == []


USER: Final[JsonObject] = {
    "id": "0d01c3f1-6a2e-4b7d-9e15-3c8a00000001",
    "userPrincipalName": "jmeier@privatbank.example",
    "department": "Finance ZH",
    "accountEnabled": True,
    "riskLevel": "high",
    "riskState": "atRisk",
}


def test_a_user_is_inventory_and_a_cloud_account() -> None:
    result = run(user("user:jmeier", USER))
    assert result.records("silver.inventory") == [
        {
            "sourceId": SOURCE,
            "entityId": "user:jmeier",
            "kind": "user",
            "displayName": "Jana Meier",
            "attributes": USER,
            "observedAt": NOW,
        }
    ]
    assert result.records("silver.cloud_accounts") == [
        {
            "sourceId": SOURCE,
            "userId": "user:jmeier",
            "login": "jmeier",
            "accountKind": "cloud",
            "displayName": "Jana Meier",
            "userPrincipalName": "jmeier@privatbank.example",
            "department": "Finance ZH",
            "enabled": True,
            "riskLevel": "high",
            "riskState": "atRisk",
        }
    ]


def test_pass_through_fields_of_another_type_are_left_out() -> None:
    odd: JsonObject = {
        "userPrincipalName": "rkeller@privatbank.example",
        "department": 7,
        "accountEnabled": "true",
        "riskLevel": "unknownFutureValue",
        "riskState": "s" * 51,
    }
    [account] = run(user("user:rkeller", odd)).records("silver.cloud_accounts")
    assert [account[k] for k in ("department", "enabled", "riskLevel", "riskState")] == [
        None,
        None,
        None,
        None,
    ]


def test_a_user_uebas_match_refuses_is_rejected_a_guest_has_no_login() -> None:
    empty = user("user:empty", {**USER, "userPrincipalName": ""})
    guest = user("user:guest@partner.example", USER)
    group = user("group:3a6f1c2e", {"source": "cloud"}, kind="group")
    result = run(empty, guest, group)
    assert result.rejected == {empty.id: "schema"}
    assert [s.fields for s in result.skipped] == [("userPrincipalName",)]
    assert len(result.records("silver.inventory")) == 3
    [account] = result.records("silver.cloud_accounts")
    assert (account["userId"], account["login"]) == ("user:guest@partner.example", None)


def test_a_user_with_too_many_attributes_is_rejected() -> None:
    wide = user("user:wide", {f"a{n}": n for n in range(65)}, kind="device")
    assert run(wide).rejected == {wide.id: "schema"}


@pytest.mark.parametrize("observed_at", ["", "2026-10-28T09:00:00"])
def test_inventory_needs_the_time_of_its_read(observed_at: str) -> None:
    with pytest.raises(RuntimeError, match="observed_at"):
        run(user("user:jmeier", USER), observed_at=observed_at)


def test_items_of_other_requests_yield_nothing() -> None:
    other = sealed_item({"n": 1}, request="health", source=SOURCE)
    unmapped = sealed_item({"n": 2}, request="users", source=SOURCE)
    result = run(other, unmapped)
    assert result.written == []
    assert result.ignored == [other.id, unmapped.id]
