"""The test of `silver-active-directory.ipynb` (NB-032): sealed items of the two intake
reads become `silver.events`, `silver.inventory` and `silver.directory_accounts`, rejects
are reported with field names. Synthetic data only."""

from pathlib import Path
from typing import Final

import pytest
from knots import JsonObject, SealedItem
from knots.testing import Flow, FlowResult, sealed_item

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "silver-active-directory.ipynb")
SOURCE: Final = "active-directory"
NOW: Final = "2026-10-28T09:00:00+00:00"


def change(event_id: str, refs: list[str]) -> SealedItem:
    record: JsonObject = {
        "id": event_id,
        "kind": "user_changed",
        "occurredAt": "2026-10-28T08:47:00Z",
        "entityIds": list(refs),
        "payload": {"attribute": "department"},
    }
    return sealed_item({"n": event_id}, request="changes", record=record, source=SOURCE)


def entry(entity_id: str, attributes: JsonObject, kind: str = "user") -> SealedItem:
    record: JsonObject = {
        "entityId": entity_id,
        "kind": kind,
        "displayName": entity_id.partition(":")[2],
        "attributes": attributes,
    }
    return sealed_item({"n": entity_id}, request="entries", record=record, source=SOURCE)


def run(*items: SealedItem, observed_at: str = NOW) -> FlowResult:
    return FLOW.run(
        inputs={f"bronze.{SOURCE}": list(items)}, parameters={"observed_at": observed_at}
    )


USER: Final[JsonObject] = {
    "sAMAccountName": "jmeier",
    "userPrincipalName": "jmeier@privatbank.example",
    "displayName": "Jana Meier",
    "department": "Finance ZH",
    "office": "Zurich",
    "title": "Accountant",
    "enabled": True,
    "pwdLastSet": "2026-09-02T06:15:00Z",
    "mustChangePasswordAtNextLogon": False,
}


def test_a_change_is_an_event() -> None:
    item = change("ad-1", ["user:JMeier", "user:jmeier", "unknown:x"])
    assert run(item).records("silver.events") == [
        {
            "sourceId": SOURCE,
            "kind": "user_changed",
            "eventId": "ad-1",
            "occurredAt": "2026-10-28T08:47:00+00:00",
            "entityRefs": ["user:jmeier"],
            "payload": {"attribute": "department"},
        }
    ]


def test_an_event_with_an_unreadable_time_is_a_normaliser_error() -> None:
    record: JsonObject = {
        "id": "e",
        "kind": "user_changed",
        "occurredAt": "not a time",
        "entityIds": "not a list",
        "payload": {},
    }
    item = sealed_item({"n": 1}, request="changes", record=record, source=SOURCE)
    assert run(item).rejected == {item.id: "normaliser_error"}


def test_a_user_is_inventory_and_an_account() -> None:
    item = entry("user:jmeier", USER)
    result = run(item)
    assert result.records("silver.inventory") == [
        {
            "sourceId": SOURCE,
            "entityId": "user:jmeier",
            "kind": "user",
            "displayName": "jmeier",
            "attributes": USER,
            "observedAt": NOW,
            "position": 0,
        }
    ]
    assert result.records("silver.directory_accounts") == [
        {
            "sourceId": SOURCE,
            "userId": "user:jmeier",
            "login": "jmeier",
            "accountKind": "directory",
            "displayName": "Jana Meier",
            "userPrincipalName": "jmeier@privatbank.example",
            "department": "Finance ZH",
            "office": "Zurich",
            "title": "Accountant",
            "enabled": True,
            "passwordLastSetAt": "2026-09-02T06:15:00+00:00",
            "mustChangePassword": False,
        }
    ]
    assert {w.item for w in result.written} == {item.id}


def test_pass_through_fields_of_another_type_are_left_out() -> None:
    odd: JsonObject = {
        "sAMAccountName": "rkeller",
        "displayName": "R. Keller",
        "title": "t" * 201,
        "enabled": "yes",
        "pwdLastSet": 133400000000000000,
        "mustChangePasswordAtNextLogon": 1,
    }
    late: JsonObject = {**odd, "sAMAccountName": "avogel", "pwdLastSet": "2026-09-02"}
    result = run(entry("user:rkeller", odd), entry("user:avogel", late))
    for account in result.records("silver.directory_accounts"):
        assert account["title"] is None
        assert account["enabled"] is None
        assert account["passwordLastSetAt"] is None
        assert account["mustChangePassword"] is None
        assert account["userPrincipalName"] is None
    assert result.rejected == {}


def test_groups_and_shares_are_inventory_only() -> None:
    share: JsonObject = {"acl": [{"group": "GG-ZH-Finance", "rights": "Read"}]}
    result = run(
        entry("group:gg-zh-finance", {"sAMAccountName": "GG-ZH-Finance"}, kind="group"),
        entry("share:fs-zh01-finance", share, kind="share"),
    )
    assert len(result.records("silver.inventory")) == 2
    assert result.records("silver.directory_accounts") == []


def test_a_user_uebas_reader_refuses_is_rejected_and_stays_inventory() -> None:
    upper = entry("user:upper", {**USER, "sAMAccountName": "JMeier"})
    nameless = entry("user:nameless", {"sAMAccountName": "nameless"})
    wide = entry("group:wide", {f"a{n}": n for n in range(65)}, kind="group")
    result = run(upper, nameless, wide)
    assert result.rejected == {upper.id: "schema", nameless.id: "schema", wide.id: "schema"}
    assert [s.fields for s in result.skipped] == [
        ("sAMAccountName",),
        ("displayName",),
        ("attributes",),
    ]
    assert len(result.records("silver.inventory")) == 2


def test_a_long_upn_is_kept_up_to_what_the_contract_holds() -> None:
    upn = "u" * 400 + "@privatbank.example"
    kept = entry("user:kept", {**USER, "userPrincipalName": upn})
    huge = entry("user:huge", {**USER, "userPrincipalName": "u" * 1025})
    result = run(kept, huge)
    [account] = result.records("silver.directory_accounts")
    assert account["userPrincipalName"] == upn
    assert result.rejected == {huge.id: "contract"}
    assert [s.fields for s in result.skipped] == [("userPrincipalName",)]


@pytest.mark.parametrize("observed_at", ["", "2026-10-28T09:00:00"])
def test_inventory_needs_the_time_of_its_read(observed_at: str) -> None:
    with pytest.raises(RuntimeError, match="observed_at"):
        run(entry("user:jmeier", USER), observed_at=observed_at)


def test_items_of_other_requests_yield_nothing() -> None:
    other = sealed_item({"n": 1}, request="health", source=SOURCE)
    unmapped = sealed_item({"n": 2}, request="entries", source=SOURCE)
    result = run(other, unmapped)
    assert result.written == []
    assert result.ignored == [other.id, unmapped.id]
