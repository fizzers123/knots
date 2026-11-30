"""The test of `silver-exabeam.ipynb` (FT-021): sealed items of the alert search become
`silver.ueba_risk_alerts` with Exabeam's own score and the rules behind it; an alert about
anything but a user, and a broken one, are rejected with field names. Synthetic data only."""

from pathlib import Path
from typing import Final

import pytest
from knots import Json, JsonObject, SealedItem
from knots.testing import Flow, FlowResult, sealed_item

FLOW: Final = Flow.load(Path(__file__).resolve().parents[1] / "silver-exabeam.ipynb")
SOURCE: Final = "exabeam"
ALERT_ID: Final = "2d354c7f-e6e3-5f02-8c7d-e39611811861"


def alert(**fields: Json) -> SealedItem:
    payload: JsonObject = {
        "alertId": ALERT_ID,
        "alertName": "Multiple Anomalies",
        "creationTimestamp": "2026-10-28T08:12:00.000Z",
        "priority": "HIGH",
        "riskScore": 61,
        "users": ["jmeier"],
        "groupedbyKey": "User",
        "groupedbyValue": "JMeier",
        "useCases": ["Compromised Credentials"],
        "mitres": [
            {"tacticKey": "TA0001", "techniqueKey": "T1078", "technique": "Valid Accounts"},
            {"tacticKey": "TA0005", "techniqueKey": "t1078", "technique": "Valid Accounts"},
            {"tacticKey": "TA0011", "techniqueKey": "x"},
            {"tacticKey": "TA0006", "techniqueKey": "T1555"},
        ],
        "rules": [
            {
                "ruleId": "FL-UA-F-ext",
                "ruleName": "Failed sign-in from an address never seen for this user",
                "ruleReason": "Failed sign-in from 203.0.113.88",
                "riskScore": 20,
                "approxLogTime": "2026-10-28T07:12:00.000Z",
            },
            {
                "ruleId": "EPA-UH-AV",
                "ruleName": "Malware alert on the user's own asset",
                "riskScore": 26,
            },
        ],
    }
    for name, value in fields.items():
        if value is None:
            del payload[name]
        else:
            payload[name] = value
    record: JsonObject = {
        "id": str(payload.get("alertId", ALERT_ID)),
        "kind": "exabeam.alert",
        "occurredAt": "2026-10-28T08:12:00.000Z",
        "entityIds": [],
        "payload": payload,
    }
    return sealed_item(payload, request="search_alerts", record=record, source=SOURCE)


def run(*items: SealedItem) -> FlowResult:
    return FLOW.run(inputs={f"bronze.{SOURCE}": list(items)})


def test_a_user_alert_keeps_exabeams_score_and_its_rules() -> None:
    item = alert()
    result = run(item)
    assert result.records("silver.ueba_risk_alerts") == [
        {
            "sourceId": SOURCE,
            "alertId": ALERT_ID,
            "userId": "user:jmeier",
            "riskScore": 61,
            "priority": "HIGH",
            "alertName": "Multiple Anomalies",
            "createdAt": "2026-10-28T08:12:00+00:00",
            "useCases": ["Compromised Credentials"],
            "techniques": ["T1078", "T1555"],
            "rules": [
                {
                    "ruleId": "FL-UA-F-ext",
                    "name": "Failed sign-in from an address never seen for this user",
                    "reason": "Failed sign-in from 203.0.113.88",
                    "riskScore": 20,
                    "observedAt": "2026-10-28T07:12:00+00:00",
                },
                {
                    "ruleId": "EPA-UH-AV",
                    "name": "Malware alert on the user's own asset",
                    "reason": None,
                    "riskScore": 26,
                    "observedAt": None,
                },
            ],
        }
    ]
    assert {w.item for w in result.written} == {item.id}


def test_a_priority_outside_the_enum_is_left_out() -> None:
    [found] = run(alert(priority="SEVERE")).records("silver.ueba_risk_alerts")
    assert found["priority"] is None
    [bare] = run(alert(priority=None, useCases=None, mitres=None, rules=None)).records(
        "silver.ueba_risk_alerts"
    )
    assert (bare["priority"], bare["techniques"], bare["rules"]) == (None, [], [])


@pytest.mark.parametrize(
    ("fields", "reason", "rejected"),
    [
        (
            {"groupedbyKey": "Asset", "groupedbyValue": "laptop-zh-0412"},
            "not_a_user",
            ("groupedbyKey",),
        ),
        ({"groupedbyKey": None}, "not_a_user", ("groupedbyKey",)),
        ({"groupedbyValue": "CORP\\\\jmeier"}, "no_user", ("groupedbyValue",)),
        ({"groupedbyValue": None}, "no_user", ("groupedbyValue",)),
        ({"riskScore": -1}, "schema", ("riskScore",)),
        ({"creationTimestamp": "2026-10-28T08:12:00"}, "schema", ("creationTimestamp",)),
        ({"alertId": None}, "schema", ("alertId",)),
    ],
)
def test_an_alert_that_is_no_user_score_is_rejected(
    fields: dict[str, Json], reason: str, rejected: tuple[str, ...]
) -> None:
    item = alert(**fields)
    result = run(item)
    assert result.records("silver.ueba_risk_alerts") == []
    assert result.rejected == {item.id: reason}
    assert result.skipped[0].fields == rejected


def test_a_record_the_contract_refuses_is_rejected() -> None:
    """Markup in a name is not Exabeam's to put on KNOTS' pages: the Silver contract refuses
    it, and the record is rejected as such, never stored."""
    item = alert(alertName="<b>Multiple Anomalies</b>")
    result = run(item)
    assert result.rejected == {item.id: "contract"}
    assert result.skipped[0].fields == ("alertName",)


def test_an_item_without_a_record_or_of_another_request_yields_nothing() -> None:
    other = sealed_item({"x": 1}, request="health", record={"x": 1}, source=SOURCE)
    bare = sealed_item({"x": 1}, request="search_alerts", record=None, source=SOURCE)
    result = run(other, bare)
    assert result.records("silver.ueba_risk_alerts") == []
    assert set(result.rejected) <= {other.id, bare.id}


def test_a_payload_that_is_not_an_object_is_a_normaliser_error() -> None:
    record: JsonObject = {
        "id": "x-1",
        "kind": "exabeam.alert",
        "occurredAt": "2026-10-28T08:12:00Z",
        "entityIds": [],
    }
    item = sealed_item({"alertId": "x-1"}, request="search_alerts", record=record, source=SOURCE)
    assert run(item).rejected == {item.id: "normaliser_error"}
