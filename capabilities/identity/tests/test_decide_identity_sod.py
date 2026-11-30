"""KNOTS Simple Identity Governance, segregation of duties: synthetic requests only."""

from collections.abc import Mapping
from pathlib import Path

from knots import JsonObject
from knots.testing import Flow, decision_item

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "decide-identity-sod.ipynb")
POINT = "identity_sod"


def request(entitlement: str, risk: str, holdings: list[object], number: int = 1) -> JsonObject:
    return decision_item(
        f"ticket:ACC-REQ-{900000 + number}",
        {
            "entitlementId": entitlement,
            "entitlementKind": "application_role",
            "riskClass": risk,
            "holdings": holdings,
            "catalogConflicts": [],
        },
        point=POINT,
        number=number,
    )


def assessed(item: JsonObject) -> JsonObject:
    found = FLOW.run([item]).decision_for(str(item["subject"]))
    assert found is not None
    return found


def kinds(record: Mapping[str, object]) -> list[str]:
    findings = record["findings"]
    assert isinstance(findings, list)
    return [str(f["kind"]) for f in findings if isinstance(f, dict)]


def test_release_while_holding_entry_is_rejected_with_the_conflict() -> None:
    record = assessed(
        request(
            "payments-release",
            "high",
            [
                {"entitlementId": "payments-viewer", "heldSince": "2025-01-01T08:00:00Z"},
                {"entitlementId": "payments-entry", "heldSince": "2025-02-01T08:00:00Z"},
            ],
        )
    )
    assert (record["verdict"], record["riskClass"]) == ("reject", "high")
    assert kinds(record) == ["sod_conflict", "privileged_entitlement"]
    findings = record["findings"]
    assert isinstance(findings, list)
    assert findings[0] == {
        "kind": "sod_conflict",
        "severity": "high",
        "messageKey": "identity.sod.conflict_held",
        "fields": {
            "entitlementId": "payments-release",
            "conflictsWith": "payments-entry",
            "heldSince": "2025-02-01T08:00:00Z",
        },
    }


def test_a_conflict_with_a_pending_request_needs_review() -> None:
    record = assessed(
        request(
            "payments-entry", "high", [{"entitlementId": "payments-release", "heldSince": None}]
        )
    )
    assert (record["verdict"], record["riskClass"]) == ("review", "high")
    findings = record["findings"]
    assert isinstance(findings, list)
    first = findings[0]
    assert isinstance(first, dict)
    assert first["messageKey"] == "identity.sod.conflict_requested"


def test_a_clean_request_is_acceptable_at_its_own_risk() -> None:
    record = assessed(
        request(
            "payments-viewer",
            "low",
            [{"entitlementId": "gg-zh-finance", "heldSince": "2024-06-03T08:00:00Z"}, "broken"],
        )
    )
    assert (record["verdict"], record["riskClass"], record["findings"]) == (
        "acceptable",
        "low",
        [],
    )


def test_a_privileged_entitlement_without_conflict_is_reviewed() -> None:
    record = assessed(request("payments-release", "high", [{"heldSince": None}]))
    assert (record["verdict"], kinds(record)) == ("review", ["privileged_entitlement"])


def test_unreadable_input_fails_closed() -> None:
    items = [
        request("payments-release", "unheard-of", []),
        {**request("payments-release", "high", [], number=2), "context": "not an object"},
    ]
    result = FLOW.run(items)
    assert [(a["verdict"], a["riskClass"]) for a in result.assessments] == [
        ("unknown", "high"),
        ("unknown", "high"),
    ]
    assert kinds(result.assessments[0]) == ["input_missing"]


def test_the_matrix_is_a_parameter() -> None:
    item = request(
        "gg-zh-finance", "medium", [{"entitlementId": "payments-entry", "heldSince": None}]
    )
    assert assessed(item)["verdict"] == "acceptable"
    changed = FLOW.run(
        [item], parameters={"sod_matrix": [["gg-zh-finance", "payments-entry"]]}
    ).decision_for(str(item["subject"]))
    assert changed is not None
    assert (changed["verdict"], kinds(changed)) == ("review", ["sod_conflict"])
