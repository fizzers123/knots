"""KNOTS Simple Firewall Rule Management, recertification selection: synthetic rules only."""

from collections.abc import Mapping
from pathlib import Path

from knots.testing import Flow, decision_item

FLOW = Flow.load(Path(__file__).resolve().parents[1] / "decide-firewall-recertification.ipynb")
POINT = "firewall_recertification"
SUBJECT = "firewall_rule:fw-test-01-88"

OFFICE = {"name": "Office-Clients-Net", "network": "192.0.2.0/24"}
SERVER = {"name": "FS-ZH01", "network": "198.51.100.20/32"}
ANY = {"name": "all", "network": "0.0.0.0/0"}
ANY_V6 = {"name": "all6", "network": "::/0"}

type Json = dict[str, object]
type Result = Mapping[str, object]


def policy(**changes: object) -> Json:
    base: Json = {
        "policyId": 88,
        "name": "Office-Clients-to-Srv-Finance-SMB",
        "sourceZoneId": "zone:office-clients",
        "destinationZoneId": "zone:srv-finance",
        "sourceAddresses": [OFFICE],
        "destinationAddresses": [SERVER],
        "services": ["SMB"],
        "ports": [445],
        "action": "accept",
        "enabled": True,
    }
    return {**base, **changes}


def context(**changes: object) -> Json:
    """A used rule with a request ticket and an active owner, review next year."""
    return {
        "ruleId": SUBJECT,
        "policy": policy(),
        "orphaned": False,
        "businessOwnerId": "rhuber",
        "ownerActive": True,
        "hits90d": 18_233,
        "lastHitAt": "2026-10-27T07:31:30+00:00",
        "nextReviewAt": "2027-03-14T09:12:00+00:00",
        "assessedAt": "2026-10-31T09:00:00+00:00",
        **changes,
    }


def select(ctx: Json, **parameters: object) -> Result:
    item = decision_item(SUBJECT, ctx, point=POINT)
    found = FLOW.run([item], parameters=parameters or None).decision_for(SUBJECT)
    assert found is not None
    return found


def kinds(assessment: Result) -> list[str]:
    findings = assessment["findings"]
    assert isinstance(findings, list)
    return [str(f["kind"]) for f in findings if isinstance(f, dict)]


def test_a_used_owned_rule_is_not_selected() -> None:
    found = select(context())
    assert (found["verdict"], found["riskClass"]) == ("not_selected", "low")
    assert kinds(found) == []


def test_an_orphaned_rule_is_selected() -> None:
    found = select(context(orphaned=True, businessOwnerId=None, ownerActive=None))
    assert (found["verdict"], found["riskClass"]) == ("selected", "medium")
    assert kinds(found) == ["orphaned"]


def test_a_rule_unused_for_90_days_is_selected() -> None:
    for unused in (
        context(hits90d=0, lastHitAt="2026-07-01T00:00:00+00:00"),
        context(hits90d=None, lastHitAt=None),
    ):
        found = select(unused)
        assert (found["verdict"], kinds(found)) == ("selected", ["unused"])
    found = select(context(hits90d=0, lastHitAt="2026-10-01T00:00:00+00:00"))
    assert found["verdict"] == "not_selected"


def test_an_any_any_rule_is_selected_and_high() -> None:
    found = select(context(policy=policy(sourceAddresses=[ANY], destinationAddresses=[ANY_V6])))
    assert (found["verdict"], found["riskClass"], kinds(found)) == ("selected", "high", ["any_any"])
    disabled = policy(sourceAddresses=[ANY], destinationAddresses=[ANY], enabled=False)
    assert select(context(policy=disabled))["verdict"] == "not_selected"


def test_a_rule_whose_owner_left_is_selected() -> None:
    found = select(context(ownerActive=False))
    assert (found["verdict"], kinds(found)) == ("selected", ["owner_left"])
    findings = found["findings"]
    assert isinstance(findings, list)
    assert findings[0]["fields"] == {"ownerId": "rhuber"}


def test_a_due_review_is_a_reason_too() -> None:
    found = select(context(nextReviewAt="2026-10-30T00:00:00+00:00"))
    assert (found["verdict"], found["riskClass"], kinds(found)) == (
        "selected",
        "low",
        ["review_due"],
    )


def test_a_context_knots_could_not_fill_fails_closed() -> None:
    for broken in (
        context(policy=None),
        context(policy=policy(sourceAddresses="all")),
        context(policy=policy(destinationAddresses=[{"name": "x"}])),
        context(policy=policy(sourceAddresses=[{"network": "not-an-ip"}])),
        context(assessedAt=None),
        context(assessedAt="yesterday"),
        context(assessedAt="2026-10-31T09:00:00"),
    ):
        found = select(broken)
        assert (found["verdict"], found["riskClass"], kinds(found)) == (
            "unknown",
            "high",
            ["input_incomplete"],
        )
    result = FLOW.run([{**decision_item(SUBJECT, point=POINT), "context": "not an object"}])
    assert kinds(result.assessments[0]) == ["input_incomplete"]


def test_the_reasons_and_periods_are_parameters() -> None:
    orphan = context(orphaned=True)
    assert select(orphan, select_orphaned=False)["verdict"] == "not_selected"
    idle = context(hits90d=0, lastHitAt="2026-10-01T00:00:00+00:00")
    assert kinds(select(idle, unused_days=30)) == ["unused"]
    assert select(idle, unused_days=30, select_unused=False)["verdict"] == "not_selected"
    any_smb = policy(sourceAddresses=[ANY], destinationAddresses=[ANY])
    assert select(context(policy=any_smb), any_any_needs_all_services=True)["verdict"] == (
        "not_selected"
    )
    every_port = policy(sourceAddresses=[ANY], destinationAddresses=[ANY], ports=None)
    found = select(context(policy=every_port), any_any_needs_all_services=True)
    assert kinds(found) == ["any_any"]
    assert select(context(ownerActive=False), select_owner_left=False)["verdict"] == (
        "not_selected"
    )
    due = context(nextReviewAt="2026-10-30T00:00:00+00:00")
    assert select(due, select_review_due=False)["verdict"] == "not_selected"
    assert select(orphan, severity={"orphaned": "critical"})["riskClass"] == "critical"
