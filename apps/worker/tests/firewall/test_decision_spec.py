"""SM-011: the decision specs of KNOTS Simple Firewall Rule Management and the pure parts
of the projection."""

import uuid
from datetime import UTC, datetime

import pytest

from vibesoar_contracts.decisions import (
    AssessmentRecord,
    Decision,
    DecisionInput,
    DecisionStatus,
    FallbackReason,
    Finding,
    Verdict,
)
from vibesoar_contracts.enums import Capability, RiskClass
from vibesoar_contracts.firewall import FindingSeverity, RiskFindingKind
from vibesoar_contracts.flows import DecisionPoint, FlowStage
from vibesoar_worker.firewall import decision_spec
from vibesoar_worker.firewall_decisions import projection
from vibesoar_worker.flows import decisions

AT = datetime(2026, 10, 31, 9, tzinfo=UTC)


def item(point: DecisionPoint, subject: str, **context: object) -> DecisionInput:
    return DecisionInput.model_validate(
        {
            "id": str(uuid.uuid4()),
            "point": point.value,
            "subject": subject,
            "context": context,
            "requestedAt": AT.isoformat(),
        }
    )


def test_both_points_are_registered_with_their_catalogs() -> None:
    """The change risk fails closed: no Python default decides a change."""
    risk = decisions.spec_for(DecisionPoint.FIREWALL_CHANGE_RISK)
    assert risk.default is None
    assert risk.finding_kinds == decision_spec.CHANGE_FINDINGS
    assert "firewall.change.widens" in risk.message_keys
    assert len(decisions.synthetic_items(DecisionPoint.FIREWALL_CHANGE_RISK)) == 2
    recert = decisions.spec_for(DecisionPoint.FIREWALL_RECERTIFICATION)
    assert recert.default is decision_spec.recertification_default
    assert recert.message_keys == {f"firewall.recert.{k}" for k in decision_spec.RECERT_FINDINGS}


def test_a_change_without_a_flow_is_unknown_and_high() -> None:
    change = item(DecisionPoint.FIREWALL_CHANGE_RISK, "ticket:FW-CHG-90001")
    record = decisions.fallback_record(change, FallbackReason.NO_FLOW)
    assert isinstance(record, AssessmentRecord)
    assert (record.verdict, record.risk_class) == (Verdict.UNKNOWN, RiskClass.HIGH)


@pytest.mark.parametrize(
    ("context", "verdict", "kinds", "risk"),
    [
        ({"orphaned": True}, Verdict.SELECTED, ["orphaned"], RiskClass.MEDIUM),
        (
            {"orphaned": False, "nextReviewAt": "2026-10-30T00:00:00+00:00"},
            Verdict.SELECTED,
            ["review_due"],
            RiskClass.LOW,
        ),
        (
            {"orphaned": False, "nextReviewAt": "2027-10-30T00:00:00+00:00"},
            Verdict.NOT_SELECTED,
            [],
            RiskClass.LOW,
        ),
        pytest.param(
            {"nextReviewAt": "2026-10-30"},
            Verdict.NOT_SELECTED,
            [],
            RiskClass.LOW,
            id="review_date_without_a_time_zone",
        ),
        ({"nextReviewAt": "soon"}, Verdict.NOT_SELECTED, [], RiskClass.LOW),
        ({"nextReviewAt": 7}, Verdict.NOT_SELECTED, [], RiskClass.LOW),
    ],
)
def test_the_knots_default_selects_like_today(
    context: dict[str, object], verdict: Verdict, kinds: list[str], risk: RiskClass
) -> None:
    rule = item(DecisionPoint.FIREWALL_RECERTIFICATION, "firewall_rule:fw-zh-01-12", **context)
    record = decisions.fallback_record(rule, FallbackReason.NO_FLOW)
    assert isinstance(record, AssessmentRecord)
    assert (record.verdict, [f.kind for f in record.findings], record.risk_class) == (
        verdict,
        kinds,
        risk,
    )


def finding(kind: str, severity: RiskClass, **fields: str | int) -> Finding:
    return Finding(
        kind=kind,
        severity=severity,
        message_key=f"firewall.change.{kind}",
        fields=dict(fields),
    )


def test_findings_map_to_the_contract_risk_findings_they_can_name() -> None:
    mapped = projection.risk_findings(
        [
            finding("conflict", RiskClass.HIGH, ruleId="firewall_rule:fw-zh-01-90", policyId=90),
            finding("shadows", RiskClass.MEDIUM, ruleId="not a rule id", policyId=91),
            finding("overlap", RiskClass.LOW),
            finding("usage_unknown", RiskClass.CRITICAL),
            finding("widens", RiskClass.HIGH, dimension="sources"),
            Finding(kind="unused", severity=RiskClass.LOW, message_key="firewall.recert.unused"),
        ]
    )
    assert [(f.kind, f.severity, f.rule_id) for f in mapped] == [
        (RiskFindingKind.CONFLICT, FindingSeverity.HIGH, "firewall_rule:fw-zh-01-90"),
        (RiskFindingKind.SHADOWS, FindingSeverity.WARNING, None),
        (RiskFindingKind.OVERLAP, FindingSeverity.INFO, None),
        (RiskFindingKind.USAGE_UNKNOWN, FindingSeverity.HIGH, None),
    ]
    assert mapped[0].message == "Rule #90 overlaps and decides ?."
    assert mapped[2].message == "Rule #? matches part of the same traffic."


def decision(status: DecisionStatus, record: AssessmentRecord | None) -> Decision:
    return Decision.model_validate(
        {
            "id": str(uuid.uuid4()),
            "point": "firewall_change_risk",
            "capability": Capability.FIREWALL_POLICY.value,
            "stage": FlowStage.ASSESS.value,
            "subject": "ticket:FW-CHG-90001",
            "status": status.value,
            "requestedAt": AT.isoformat(),
            "decidedAt": AT.isoformat(),
            "fallbackReason": "run_failed",
            "assessment": record.model_dump(mode="json", by_alias=True) if record else None,
        }
    )


def test_a_failed_decision_counts_as_high_with_its_reason() -> None:
    failed = decision(DecisionStatus.FAILED, None)
    risk = projection.risk_of(failed, {"broken": True}, AT)
    assert (risk.risk_class, risk.findings, risk.usage.complete) == (RiskClass.HIGH, [], False)
    assert projection.producer(failed) == "the KNOTS default, fail closed (run failed)"
    assert projection._note_object(failed).startswith("the change risk as high: not assessed")
