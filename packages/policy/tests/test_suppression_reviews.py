"""FT-030 step 2b: an existing suppression against the guardrails in force, the review
triggers, and the RBAC rows of ``suppression.*`` (ADR 0025 S1, S4, S5, Q2)."""

from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import (
    SuppressionDetectionKey,
    SuppressionOutcome,
    SuppressionRefusalReason,
    SuppressionScope,
)
from vibesoar_policy import Action, Resource, ResourceKind, can
from vibesoar_policy.config.detection.compiler import (
    baseline_documents,
    compile_baseline,
    compile_detection,
)
from vibesoar_policy.model import Actor
from vibesoar_policy.suppressions import is_true_positive, outside_guardrails, volume_review_due

R = SuppressionRefusalReason
NOW = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
SCOPE = SuppressionScope(
    source_id="fortianalyzer",
    kinds=[SignalKind.ALERT],
    severities=[SignalSeverity.MEDIUM],
    detection=SuppressionDetectionKey(category="network-anomaly", title_prefix="tcp_port_scan"),
    entities=["ip:198.51.100.110", "device:prt-zh-01"],
)
L1 = frozenset({Role.ANALYST_L1})
GUARDRAILS = compile_baseline().guardrails


def test_the_printer_suppression_fits_version_1() -> None:
    found = outside_guardrails(
        SCOPE, SuppressionOutcome.SUPPRESS, L1, NOW, NOW + timedelta(days=7), GUARDRAILS
    )
    assert found == ()


def test_a_shorter_maximum_for_l1_puts_it_outside() -> None:
    later = compile_detection(
        {
            **baseline_documents(),
            "guardrails": baseline_documents()["guardrails"]
            .decode()
            .replace(
                "analyst_l1: { width: entities, maxEntities: 5, maxDays: 7 }",
                "analyst_l1: { width: entities, maxEntities: 5, maxDays: 3 }",
            )
            .encode(),
        }
    ).guardrails
    found = outside_guardrails(
        SCOPE, SuppressionOutcome.SUPPRESS, L1, NOW, NOW + timedelta(days=7), later
    )
    assert found == (R.SCOPE_TOO_WIDE_FOR_ROLE,)


def test_a_severity_the_guardrails_dropped_puts_it_outside() -> None:
    later = compile_detection(
        {
            **baseline_documents(),
            "guardrails": baseline_documents()["guardrails"]
            .decode()
            .replace("severities: [informational, low, medium]", "severities: [informational, low]")
            .replace("suppress: [informational, low, medium]", "suppress: [informational, low]")
            .replace("downgrade: [medium]", "downgrade: []")
            .encode(),
        }
    ).guardrails
    found = outside_guardrails(
        SCOPE, SuppressionOutcome.SUPPRESS, L1, NOW, NOW + timedelta(days=7), later
    )
    assert R.SEVERITY_NOT_ALLOWED in found


def test_without_guardrails_nothing_fits() -> None:
    found = outside_guardrails(
        SCOPE, SuppressionOutcome.SUPPRESS, L1, NOW, NOW + timedelta(days=7), None
    )
    assert found == (R.GUARDRAILS_UNAVAILABLE,)


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        (SignalSeverity.CRITICAL, True),
        (SignalSeverity.HIGH, True),
        (SignalSeverity.MEDIUM, False),
        (SignalSeverity.INFORMATIONAL, False),
    ],
)
def test_a_true_positive_is_high_or_critical(severity: SignalSeverity, expected: bool) -> None:
    assert is_true_positive(severity) is expected


def test_more_matches_a_day_than_the_limit_is_a_review() -> None:
    limit = GUARDRAILS.volume_review_per_day
    assert not volume_review_due(limit, GUARDRAILS)
    assert volume_review_due(limit + 1, GUARDRAILS)
    assert not volume_review_due(10**9, None)


GROUP = "soc-l1"
TICKET = Resource(
    kind=ResourceKind.TICKET,
    id="SEC-PRB-48990",
    assignment_group_id=GROUP,
    classification=Classification.CONFIDENTIAL,
)


def person(role: Role, group: str = GROUP) -> Actor:
    return Actor(
        user_id="someone",
        roles=frozenset({role}),
        group_ids=frozenset({group}),
        max_classification=Classification.CID,
    )


@pytest.mark.parametrize(
    ("role", "allowed"),
    [
        (Role.ANALYST_L1, False),
        (Role.ANALYST_L2, True),
        (Role.INCIDENT_RESPONDER, False),
        (Role.SOC_LEAD, True),
        (Role.APPROVER, False),
        (Role.AUDITOR, False),
        (Role.PLATFORM_ADMIN, False),
    ],
)
def test_suppression_approve_is_for_l2_analysts_and_soc_leads_only(
    role: Role, allowed: bool
) -> None:
    assert bool(can(person(role), Action.SUPPRESSION_APPROVE, TICKET)) is allowed


@pytest.mark.parametrize(
    "role", [Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD]
)
def test_every_soc_role_creates_on_its_own_team_only(role: Role) -> None:
    assert can(person(role), Action.SUPPRESSION_CREATE, TICKET)
    assert not can(person(role, group="network-security"), Action.SUPPRESSION_CREATE, TICKET)


@pytest.mark.parametrize("role", [Role.AUDITOR, Role.PLATFORM_ADMIN, Role.APPROVER])
def test_who_never_creates(role: Role) -> None:
    assert not can(person(role), Action.SUPPRESSION_CREATE, TICKET)


def test_the_review_and_the_evidence() -> None:
    assert can(person(Role.SOC_LEAD, group="elsewhere"), Action.SUPPRESSION_REVIEW, TICKET)
    assert not can(person(Role.ANALYST_L2), Action.SUPPRESSION_REVIEW, TICKET)
    assert can(person(Role.AUDITOR, group="elsewhere"), Action.SUPPRESSION_EVIDENCE_READ, TICKET)
    assert not can(person(Role.ANALYST_L1), Action.SUPPRESSION_EVIDENCE_READ, TICKET)
    assert not can(person(Role.PLATFORM_ADMIN), Action.SUPPRESSION_READ, TICKET)
