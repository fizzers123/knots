"""The impact report of a ``compliance`` version, and the gate: a deadline change needs the
owner approval, in either direction (FT-050)."""

from dataclasses import replace
from datetime import UTC, datetime

import pytest
from compliance_helpers import FINMA_INITIAL, compiled_with

from vibesoar_compliance.config import impact
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.config.compiler import compile_baseline
from vibesoar_compliance.config.spec import ComplianceSpec
from vibesoar_contracts.config import (
    ConfigDomainId,
    ConfigGateCheckName,
    ConfigGateRefusal,
    ConfigVersionStatus,
    ImpactArea,
    ImpactDirection,
)
from vibesoar_contracts.enums import Role
from vibesoar_policy.config.domains import diff_report, spec_for, specs
from vibesoar_policy.config.gate import (
    ConfigVersionFacts,
    ImpactFacts,
    OwnerApprovalFacts,
    PromoteConfirmation,
    SuiteRunFacts,
    config_promotion_allowed,
    owner_approval_needed,
)
from vibesoar_policy.model import Actor

NOW = datetime(2026, 11, 13, 9, 0, tzinfo=UTC)
D = ImpactDirection
ADMIN2 = Actor(user_id="admin2", roles=frozenset({Role.PLATFORM_ADMIN}))


def _finma_initial(hours: int) -> CompiledCompliance:
    return compiled_with(
        "regime-finma", FINMA_INITIAL, f"- {{ anchor: discovered, amount: {hours}, unit: hours }}"
    )


def _lines(after: CompiledCompliance) -> list[tuple[str, str | None, str | None, D]]:
    return [
        (line.path, line.before, line.after, line.direction)
        for line in impact.structural_diff(compile_baseline(), after)
    ]


def test_the_domain_is_registered() -> None:
    spec = spec_for(ConfigDomainId.COMPLIANCE)
    assert isinstance(spec, ComplianceSpec)
    assert [s.domain for s in specs()] == list(ConfigDomainId)
    assert not spec.people_impact
    assert spec.shadow is not None
    assert spec.owner_approves_every_change is not None


def test_version_1_against_itself_changes_nothing() -> None:
    assert impact.structural_diff(compile_baseline(), compile_baseline()) == []


def test_a_longer_deadline_is_wider_and_a_shorter_one_narrower() -> None:
    assert _lines(_finma_initial(48)) == [
        (
            "regime-finma.regime.deadlines.initial",
            "discovered 24 hours",
            "discovered 48 hours",
            D.WIDER,
        )
    ]
    assert _lines(_finma_initial(12)) == [
        (
            "regime-finma.regime.deadlines.initial",
            "discovered 24 hours",
            "discovered 12 hours",
            D.NARROWER,
        )
    ]


def test_days_against_hours_are_compared_by_wall_clock_bounds() -> None:
    one_day = compiled_with(
        "regime-finma", FINMA_INITIAL, "- { anchor: discovered, amount: 1, unit: days }"
    )
    (line,) = _lines(one_day)
    assert line[3] is D.BOTH, "a day is 23 to 25 hours: neither earlier nor later"


def test_dropping_the_weekend_extension_is_narrower() -> None:
    changed = compiled_with(
        "regime-dora", "extendOverWeekends: true", "extendOverWeekends: false", count=1
    )
    assert _lines(changed) == [
        (
            "regime-dora.regime.deadlines.intermediate",
            "previous_submission initial 72 hours, next business day",
            "previous_submission initial 72 hours",
            D.NARROWER,
        )
    ]


def test_a_removed_regime_and_control_are_wider() -> None:
    base = compile_baseline()
    without = CompiledCompliance(
        regimes={k: v for k, v in base.regimes.items() if k != "ch-isg"},
        frameworks=base.frameworks,
    )
    assert _lines(without) == [("regime-ch-isg", "present", None, D.WIDER)]
    out = compiled_with("framework-nis2-art21", "capabilities: [identity]\n", "outOfScope: true\n")
    assert [(p, d) for p, _, _, d in _lines(out)] == [
        ("framework-nis2-art21.framework.controls.nis2-21-2-j.capabilities", D.WIDER),
        ("framework-nis2-art21.framework.controls.nis2-21-2-j.outOfScope", D.WIDER),
    ]


def test_texts_calendar_and_sign_off_are_listed_without_their_values() -> None:
    changed = compiled_with("regime-finma", "validated: false", "validated: true")
    assert _lines(changed) == [("regime-finma.validated", "false", "true", D.BOTH)]
    renamed = compiled_with("regime-finma", 'name: "Initial report"', 'name: "First report"')
    ((path, before, after, direction),) = _lines(renamed)
    assert (path, direction) == ("regime-finma.texts", D.BOTH)
    assert before is not None
    assert before.startswith("sha256:")
    assert after is not None
    assert "First" not in after
    holiday = compiled_with("regime-dora", "2027-01-01]", "2027-01-01, 2027-01-02]")
    ((path, _, after, direction),) = _lines(holiday)
    assert (path, direction) == ("regime-dora.calendar", D.BOTH)
    assert after is not None
    assert "4 holidays" in after


def test_every_line_is_a_valid_diff_line_of_its_area() -> None:
    report = diff_report(
        spec_for(ConfigDomainId.COMPLIANCE),
        impact_id="00000000-0000-4000-8000-000000000001",
        version=2,
        against_version=1,
        before=compile_baseline(),
        after=_finma_initial(48),
        now=NOW,
    )
    assert [d.area for d in report.diff] == [ImpactArea.REPORTING_DEADLINE]
    assert report.wider
    assert not report.people


def _facts(after: CompiledCompliance) -> ConfigVersionFacts:
    spec = spec_for(ConfigDomainId.COMPLIANCE)
    report = diff_report(
        spec,
        impact_id="00000000-0000-4000-8000-000000000002",
        version=2,
        against_version=1,
        before=compile_baseline(),
        after=after,
        now=NOW,
    )
    digest = after.sha256()
    return ConfigVersionFacts(
        domain=ConfigDomainId.COMPLIANCE,
        version=2,
        commit_sha="c" * 40,
        compiled_sha256=digest,
        status=ConfigVersionStatus.IN_TEST,
        author_id="admin1",
        deployed_by="admin1",
        prod_version=1,
        suite_run=SuiteRunFacts(compiled_sha256=digest, guardrails_passed=True),
        impact=ImpactFacts(
            sha256=report.report_sha256,
            against_version=1,
            directory_synced_at=report.directory_synced_at,
            wider=report.wider,
            narrower=report.narrower,
        ),
        justification="FINMA initial report: the bank's reading after legal review.",
        shadow_not_applicable=spec.shadow.reason if spec.shadow else None,
        owner_approves_every_change=spec.owner_approves_every_change,
    )


def _promote(facts: ConfigVersionFacts) -> PromoteConfirmation:
    assert facts.impact is not None
    return PromoteConfirmation(
        commit_sha=facts.commit_sha,
        compiled_sha256=facts.compiled_sha256,
        impact_sha256=facts.impact.sha256,
        reviewed_shadow_evaluation_ids=frozenset(),
        justification="Promoted after review of the impact report by the second admin.",
    )


@pytest.mark.parametrize("hours", [48, 12], ids=["longer", "shorter"])
def test_a_deadline_change_needs_the_owner_approval(hours: int) -> None:
    facts = _facts(_finma_initial(hours))
    assert owner_approval_needed(facts)
    gate = config_promotion_allowed(ADMIN2, facts, _promote(facts))
    assert not gate.allowed
    assert gate.refusal is ConfigGateRefusal.OWNER_APPROVAL_MISSING
    checks = {c.name: c for c in gate.checks}
    assert checks[ConfigGateCheckName.SHADOW].waived, "a compliance version decides no access"


def test_with_the_owner_approval_the_deadline_change_is_promoted() -> None:
    facts = _facts(_finma_initial(12))
    assert facts.impact is not None
    approval = OwnerApprovalFacts(
        approval_id="00000000-0000-4000-8000-000000000003",
        approver_id="sbrunner",
        approver_roles=frozenset({Role.APPROVER}),
        approver_in_owner_group=True,
        compiled_sha256=facts.compiled_sha256,
        impact_sha256=facts.impact.sha256,
    )
    approved = replace(facts, owner_approvals=(approval,))
    gate = config_promotion_allowed(ADMIN2, approved, _promote(approved))
    assert gate.allowed, gate.checks


def test_without_the_domain_rule_a_shorter_deadline_would_pass_alone() -> None:
    """The control: the rule is the domain's, not the gate's default."""
    facts = _facts(_finma_initial(12))
    plain = replace(facts, owner_approves_every_change=None)
    assert not owner_approval_needed(plain)
