"""FT-030: the ``detection`` domain (ADR 0025). Version 1 is KN-013's standing table byte for
byte plus the demo guardrails; each document guardrail (DET1 to DET4) refuses with its
reason code; a version that lets more be hidden is ``wider`` and needs the owner approval.
"""

import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vibesoar_contracts.config import (
    ConfigDomainId,
    ConfigGateRefusal,
    ConfigVersionStatus,
    ImpactArea,
    ImpactDirection,
    ShadowEvaluationStatus,
)
from vibesoar_contracts.enums import Role
from vibesoar_policy.config.detection import impact
from vibesoar_policy.config.detection.active import (
    active_detection,
    guardrails_in_force,
    standing_in_force,
    use_detection,
)
from vibesoar_policy.config.detection.compiled import CompiledDetection, canonical
from vibesoar_policy.config.detection.compiler import (
    baseline_documents,
    compile_baseline,
    compile_detection,
    load_compiled,
)
from vibesoar_policy.config.detection.spec import DetectionSpec
from vibesoar_policy.config.domains import diff_report, spec_for, specs
from vibesoar_policy.config.gate import (
    ConfigVersionFacts,
    ImpactFacts,
    OwnerApprovalFacts,
    PromoteConfirmation,
    ShadowFacts,
    SuiteRunFacts,
    config_promotion_allowed,
    owner_approval_needed,
    owner_roles,
)
from vibesoar_policy.config.refusals import ConfigRefusedError, DomainGuardrail, RefusalReason
from vibesoar_policy.model import Actor

ROOT = Path(__file__).resolve().parents[3]
GOLDEN = Path(__file__).parent / "golden" / "detection-2026-11.json"
KN013 = Path(__file__).parent / "golden" / "detection-kn013-standing.json"
CONTENT = ROOT / "config" / "detection"
R = RefusalReason
G = DomainGuardrail
NOW = datetime(2026, 11, 13, 9, 0, tzinfo=UTC)


def _documents(**replace: tuple[str, str]) -> dict[str, bytes]:
    """The baseline documents with ``old`` replaced by ``new`` in the named document."""
    files = baseline_documents()
    for name, (old, new) in replace.items():
        text = files[name].decode()
        assert old in text, old
        files[name] = text.replace(old, new, 1).encode()
    return files


def _refusals(**replace: tuple[str, str]) -> set[tuple[str, RefusalReason, str | None]]:
    with pytest.raises(ConfigRefusedError) as error:
        compile_detection(_documents(**replace))
    return {(r.path, r.reason, r.guardrail_id) for r in error.value.refusals}


def golden(path: Path) -> str:
    """A golden file in its canonical form: the repository's formatter (prettier) lays the
    stored file out, so the canonical JSON of its value is what compares byte for byte."""
    return canonical(json.loads(path.read_text(encoding="utf-8")))


def test_the_baseline_is_the_golden_snapshot_byte_for_byte() -> None:
    assert compile_baseline().to_json() == golden(GOLDEN)


def test_the_standing_rules_are_kn013s_table_byte_for_byte() -> None:
    """ADR 0025 S7, part 1: ``detection-kn013-standing.json`` was written from KN-013's own
    ``default_suppressions()`` before ``suppressions.yaml`` left the worker."""
    assert compile_baseline().standing_json() == golden(KN013)
    assert len(compile_baseline().standing.rules) == 7


def test_the_golden_snapshot_loads_back_and_hashes_the_same() -> None:
    loaded = load_compiled(golden(GOLDEN))
    assert loaded == compile_baseline()
    assert loaded.sha256() == compile_baseline().sha256()


def test_the_demo_content_is_the_shipped_baseline_byte_for_byte() -> None:
    for name, data in baseline_documents().items():
        assert (CONTENT / f"{name}.yaml").read_bytes() == data, name


def test_the_demo_suite_passes_on_the_baseline() -> None:
    spec = spec_for(ConfigDomainId.DETECTION)
    files = {p.stem: p.read_bytes() for p in (CONTENT / "tests").glob("*.yaml")}
    result = spec.run_suites(compile_baseline(), spec.load_suites(files))
    assert result.passed, result.failures
    assert result.cases_total >= 20


def test_the_registry_has_the_detection_spec() -> None:
    """FT-030 step 2b: the shadow evaluation is real (the worker's replay of the stored
    signals), so the gate needs it; the loaders of requests record nothing for it."""
    assert [s.domain for s in specs()] == list(ConfigDomainId)
    spec = spec_for(ConfigDomainId.DETECTION)
    assert isinstance(spec, DetectionSpec)
    assert spec.people_impact is False
    assert spec.shadow is None
    assert spec.shadow_in_requests is False
    assert spec.guardrails(spec.baseline()).passed


def test_the_q2_decision_is_the_peer_list_of_version_1() -> None:
    assert compile_baseline().guardrails.peer_roles == (Role.ANALYST_L2, Role.SOC_LEAD)


def test_an_unknown_key_is_refused() -> None:
    found = _refusals(guardrails=("  review:\n", "  regex: '.*'\n  review:\n"))
    assert ("guardrails.suppressions.regex", R.UNKNOWN_KEY, "G1") in found


def test_an_anchor_is_refused() -> None:
    found = _refusals(standing=("  - id: eicar-test-file", "  - &a id: eicar-test-file"))
    assert any(reason is R.YAML_ANCHOR for _, reason, _ in found)


def test_a_missing_document_is_refused() -> None:
    files = baseline_documents()
    del files["standing"]
    with pytest.raises(ConfigRefusedError) as error:
        compile_detection(files)
    assert [r.reason for r in error.value.refusals] == [R.MISSING_DOCUMENT]


@pytest.mark.parametrize(
    ("old", "new", "path"),
    [
        ("maxDays: 30\n", "maxDays: 91\n", "guardrails.suppressions.expiry.maxDays"),
        ("maxRenewals: 2", "maxRenewals: 3", "guardrails.suppressions.expiry.renewal.maxRenewals"),
        ("maxActive: 200", "maxActive: 1001", "guardrails.suppressions.limits.maxActive"),
        (
            "maxActivePerSource: 25",
            "maxActivePerSource: 101",
            "guardrails.suppressions.limits.maxActivePerSource",
        ),
        (
            "volumeReviewPerDay: 5000",
            "volumeReviewPerDay: 50001",
            "guardrails.suppressions.limits.volumeReviewPerDay",
        ),
        (
            "analyst_l1: { width: entities, maxEntities: 5, maxDays: 7 }",
            "analyst_l1: { width: entities, maxEntities: 5, maxDays: 31 }",
            "guardrails.suppressions.widths.analyst_l1.maxDays",
        ),
    ],
)
def test_det1_a_value_above_its_ceiling_is_refused(old: str, new: str, path: str) -> None:
    """DET1 holds the ceilings of SG13."""
    assert (path, R.ABOVE_CEILING, "DET1") in _refusals(guardrails=(old, new))


def test_det1_a_lookback_below_seven_days_is_refused() -> None:
    found = _refusals(guardrails=("lookbackDays: 30", "lookbackDays: 6"))
    assert ("guardrails.suppressions.review.lookbackDays", R.BELOW_FLOOR, "DET1") in found


def test_det2_a_width_for_an_auditor_is_refused() -> None:
    found = _refusals(
        guardrails=(
            "  approvals:\n",
            "    auditor: { width: entities, maxEntities: 1, maxDays: 1 }\n  approvals:\n",
        )
    )
    assert (
        "guardrails.suppressions.widths.auditor",
        R.WIDTH_FOR_NON_BUSINESS_ROLE,
        "DET2",
    ) in found


def test_det2_an_incident_responder_never_fills_the_peer_step() -> None:
    """Q2: "a SOC L2 analyst and a SOC lead is enough"."""
    found = _refusals(
        guardrails=(
            "peer: [analyst_l2, soc_lead]",
            "peer: [analyst_l2, incident_responder, soc_lead]",
        )
    )
    assert ("guardrails.suppressions.approvals.peer[1]", R.PEER_ROLE_NOT_ALLOWED, "DET2") in found


def test_det2_a_peer_list_without_an_l2_or_a_soc_lead_is_refused() -> None:
    found = _refusals(guardrails=("peer: [analyst_l2, soc_lead]", "peer: [approver]"))
    assert ("guardrails.suppressions.approvals.peer", R.PEER_WITHOUT_BUSINESS_ROLE, "DET2") in found


def test_det3_high_in_the_severities_is_refused() -> None:
    """DET3 holds the severities of SG1."""
    found = _refusals(
        guardrails=("severities: [informational, low, medium]", "severities: [low, medium, high]")
    )
    assert ("guardrails.suppressions.severities", R.SUPPRESSION_HIGH_OR_CRITICAL, "DET3") in found


def test_det3_an_outcome_wider_than_the_severities_is_refused() -> None:
    found = _refusals(
        guardrails=(
            "suppress: [informational, low, medium]",
            "suppress: [informational, low, medium, critical]",
        )
    )
    assert (
        "guardrails.suppressions.outcomes.suppress",
        R.SUPPRESSION_HIGH_OR_CRITICAL,
        "DET3",
    ) in found


def test_det3_downgrade_only_where_a_lower_priority_exists() -> None:
    found = _refusals(guardrails=("downgrade: [medium]", "downgrade: [low, medium]"))
    assert (
        "guardrails.suppressions.outcomes.downgrade",
        R.DOWNGRADE_WITHOUT_LOWER_PRIORITY,
        "DET3",
    ) in found


def test_det4_a_standing_rule_without_severities_is_refused() -> None:
    """DET4 holds the standing rules' floors of KN-013."""
    found = _refusals(standing=("    severities: [informational]\n", "\n"))
    assert any(reason is R.STANDING_WITHOUT_SEVERITIES for _, reason, _ in found)


def test_det4_a_standing_rule_on_high_is_refused() -> None:
    found = _refusals(standing=("severities: [informational, low]", "severities: [low, high]"))
    assert ("standing.rules[0].severities", R.STANDING_HIGH_OR_CRITICAL, "DET4") in found


def test_det4_a_false_positive_rule_covers_low_at_most() -> None:
    found = _refusals(
        standing=(
            "    outcome: false_positive\n    sources: [fortianalyzer]\n    kinds: [alert]\n"
            "    severities: [informational, low]",
            "    outcome: false_positive\n    sources: [fortianalyzer]\n    kinds: [alert]\n"
            "    severities: [informational, low, medium]",
        )
    )
    assert ("standing.rules[1]", R.STANDING_FALSE_POSITIVE_TOO_WIDE, "DET4") in found


def test_det4_a_standing_rule_never_covers_a_reported_mail() -> None:
    found = _refusals(standing=("kinds: [event]", "kinds: [event, reported_mail]"))
    assert ("standing.rules[0].kinds", R.STANDING_REPORTED_MAIL, "DET4") in found


def test_det4_a_standing_rule_ids_its_kinds() -> None:
    found = _refusals(standing=("    kinds: [event]\n", ""))
    assert ("standing.rules[0].kinds", R.STANDING_REPORTED_MAIL, "DET4") in found


def test_load_refuses_a_stored_value_that_breaks_a_guardrail() -> None:
    text = compile_baseline().to_json().replace('"maxDays": 30', '"maxDays": 120', 1)
    with pytest.raises(ConfigRefusedError) as error:
        load_compiled(text)
    assert {r.reason for r in error.value.refusals} >= {R.ABOVE_CEILING}


def test_a_refusal_never_carries_the_value() -> None:
    with pytest.raises(ConfigRefusedError) as error:
        compile_detection(_documents(guardrails=("maxDays: 30\n", "maxDays: 4242\n")))
    assert "4242" not in str(error.value)
    assert all("4242" not in r.path for r in error.value.refusals)


def _changed(**replace: tuple[str, str]) -> CompiledDetection:
    return compile_detection(_documents(**replace))


def test_a_longer_expiry_is_wider_and_a_shorter_one_narrower() -> None:
    baseline = compile_baseline()
    longer = _changed(
        guardrails=(
            "maxDays: 30\n    renewal: { windowDays: 7, maxRenewals: 2 }",
            "maxDays: 45\n    renewal: { windowDays: 7, maxRenewals: 1 }",
        )
    )
    (line,) = [
        d for d in impact.structural_diff(baseline, longer) if d.path.endswith("expiry.maxDays")
    ]
    assert (line.area, line.before, line.after, line.direction) == (
        ImpactArea.SUPPRESSION_GUARDRAIL,
        "30",
        "45",
        ImpactDirection.WIDER,
    )
    shorter = _changed(
        guardrails=(
            "    renewal: { windowDays: 7, maxRenewals: 2 }",
            "    renewal: { windowDays: 3, maxRenewals: 1 }",
        )
    )
    assert {d.direction for d in impact.structural_diff(baseline, shorter)} == {
        ImpactDirection.NARROWER
    }


def test_a_wider_role_and_a_new_standing_rule_are_wider() -> None:
    baseline = compile_baseline()
    wider = _changed(
        guardrails=(
            "analyst_l1: { width: entities, maxEntities: 5, maxDays: 7 }",
            "analyst_l1: { width: service, maxEntities: 5, maxDays: 7 }",
        ),
        standing=(
            "rules:\n",
            "rules:\n  - id: printer-discovery\n    reason: Printer discovery.\n"
            "    sources: [fortianalyzer]\n    kinds: [alert]\n    severities: [medium]\n",
        ),
    )
    lines = {(d.path, d.direction) for d in impact.structural_diff(baseline, wider)}
    assert ("guardrails.suppressions.widths.analyst_l1.width", ImpactDirection.WIDER) in lines
    assert ("standing.rules.printer-discovery", ImpactDirection.WIDER) in lines


def test_a_soc_lead_step_that_applies_less_often_is_wider() -> None:
    baseline = compile_baseline()
    later = _changed(guardrails=("daysAbove: 7", "daysAbove: 14"))
    (line,) = impact.structural_diff(baseline, later)
    assert line.direction is ImpactDirection.WIDER


def test_a_removed_standing_rule_is_narrower() -> None:
    baseline = compile_baseline()
    text = baseline_documents()["standing"].decode()
    start = text.index("  - id: sentinel-hunting-rules")
    files = baseline_documents()
    files["standing"] = text[:start].encode()
    (line,) = impact.structural_diff(baseline, compile_detection(files))
    assert (line.path, line.direction) == (
        "standing.rules.sentinel-hunting-rules",
        ImpactDirection.NARROWER,
    )


def _gate_facts(after: CompiledDetection) -> ConfigVersionFacts:
    spec = spec_for(ConfigDomainId.DETECTION)
    report = diff_report(
        spec,
        impact_id="00000000-0000-4000-8000-000000000030",
        version=2,
        against_version=1,
        before=compile_baseline(),
        after=after,
        now=NOW,
    )
    digest = after.sha256()
    return ConfigVersionFacts(
        domain=ConfigDomainId.DETECTION,
        version=2,
        commit_sha="b" * 40,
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
        justification="The SOC leads shorten how long L1 may suppress (SOC lead decision).",
        shadow_not_applicable=spec.shadow.reason if spec.shadow else None,
        shadow=(SHADOW,),
    )


SHADOW_ID = "00000000-0000-4000-8000-000000000032"
SHADOW = ShadowFacts(
    evaluation_id=SHADOW_ID,
    candidate_version=2,
    prod_version=1,
    status=ShadowEvaluationStatus.COMPLETED,
    hours=25.0,
    decisions=1500,
)


def _promote(facts: ConfigVersionFacts) -> PromoteConfirmation:
    assert facts.impact is not None
    return PromoteConfirmation(
        commit_sha=facts.commit_sha,
        compiled_sha256=facts.compiled_sha256,
        impact_sha256=facts.impact.sha256,
        reviewed_shadow_evaluation_ids=frozenset({SHADOW_ID}),
        justification="Promoted after review of the impact report by the second admin.",
    )


ADMIN2 = Actor(user_id="admin2", roles=frozenset({Role.PLATFORM_ADMIN}))


def test_a_version_that_lets_more_be_hidden_needs_the_owner_approval() -> None:
    facts = _gate_facts(
        _changed(
            guardrails=(
                "maxDays: 30\n    renewal: { windowDays: 7, maxRenewals: 2 }",
                "maxDays: 45\n    renewal: { windowDays: 7, maxRenewals: 1 }",
            )
        )
    )
    assert owner_approval_needed(facts)
    gate = config_promotion_allowed(ADMIN2, facts, _promote(facts))
    assert gate.refusal is ConfigGateRefusal.OWNER_APPROVAL_MISSING


def test_a_narrowing_needs_only_the_two_platform_admins() -> None:
    facts = _gate_facts(
        _changed(
            guardrails=(
                "analyst_l1: { width: entities, maxEntities: 5, maxDays: 7 }",
                "analyst_l1: { width: entities, maxEntities: 3, maxDays: 3 }",
            )
        )
    )
    assert not owner_approval_needed(facts)
    gate = config_promotion_allowed(ADMIN2, facts, _promote(facts))
    assert gate.allowed, gate.checks


def test_a_detection_version_needs_its_shadow_evaluation() -> None:
    """FT-030 step 2b replaced the waiver: without a completed, reviewed window of 24 h and
    1000 signals the promotion is refused."""
    narrowed = _gate_facts(
        _changed(
            guardrails=(
                "analyst_l1: { width: entities, maxEntities: 5, maxDays: 7 }",
                "analyst_l1: { width: entities, maxEntities: 3, maxDays: 3 }",
            )
        )
    )
    facts = replace(narrowed, shadow=())
    gate = config_promotion_allowed(ADMIN2, facts, _promote(facts))
    assert gate.refusal is ConfigGateRefusal.SHADOW_INSUFFICIENT, gate.checks


def test_nothing_is_active_until_bound_and_the_standing_rules_fall_back_to_the_baseline() -> None:
    """Unbound, no guardrails are in force: it fails visible, with no operational suppression."""
    assert active_detection() is None
    assert guardrails_in_force() is None
    assert standing_in_force() == compile_baseline().standing
    narrowed = _changed(
        guardrails=(
            "analyst_l2: { width: service, maxEntities: 20, maxDays: 30 }",
            "analyst_l2: { width: entities, maxEntities: 5, maxDays: 14 }",
        )
    )
    with spec_for(ConfigDomainId.DETECTION).bind(narrowed):
        assert active_detection() is narrowed
        guardrails = guardrails_in_force()
        assert guardrails is not None
        assert guardrails.widths[Role.ANALYST_L2].max_days == 14
    with use_detection(compile_baseline()):
        assert standing_in_force() is compile_baseline().standing
    assert active_detection() is None
    assert G.DET1.value == "DET1"


def _owner(facts: ConfigVersionFacts, role: Role) -> OwnerApprovalFacts:
    assert facts.impact is not None
    return OwnerApprovalFacts(
        approval_id="00000000-0000-4000-8000-000000000031",
        approver_id="kzimmermann",
        approver_roles=frozenset({role}),
        approver_in_owner_group=True,
        compiled_sha256=facts.compiled_sha256,
        impact_sha256=facts.impact.sha256,
    )


@pytest.mark.parametrize(
    ("role", "counts"),
    [(Role.SOC_LEAD, True), (Role.APPROVER, False)],
    ids=["soc-lead", "approver"],
)
def test_the_soc_leads_approve_a_wider_detection_version(role: Role, counts: bool) -> None:
    """ADR 0025 Q1: the owner of ``detection`` approves with the role ``soc_lead``; an
    ``approver`` of the owner team (the CISO office's role elsewhere) does not count here."""
    wider = _gate_facts(
        _changed(
            guardrails=(
                "maxDays: 30\n    renewal: { windowDays: 7, maxRenewals: 2 }",
                "maxDays: 45\n    renewal: { windowDays: 7, maxRenewals: 1 }",
            )
        )
    )
    facts = replace(wider, owner_approvals=(_owner(wider, role),))
    gate = config_promotion_allowed(ADMIN2, facts, _promote(facts))
    assert gate.allowed is counts, gate.checks
    assert owner_roles(ConfigDomainId.DETECTION) == frozenset({Role.SOC_LEAD})
    assert owner_roles(ConfigDomainId.RBAC) == frozenset({Role.APPROVER})


DEMO_V2 = ROOT / "config" / "detection" / "demo-v2" / "cti.yaml"
CTI_BASE = (
    "schemaVersion: 1\n"
    "tlp:\n  mapping: {}\n  outgoing: amber\n"
    "rule:\n  enabled: true\n  highFromConfidence: 80\n"
)
"""The cti.yaml the tests of AN-032 edit (ADR 0030 CT3 and CT4)."""


def _with_cti(text: str = CTI_BASE) -> CompiledDetection:
    return compile_detection({**baseline_documents(), "cti": text.encode()})


def test_version_1_has_no_cti_document_and_keeps_its_hash() -> None:
    baseline = compile_baseline()
    assert baseline.cti is None
    assert '"cti"' not in baseline.to_json()
    assert baseline.cti_settings.rule_enabled is False
    assert baseline.cti_settings.outgoing_tlp.value == "amber"


def test_demo_version_2_enables_the_rule_and_needs_the_owner() -> None:
    v2 = compile_detection({**baseline_documents(), "cti": DEMO_V2.read_bytes()})
    assert v2.cti is not None
    assert (v2.cti.rule_enabled, v2.cti.high_from_confidence) == (True, 80)
    assert v2.sha256() != compile_baseline().sha256()
    assert load_compiled(v2.to_json()) == v2
    (line,) = impact.structural_diff(compile_baseline(), v2)
    assert (line.path, line.before, line.after) == ("cti.rule.enabled", "false", "true")
    assert line.direction is ImpactDirection.BOTH


@pytest.mark.parametrize(
    ("replacement", "path", "reason"),
    [
        ("  mapping: { red: cid }\n", "cti.tlp.mapping.red", RefusalReason.CTI_RED_MAPPED),
        (
            "  mapping: { amber: internal }\n",
            "cti.tlp.mapping.amber",
            RefusalReason.CTI_MAPPING_LOWERS,
        ),
    ],
)
def test_det5_the_mapping_never_names_red_and_never_lowers(
    replacement: str, path: str, reason: RefusalReason
) -> None:
    with pytest.raises(ConfigRefusedError) as error:
        _with_cti(CTI_BASE.replace("  mapping: {}\n", replacement))
    assert {(r.path, r.reason, r.guardrail_id) for r in error.value.refusals} == {
        (path, reason, DomainGuardrail.DET5.value)
    }


@pytest.mark.parametrize("tlp", ["amber_strict", "red"])
def test_det5_amber_strict_and_red_never_leave(tlp: str) -> None:
    with pytest.raises(ConfigRefusedError) as error:
        _with_cti(CTI_BASE.replace("outgoing: amber", f"outgoing: {tlp}"))
    assert {r.reason for r in error.value.refusals} == {RefusalReason.CTI_OUTGOING_NEVER_LEAVES}


def test_a_raising_mapping_and_a_lower_outgoing_tlp() -> None:
    v2 = _with_cti()
    raised = _with_cti(CTI_BASE.replace("  mapping: {}\n", "  mapping: { green: confidential }\n"))
    lower = _with_cti(CTI_BASE.replace("outgoing: amber", "outgoing: green"))
    stricter = _with_cti(CTI_BASE.replace("highFromConfidence: 80", "highFromConfidence: 90"))
    assert [(d.path, d.direction) for d in impact.structural_diff(v2, raised)] == [
        ("cti.tlp.mapping.green", ImpactDirection.NARROWER)
    ]
    assert [(d.path, d.direction) for d in impact.structural_diff(v2, lower)] == [
        ("cti.tlp.outgoing", ImpactDirection.WIDER)
    ]
    assert [(d.path, d.direction) for d in impact.structural_diff(lower, v2)] == [
        ("cti.tlp.outgoing", ImpactDirection.NARROWER)
    ]
    assert [(d.path, d.direction) for d in impact.structural_diff(v2, stricter)] == [
        ("cti.rule.highFromConfidence", ImpactDirection.BOTH)
    ]


def test_a_cti_document_of_another_schema_version_is_refused() -> None:
    with pytest.raises(ConfigRefusedError) as error:
        _with_cti(CTI_BASE.replace("schemaVersion: 1", "schemaVersion: 2"))
    assert {r.path for r in error.value.refusals} == {"cti.schemaVersion"}
