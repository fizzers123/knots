"""AN-011 (ADR 0028 PD5): the data-protection regimes as demo version 2 of the
``compliance`` domain, the guardrails CMP6 to CMP8, the signals of a breach assessment and
the ``kind`` of each deadline. Version 1 stays as it is (``test_compliance_golden.py``)."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from vibesoar_compliance import (
    Anchors,
    BreachFacts,
    SubmissionTime,
    TicketFacts,
    breach_signals,
    compute_deadlines,
    suggest,
)
from vibesoar_compliance.config import impact, suite
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.config.compiler import (
    baseline_documents,
    compile_baseline,
    compile_compliance,
    load_compiled,
)
from vibesoar_compliance.config.guardrails import breach_regimes_discovered, check_compiled
from vibesoar_compliance.config.in_flight import in_flight_deadlines
from vibesoar_compliance.config.spec import ComplianceSpec
from vibesoar_contracts.breaches import (
    BreachAssessmentContent,
    BreachRiskRating,
    BreachSignal,
    Jurisdiction,
    SubjectInformation,
)
from vibesoar_contracts.compliance import DeadlineKind
from vibesoar_contracts.config import ImpactDirection
from vibesoar_contracts.enums import Classification, Priority, TicketType
from vibesoar_policy.config.refusals import ConfigRefusedError

ROOT = Path(__file__).resolve().parents[3]
V2 = ROOT / "config" / "compliance" / "demo-v2"
SUITES = ROOT / "config" / "compliance" / "tests"
PRIVACY = ("fadp-art24", "gdpr-art33", "gdpr-art34")
TICKET = "SEC-PDB-48301"
AWARE = datetime(2026, 10, 29, 9, 0, tzinfo=UTC)


def v2_documents() -> dict[str, bytes]:
    return {**baseline_documents(), **{p.stem: p.read_bytes() for p in V2.glob("*.yaml")}}


def v2_edited(name: str, old: str, new: str, *, count: int = 1) -> dict[str, bytes]:
    documents = v2_documents()
    text = documents[name].decode()
    assert old in text, f"{old!r} not in {name}"
    documents[name] = text.replace(old, new, count).encode()
    return documents


def v2() -> CompiledCompliance:
    return compile_compliance(v2_documents())


def codes(documents: dict[str, bytes]) -> set[tuple[str, str, str | None]]:
    with pytest.raises(ConfigRefusedError) as caught:
        compile_compliance(documents)
    return {(r.path, r.reason.value, r.guardrail_id) for r in caught.value.refusals}


def test_version_2_is_version_1_plus_the_three_regimes_and_passes_every_guardrail() -> None:
    base, compiled = compile_baseline(), v2()
    assert set(compiled.regimes) == set(base.regimes) | set(PRIVACY)
    assert all(compiled.regimes[k] == v for k, v in base.regimes.items())
    assert compiled.frameworks == base.frameworks
    assert check_compiled(compiled) == []
    assert load_compiled(compiled.to_json()).sha256() == compiled.sha256()
    for regime in PRIVACY:
        doc = compiled.regimes[regime]
        assert doc.ticket_types == [TicketType.DATA_BREACH]
        assert doc.validated is False
        assert set(doc.notes) == set(doc.rule_ids()), "every rule quotes ADR 0028's reading"


def test_version_1_stores_no_ceilings_so_its_value_is_unchanged() -> None:
    assert "statutoryCeilings" not in compile_baseline().to_json()
    assert '"statutoryCeilings"' in v2().to_json()


def test_the_kinds_of_adr_0028_pd5() -> None:
    compiled = v2()
    kinds = {
        (regime, rule.id): rule.kind
        for regime in PRIVACY
        for rule in compiled.regimes[regime].regime.deadlines
    }
    assert kinds == {
        ("fadp-art24", "report"): DeadlineKind.TARGET,
        ("fadp-art24", "follow_up"): DeadlineKind.TARGET,
        ("fadp-art24", "subjects"): DeadlineKind.TARGET,
        ("gdpr-art33", "notification"): DeadlineKind.STATUTORY,
        ("gdpr-art33", "follow_up"): DeadlineKind.TARGET,
        ("gdpr-art34", "communication"): DeadlineKind.TARGET,
    }


def test_the_privacy_suite_and_the_banks_suites_pass_on_version_2() -> None:
    files = {p.stem: p.read_bytes() for p in [*SUITES.glob("*.yaml"), *V2.glob("tests/*.yaml")]}
    suites = suite.load_suites(files)
    result = suite.run_suites(v2(), suites)
    assert result.failures == ()
    privacy = next(s for s in suites if s.name == "privacy-clocks")
    assert {c.regime for c in privacy.cases} == set(PRIVACY)
    assert all(c.discovered is not None and c.due is not None for c in privacy.cases)


def test_the_privacy_suite_fails_on_version_1() -> None:
    suites = suite.load_suites({p.stem: p.read_bytes() for p in V2.glob("tests/*.yaml")})
    result = suite.run_suites(compile_baseline(), suites)
    assert {f.reason for f in result.failures} == {suite.REGIME_MISSING}


def test_a_longer_gdpr_notification_fails_its_case_too() -> None:
    documents = v2_documents()
    text = documents["regime-gdpr-art33"].decode()
    documents["regime-gdpr-art33"] = (
        text.replace(
            "notification: { anchor: discovered, amount: 72, unit: hours }",
            "notification: { anchor: discovered, amount: 71, unit: hours }",
        )
        .replace(
            "- { anchor: discovered, amount: 72, unit: hours }",
            "- { anchor: discovered, amount: 71, unit: hours }",
        )
        .encode()
    )
    suites = suite.load_suites({p.stem: p.read_bytes() for p in V2.glob("tests/*.yaml")})
    result = suite.run_suites(compile_compliance(documents), suites)
    assert set(result.failed_case_ids) == {
        "gdpr-art33-notification-72h-after-awareness",
        "gdpr-art33-notification-runs-over-the-weekend",
    }


def _deadline(regime: str, rule: str, anchors: Anchors) -> tuple[datetime | None, DeadlineKind]:
    found = next(d for d in compute_deadlines(v2().regimes[regime], anchors) if d.rule_id == rule)
    return found.due_at, found.kind


def test_gdpr_art33_is_72_hours_from_awareness_and_statutory() -> None:
    assert _deadline("gdpr-art33", "notification", Anchors(discovered_at=AWARE)) == (
        datetime(2026, 11, 1, 9, 0, tzinfo=UTC),
        DeadlineKind.STATUTORY,
    )


def test_the_fadp_report_is_a_target_72_hours_from_awareness() -> None:
    assert _deadline("fadp-art24", "report", Anchors(discovered_at=AWARE)) == (
        datetime(2026, 11, 1, 9, 0, tzinfo=UTC),
        DeadlineKind.TARGET,
    )


def test_informing_the_subjects_runs_from_the_decision_and_never_past_144_hours() -> None:
    for regime, rule in (("fadp-art24", "subjects"), ("gdpr-art34", "communication")):
        before = _deadline(regime, rule, Anchors(discovered_at=AWARE))
        assert before == (AWARE + timedelta(hours=144), DeadlineKind.TARGET)
        early = Anchors(discovered_at=AWARE, classified_at=AWARE + timedelta(hours=5))
        assert _deadline(regime, rule, early)[0] == AWARE + timedelta(hours=77)
        late = Anchors(discovered_at=AWARE, classified_at=AWARE + timedelta(hours=100))
        assert _deadline(regime, rule, late)[0] == AWARE + timedelta(hours=144)


def test_a_follow_up_runs_14_days_from_the_previous_submission() -> None:
    sent = datetime(2026, 10, 30, 8, 0, tzinfo=UTC)
    anchors = Anchors(discovered_at=AWARE, submissions=[SubmissionTime("notification", sent)])
    assert _deadline("gdpr-art33", "follow_up", anchors)[0] == datetime(
        2026, 11, 13, 8, 0, tzinfo=UTC
    )


def test_a_running_clock_stays_statutory_when_a_version_relabels_it() -> None:
    compiled = v2()
    current = compiled.regimes["gdpr-art33"]
    deadlines = list(current.regime.deadlines)
    deadlines[0] = deadlines[0].model_copy(update={"kind": DeadlineKind.TARGET})
    relabelled = current.model_copy(
        update={"regime": current.regime.model_copy(update={"deadlines": deadlines})}
    )
    anchors = Anchors(discovered_at=AWARE)
    assert compute_deadlines(relabelled, anchors)[0].kind is DeadlineKind.TARGET
    merged = in_flight_deadlines(current, relabelled, anchors)
    assert merged[0].kind is DeadlineKind.STATUTORY
    assert merged[0].due_at == AWARE + timedelta(hours=72)
    assert in_flight_deadlines(relabelled, current, anchors)[0].kind is DeadlineKind.STATUTORY


def test_the_existing_regimes_stay_statutory() -> None:
    for doc in compile_baseline().regimes.values():
        kinds = {d.kind for d in compute_deadlines(doc, Anchors(discovered_at=AWARE))}
        assert kinds == {DeadlineKind.STATUTORY}, doc.id


def test_cmp6_a_breach_regime_without_a_deadline_from_awareness_is_refused() -> None:
    documents = v2_edited(
        "regime-gdpr-art34", "        - { anchor: discovered, amount: 144, unit: hours }\n", ""
    )
    found = codes(documents)
    assert ("regime-gdpr-art34.regime.deadlines", "discovered_deadline_missing", "CMP6") in found


def test_cmp6_passes_a_breach_regime_with_a_deadline_from_awareness() -> None:
    """CMP6 passes, and CMP7 then asks its statutory rules for their ceilings and sources."""
    compiled = v2()
    finma = compiled.regimes["finma"]
    as_breach = finma.model_copy(update={"ticket_types": [TicketType.DATA_BREACH]})
    changed = CompiledCompliance({**compiled.regimes, "finma": as_breach}, compiled.frameworks)
    assert breach_regimes_discovered(changed) == []
    assert {(r.path, r.reason.value) for r in check_compiled(changed)} == {
        ("regime-finma.statutoryCeilings.initial", "statutory_ceiling_missing"),
        ("regime-finma.statutoryCeilings.full", "statutory_ceiling_missing"),
    }


GDPR_OFFSET = "- { anchor: discovered, amount: 72, unit: hours }"
GDPR_CEILING = "notification: { anchor: discovered, amount: 72, unit: hours }"


def test_cmp7_a_statutory_rule_over_its_stated_ceiling_is_refused() -> None:
    documents = v2_edited("regime-gdpr-art33", GDPR_OFFSET, GDPR_OFFSET.replace("72", "96"))
    assert codes(documents) == {
        ("regime-gdpr-art33.regime.deadlines[0]", "statutory_over_ceiling", "CMP7")
    }


def test_cmp7_the_gdpr_72_hours_cannot_be_widened_in_the_data() -> None:
    documents = v2_edited("regime-gdpr-art33", GDPR_OFFSET, GDPR_OFFSET.replace("72", "96"))
    text = documents["regime-gdpr-art33"].decode()
    documents["regime-gdpr-art33"] = text.replace(
        GDPR_CEILING, GDPR_CEILING.replace("72", "96")
    ).encode()
    assert codes(documents) == {
        ("regime-gdpr-art33.statutoryCeilings.notification", "statutory_over_ceiling", "CMP7")
    }


def test_cmp7_the_gdpr_ceiling_in_days_is_too_long_as_well() -> None:
    documents = v2_edited(
        "regime-gdpr-art33",
        GDPR_CEILING,
        "notification: { anchor: discovered, amount: 3, unit: days }",
    )
    assert (
        "regime-gdpr-art33.statutoryCeilings.notification",
        "statutory_over_ceiling",
        "CMP7",
    ) in codes(documents)


def test_cmp7_a_statutory_breach_rule_states_its_ceiling() -> None:
    documents = v2_edited("regime-gdpr-art33", f"statutoryCeilings:\n  {GDPR_CEILING}\n", "")
    assert codes(documents) == {
        ("regime-gdpr-art33.statutoryCeilings.notification", "statutory_ceiling_missing", "CMP7")
    }


def test_cmp7_a_statutory_breach_rule_names_its_source() -> None:
    documents = v2_documents()
    text = documents["regime-gdpr-art33"].decode()
    line = next(x for x in text.splitlines() if x.startswith("  notification:"))
    documents["regime-gdpr-art33"] = text.replace(line + "\n", "", 1).encode()
    assert codes(documents) == {
        ("regime-gdpr-art33.notes.notification", "statutory_source_missing", "CMP7")
    }


def test_cmp7_a_fadp_target_made_statutory_needs_a_ceiling_and_its_source_is_there() -> None:
    documents = v2_edited(
        "regime-fadp-art24",
        '      name: "Report to the FDPIC"\n      kind: target\n',
        '      name: "Report to the FDPIC"\n',
    )
    assert codes(documents) == {
        ("regime-fadp-art24.statutoryCeilings.report", "statutory_ceiling_missing", "CMP7")
    }


def test_cmp7_the_gdpr_notification_never_becomes_a_target() -> None:
    documents = v2_edited(
        "regime-gdpr-art33",
        '      name: "Notification to the supervisory authority"\n',
        '      name: "Notification to the supervisory authority"\n      kind: target\n',
    )
    assert codes(documents) == {
        ("regime-gdpr-art33.regime.deadlines[0].kind", "statutory_ceiling_missing", "CMP7")
    }


def test_cmp7_the_gdpr_notification_never_disappears_from_its_regime() -> None:
    documents = v2_edited("regime-gdpr-art33", "notification", "first_notice", count=20)
    assert codes(documents) == {
        ("regime-gdpr-art33.regime.deadlines", "statutory_ceiling_missing", "CMP7")
    }


def test_cmp7_a_weekend_extension_can_pass_the_ceiling() -> None:
    documents = v2_edited(
        "regime-gdpr-art33",
        '      name: "Notification to the supervisory authority"\n',
        '      name: "Notification to the supervisory authority"\n      extendOverWeekends: true\n',
    )
    assert codes(documents) == {
        ("regime-gdpr-art33.regime.deadlines[0]", "statutory_over_ceiling", "CMP7")
    }


def test_cmp7_a_ceiling_stated_for_an_existing_regime_holds_too() -> None:
    documents = v2_edited(
        "regime-finma",
        "criteriaSignals:",
        "statutoryCeilings:\n  initial: { anchor: discovered, amount: 12, unit: hours }\n"
        "criteriaSignals:",
    )
    assert codes(documents) == {
        ("regime-finma.regime.deadlines[0]", "statutory_over_ceiling", "CMP7")
    }


def test_cmp7_a_ceiling_names_a_known_rule() -> None:
    documents = v2_edited(
        "regime-gdpr-art33",
        GDPR_CEILING,
        GDPR_CEILING + "\n  final: { anchor: discovered, amount: 72, unit: hours }",
    )
    assert {reason for _, reason, _ in codes(documents)} == {"invalid_value"}


FOLLOW_UP = "- { anchor: previous_submission, amount: 14, unit: days, submissionRef: report }"


@pytest.mark.parametrize(
    "offset",
    [
        "- { anchor: previous_submission, amount: 31, unit: days, submissionRef: report }",
        "- { anchor: previous_submission, amount: 721, unit: hours, submissionRef: report }",
        "- { anchor: previous_submission, amount: 1, unit: months, submissionRef: report }",
    ],
)
def test_cmp8_a_target_over_30_days_is_refused(offset: str) -> None:
    assert codes(v2_edited("regime-fadp-art24", FOLLOW_UP, offset)) == {
        ("regime-fadp-art24.regime.deadlines[1].offsets[0].amount", "target_too_long", "CMP8")
    }


@pytest.mark.parametrize(
    "offset",
    [
        "- { anchor: previous_submission, amount: 30, unit: days, submissionRef: report }",
        "- { anchor: previous_submission, amount: 720, unit: hours, submissionRef: report }",
    ],
)
def test_cmp8_a_target_of_30_days_passes(offset: str) -> None:
    assert (
        check_compiled(compile_compliance(v2_edited("regime-fadp-art24", FOLLOW_UP, offset))) == []
    )


def test_cmp8_leaves_statutory_rules_to_cmp3() -> None:
    assert all(
        rule.kind is DeadlineKind.STATUTORY
        for doc in compile_baseline().regimes.values()
        for rule in doc.regime.deadlines
    )


def test_the_spec_counts_nine_guardrails() -> None:
    """CMP1 to CMP9 (CMP9: AN-051's notice rules)."""
    run = ComplianceSpec().guardrails(v2())
    assert (run.decisions, run.failure_count) == (9, 0)


def test_version_2_adds_three_regimes_and_changes_nothing_else() -> None:
    lines = impact.structural_diff(compile_baseline(), v2())
    assert [(line.path, line.direction) for line in lines] == [
        (f"regime-{r}", ImpactDirection.NARROWER) for r in PRIVACY
    ]


def test_a_relabelled_rule_and_a_changed_ceiling_are_in_the_report() -> None:
    compiled = v2()
    doc = compiled.regimes["gdpr-art33"]
    deadlines = list(doc.regime.deadlines)
    deadlines[0] = deadlines[0].model_copy(update={"kind": DeadlineKind.TARGET})
    changed = doc.model_copy(
        update={
            "regime": doc.regime.model_copy(update={"deadlines": deadlines}),
            "statutory_ceilings": {},
        }
    )
    after = CompiledCompliance({**compiled.regimes, "gdpr-art33": changed}, compiled.frameworks)
    lines = {line.path: line for line in impact.structural_diff(compiled, after)}
    kind = lines["regime-gdpr-art33.regime.deadlines.notification.kind"]
    assert (kind.before, kind.after, kind.direction) == (
        "statutory",
        "target",
        ImpactDirection.WIDER,
    )
    ceiling = lines["regime-gdpr-art33.statutoryCeilings.notification"]
    assert (ceiling.before, ceiling.after) == ("discovered 72 hours", None)


def _content(**fields: object) -> BreachAssessmentContent:
    return BreachAssessmentContent.model_validate({"rationaleMd": "Assessed by the DPO.", **fields})


def _facts(breach: BreachFacts | None) -> TicketFacts:
    return TicketFacts(
        ticket_id=TICKET,
        ticket_type=TicketType.DATA_BREACH,
        state="assessing",
        priority=Priority.HIGH,
        classification=Classification.CONFIDENTIAL,
        title="Mailbox reachable with stolen session cookies",
        created_at=AWARE,
        discovered_at=AWARE,
        breach=breach,
    )


CH = BreachFacts("example-privatbank-ag", Jurisdiction.CH)
EU = BreachFacts("eu-subsidiary", Jurisdiction.LU)


def test_the_controller_signals_hold_before_any_assessment() -> None:
    assert set(breach_signals(CH, TICKET)) == {BreachSignal.CONTROLLER_CH}
    assert set(breach_signals(EU, TICKET)) == {BreachSignal.CONTROLLER_EU}


def test_the_assessment_signals_and_their_evidence() -> None:
    content = _content(
        dataCategories=["contact", "account_financial", "credentials"],
        riskRating="high",
        subjectInformationNeeded="yes",
    )
    found = breach_signals(replace(CH, assessment=content, revision=3), TICKET)
    assert set(found) == {
        BreachSignal.CONTROLLER_CH,
        BreachSignal.PERSONAL_DATA_AFFECTED,
        BreachSignal.RISK_PRESENT,
        BreachSignal.RISK_HIGH,
        BreachSignal.SUBJECT_INFORMATION_NEEDED,
    }
    links = [link for links in found.values() for link in links]
    assert {link.ref for link in links} == {TICKET}, "the ticket is the evidence, never a value"
    assert not any("account_financial" in link.label for link in links)


def test_sensitive_data_from_code_and_from_the_privacy_version() -> None:
    health = replace(CH, assessment=_content(dataCategories=["health"]))
    assert BreachSignal.SENSITIVE_DATA_AFFECTED in breach_signals(health, TICKET)
    biometric = replace(CH, assessment=_content(dataCategories=["biometric"]))
    assert BreachSignal.SENSITIVE_DATA_AFFECTED not in breach_signals(biometric, TICKET)
    marked = replace(biometric, sensitive_categories=frozenset({"biometric"}))
    assert BreachSignal.SENSITIVE_DATA_AFFECTED in breach_signals(marked, TICKET)


@pytest.mark.parametrize(
    ("rating", "present", "high"),
    [(None, False, False), ("unlikely", False, False), ("risk", True, False), ("high", True, True)],
)
def test_the_risk_signals_follow_the_confirmed_rating(
    rating: str | None, present: bool, high: bool
) -> None:
    found = breach_signals(replace(EU, assessment=_content(riskRating=rating)), TICKET)
    assert (BreachSignal.RISK_PRESENT in found, BreachSignal.RISK_HIGH in found) == (present, high)


def test_the_regimes_suggested_for_each_controller() -> None:
    compiled = v2()
    high = _content(
        dataCategories=["contact"],
        riskRating=BreachRiskRating.HIGH.value,
        subjectInformationNeeded=SubjectInformation.YES.value,
    )
    swiss = _facts(replace(CH, assessment=high))
    eu = _facts(replace(EU, assessment=high))
    assert suggest(compiled.regimes["fadp-art24"], swiss).applies is True
    assert suggest(compiled.regimes["fadp-art24"], swiss).criteria_met == [
        "controller-ch",
        "high-risk",
        "subject-information-needed",
    ]
    assert suggest(compiled.regimes["gdpr-art33"], swiss).applies is False
    assert suggest(compiled.regimes["gdpr-art33"], eu).applies is True
    assert suggest(compiled.regimes["gdpr-art34"], eu).applies is True
    assert suggest(compiled.regimes["fadp-art24"], eu).applies is False
    risk = _facts(replace(EU, assessment=_content(riskRating="risk")))
    assert suggest(compiled.regimes["gdpr-art33"], risk).applies is True
    assert suggest(compiled.regimes["gdpr-art34"], risk).applies is False
    unlikely = _facts(replace(EU, assessment=_content(riskRating="unlikely")))
    assert suggest(compiled.regimes["gdpr-art33"], unlikely).applies is False
    assert suggest(compiled.regimes["gdpr-art33"], _facts(None)).applies is False
