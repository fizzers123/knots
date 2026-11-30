"""FT-040: the ``sla`` domain. Version 1 is today's values byte for byte; each guardrail
refuses with its reason code; the suite holds ceilings; a longer target is ``wider`` and
needs the owner approval in the gate, a shorter one does not; the table migration path.
"""

from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vibesoar_contracts.config import (
    ConfigDomainId,
    ConfigGateCheckName,
    ConfigGateRefusal,
    ConfigVersionStatus,
    ImpactDirection,
)
from vibesoar_contracts.enums import Priority, RiskClass, Role, TicketType
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_policy import sla as code_sla
from vibesoar_policy.config.domains import SlaSpec, diff_report, spec_for, specs
from vibesoar_policy.config.gate import (
    ConfigVersionFacts,
    ImpactFacts,
    PromoteConfirmation,
    SuiteRunFacts,
    config_promotion_allowed,
    owner_approval_needed,
)
from vibesoar_policy.config.refusals import (
    ConfigRefusedError,
    RefusalReason,
)
from vibesoar_policy.config.sla import guardrails, impact, legacy, suite
from vibesoar_policy.config.sla.active import active_sla, use_sla
from vibesoar_policy.config.sla.compiled import CompiledSla, Policy, Target
from vibesoar_policy.config.sla.compiler import (
    baseline_documents,
    compile_baseline,
    compile_sla,
    load_compiled,
)
from vibesoar_policy.config.sla.vocabulary import (
    OPTIONAL_TYPES,
    REGULATORY_ASSESSMENT_MINUTES,
    at_most,
    upper_bound_minutes,
)
from vibesoar_policy.model import Actor

SINGLE_POLICY_SOURCE = True
ROOT = Path(__file__).resolve().parents[3]
GOLDEN = Path(__file__).parent / "golden" / "sla-2026-11.json"
CONTENT = ROOT / "config" / "sla"
R = RefusalReason
NOW = datetime(2026, 11, 12, 9, 0, tzinfo=UTC)


def documents(**changes: str) -> dict[str, bytes]:
    found = baseline_documents()
    for name, text in changes.items():
        found[name] = text.encode()
    return found


def refusals_of(files: dict[str, bytes]) -> set[tuple[str, R, str | None]]:
    with pytest.raises(ConfigRefusedError) as error:
        compile_sla(files)
    return {(r.path, r.reason, r.guardrail_id) for r in error.value.refusals}


def text(name: str) -> str:
    return baseline_documents()[name].decode()


def test_the_baseline_is_the_golden_snapshot_byte_for_byte() -> None:
    assert compile_baseline().to_json() == GOLDEN.read_text(encoding="utf-8")


def test_the_golden_snapshot_loads_back_and_hashes_the_same() -> None:
    loaded = load_compiled(GOLDEN.read_text(encoding="utf-8"))
    assert loaded == compile_baseline()
    assert loaded.sha256() == compile_baseline().sha256()


def test_vulnerability_days_are_the_code_table_of_before() -> None:
    baseline = compile_baseline()
    for environment, row in code_sla.VULNERABILITY_SLA_DAYS.items():
        for criticality, days in row.items():
            assert baseline.host_days(environment, criticality) == days


def test_the_assignments_are_the_family_choice_of_before() -> None:
    """AN-010: data_breach came after version 1; it has no SLA clock until a version
    assigns one (its clocks are the regimes' deadlines)."""
    baseline = compile_baseline()
    for ticket_type in TicketType:
        if ticket_type in OPTIONAL_TYPES:
            assert baseline.policy_for(ticket_type, Priority.HIGH) is None
            continue
        family = "incident" if ticket_type is TicketType.INCIDENT else "request"
        for priority in Priority:
            policy = baseline.policy_for(ticket_type, priority)
            if family == "request" and priority is Priority.CRITICAL:
                assert policy is None, "there was no request-critical"
            else:
                assert policy is not None
                assert policy.id == f"{family}-{priority.value}"


def test_the_demo_content_is_the_shipped_baseline_byte_for_byte() -> None:
    for name, data in baseline_documents().items():
        assert (CONTENT / f"{name}.yaml").read_bytes() == data, name


def test_the_demo_suite_passes_on_the_baseline() -> None:
    spec = spec_for(ConfigDomainId.SLA)
    files = {p.stem: p.read_bytes() for p in (CONTENT / "tests").glob("*.yaml")}
    result = spec.run_suites(compile_baseline(), spec.load_suites(files))
    assert result.passed
    assert result.cases_total >= 10


def test_the_registry_has_a_spec_for_every_domain() -> None:
    assert [s.domain for s in specs()] == list(ConfigDomainId)
    assert isinstance(spec_for(ConfigDomainId.SLA), SlaSpec)
    sla = spec_for(ConfigDomainId.SLA)
    assert sla.people_impact is False
    assert sla.shadow is not None
    assert spec_for(ConfigDomainId.RBAC).shadow is None


def test_a_missing_priority_is_refused_not_read_as_no_sla() -> None:
    changed = text("assignments").replace(
        "medium: incident-medium, low: incident-low }", "medium: incident-medium }"
    )
    assert changed != text("assignments")
    found = refusals_of(documents(assignments=changed))
    assert ("assignments.ticketTypes.incident.low", R.MISSING_KEY, "G1") in found


def test_an_unknown_ticket_type_and_a_zero_target_are_refused() -> None:
    found = refusals_of(
        documents(
            assignments=text("assignments") + "  phishing: { critical: null, high: null,"
            " medium: null, low: null }\n",
            policies=text("policies").replace("minutes: 30 }", "minutes: 0 }"),
        )
    )
    reasons = {r for _, r, _ in found}
    assert R.UNKNOWN_KEY in reasons
    assert R.INVALID_VALUE in reasons


def test_a_pipeline_key_is_refused_with_g17() -> None:
    found = refusals_of(
        documents(policies=text("policies") + "config.promote: { roles: [analyst_l1] }\n")
    )
    assert any(r is R.PIPELINE_RIGHTS_IN_CODE and g == "G17" for _, r, g in found)


def test_yaml_tricks_are_refused() -> None:
    found = refusals_of(documents(vulnerability="a: &x 1\nb: *x\n"))
    assert {r for _, r, _ in found} & {R.YAML_ANCHOR, R.YAML_ALIAS}


def _assigned(ticket_type: TicketType, priority: Priority, policy_id: str | None) -> CompiledSla:
    base = compile_baseline()
    assignments = {t: dict(m) for t, m in base.assignments.items()}
    assignments[ticket_type][priority] = policy_id
    return replace(base, assignments=assignments)


def _with_policy(policy: Policy) -> CompiledSla:
    base = compile_baseline()
    return replace(base, policies={**base.policies, policy.id: policy})


def _reasons(compiled: CompiledSla) -> set[tuple[R, str | None]]:
    return {(r.reason, r.guardrail_id) for r in guardrails.check_compiled(compiled)}


def test_the_baseline_passes_every_guardrail() -> None:
    assert guardrails.check_compiled(compile_baseline()) == []


def test_sla1_every_ticket_type_has_a_policy() -> None:
    base = compile_baseline()
    assignments = {t: dict(m) for t, m in base.assignments.items()}
    del assignments[TicketType.FINDING]
    found = _reasons(replace(base, assignments=assignments))
    assert (R.TICKET_TYPE_WITHOUT_POLICY, "SLA1") in found
    none_at_all: dict[Priority, str | None] = {p: None for p in Priority}
    assignments[TicketType.FINDING] = none_at_all
    found = _reasons(replace(base, assignments=assignments))
    assert (R.TICKET_TYPE_WITHOUT_POLICY, "SLA1") in found


def test_sla1_a_named_policy_exists_and_has_the_priority() -> None:
    assert (R.UNKNOWN_POLICY, "SLA1") in _reasons(
        _assigned(TicketType.PROBLEM, Priority.LOW, "request-never")
    )
    assert (R.POLICY_PRIORITY_MISMATCH, "SLA1") in _reasons(
        _assigned(TicketType.PROBLEM, Priority.LOW, "request-high")
    )


def test_sla2_a_clock_no_state_can_meet_is_refused() -> None:
    """An access request has no ``contained`` state: incident-high's containment never stops."""
    found = _reasons(_assigned(TicketType.ACCESS_REQUEST, Priority.HIGH, "incident-high"))
    assert (R.TARGET_NEVER_MET, "SLA2") in found


def test_sla2_a_clock_named_twice_is_refused() -> None:
    twice = Policy(
        "request-high",
        "Requests and tasks high",
        Priority.HIGH,
        (Target("resolution", 60, False), Target("resolution", 120, False)),
    )
    assert (R.DUPLICATE_TARGET, "SLA2") in _reasons(_with_policy(twice))


def test_sla3_the_assessment_of_a_high_incident_is_within_the_regulators_clock() -> None:
    base = compile_baseline()
    high = base.policies["incident-high"]
    late = replace(
        high,
        targets=tuple(
            replace(t, minutes=1441) if t.name == "analyst-review" else t for t in high.targets
        ),
    )
    assert (R.REGULATORY_CLOCK_EXCEEDED, "SLA3") in _reasons(_with_policy(late))
    working_days = replace(
        high,
        targets=tuple(
            replace(t, business_hours=True) if t.name == "analyst-review" else t
            for t in high.targets
        ),
    )
    assert (R.REGULATORY_CLOCK_EXCEEDED, "SLA3") in _reasons(_with_policy(working_days))
    none = replace(high, targets=tuple(t for t in high.targets if t.name != "analyst-review"))
    assert (R.ASSESSMENT_TARGET_MISSING, "SLA3") in _reasons(_with_policy(none))


def test_sla3_reads_the_earliest_initial_report_of_the_regimes() -> None:
    """The ceiling in code is not later than any regime's first deadline after discovery."""
    regimes = ROOT / "packages/compliance/src/vibesoar_compliance/data/regimes"
    hours = []
    for path in regimes.glob("*.yaml"):
        for line in path.read_text(encoding="utf-8").splitlines():
            if "anchor: discovered" in line and "unit: hours" in line:
                hours.append(int(line.split("amount:")[1].split(",")[0]))
    assert hours
    assert min(hours) * 60 >= REGULATORY_ASSESSMENT_MINUTES


def test_sla4_a_more_urgent_priority_never_has_more_time() -> None:
    base = compile_baseline()
    critical = base.policies["incident-critical"]
    slow = replace(
        critical,
        targets=tuple(
            replace(t, minutes=90) if t.name == "containment" else t for t in critical.targets
        ),
    )
    assert (R.PRIORITY_ORDER_INVERTED, "SLA4") in _reasons(_with_policy(slow))


def test_sla5_a_more_critical_host_never_has_more_days() -> None:
    base = compile_baseline()
    table = {e: dict(m) for e, m in base.host_days_table.items()}
    table[Environment.PROD][ServiceCriticality.TIER0] = 20
    assert (R.VULNERABILITY_ORDER_INVERTED, "SLA5") in _reasons(
        replace(base, host_days_table=table)
    )
    table = {e: dict(m) for e, m in base.host_days_table.items()}
    table[Environment.PROD][ServiceCriticality.TIER3] = 95
    assert (R.VULNERABILITY_ORDER_INVERTED, "SLA5") in _reasons(
        replace(base, host_days_table=table)
    ), "production never has more days than TEST"
    severity = dict(base.severity_days_table)
    severity[RiskClass.CRITICAL] = 30
    severity[RiskClass.HIGH] = 14
    assert (R.VULNERABILITY_ORDER_INVERTED, "SLA5") in _reasons(
        replace(base, severity_days_table=severity)
    )
    missing: dict[Environment, Mapping[ServiceCriticality, int]] = {
        e: m for e, m in base.host_days_table.items() if e is not Environment.DEV
    }
    assert (R.VULNERABILITY_DAYS_MISSING, "SLA5") in _reasons(
        replace(base, host_days_table=missing)
    )


def test_sla6_pause_states_are_refused_until_clocks_can_pause() -> None:
    changed = text("policies").replace(
        "    name: Requests and tasks high\n",
        "    name: Requests and tasks high\n    pauseStates: [waiting_for_approval]\n",
    )
    found = refusals_of(documents(policies=changed))
    assert (
        "policies.policies.request-high.pauseStates",
        R.PAUSE_NOT_SUPPORTED,
        "SLA6",
    ) in found


def test_load_refuses_a_stored_value_that_breaks_a_guardrail() -> None:
    late = _assigned(TicketType.INCIDENT, Priority.CRITICAL, None)
    with pytest.raises(ConfigRefusedError) as error:
        load_compiled(late.to_json())
    assert any(r.guardrail_id == "SLA3" for r in error.value.refusals)
    with pytest.raises(ConfigRefusedError):
        load_compiled('{"schemaVersion": 1, "extra": true}')


def _suite(body: str) -> suite.SlaSuite:
    return suite.load_suites({"s": f"suite: s\nwhy: test\ncases:\n{body}".encode()})[0]


def test_a_case_is_a_ceiling_a_shorter_target_passes_a_longer_fails() -> None:
    case = _suite(
        "  - { id: c, ticketType: incident, priority: high, atMost: { containment: 60 } }\n"
    )
    base = compile_baseline()
    assert suite.run_suites(base, [case]).passed
    shorter = _shorten("incident-high", "containment", 30)
    assert suite.run_suites(shorter, [case]).passed
    longer = _shorten("incident-high", "containment", 90)
    result = suite.run_suites(longer, [case])
    assert result.failures == (suite.SlaCaseFailure("c", suite.TARGET_TOO_LONG),)


def test_a_case_fails_on_a_missing_clock_and_on_days() -> None:
    cases = _suite(
        "  - { id: clock, ticketType: incident, priority: low, atMost: { analyst-review: 60 } }\n"
        "  - { id: days, hosts: [{ environment: PROD, criticality: tier0 }], atMostDays: 6 }\n"
    )
    failures = suite.run_suites(compile_baseline(), [cases]).failures
    assert {(f.case_id, f.reason) for f in failures} == {
        ("clock", suite.TARGET_MISSING),
        ("days", suite.DAYS_TOO_MANY),
    }


def test_a_case_of_two_kinds_is_refused() -> None:
    with pytest.raises(ConfigRefusedError):
        _suite("  - { id: x, ticketType: incident, priority: low, severity: low, atMostDays: 9 }\n")


def test_removed_and_changed_cases_are_listed() -> None:
    before = _suite(
        "  - { id: a, severity: low, atMostDays: 90 }\n"
        "  - { id: b, severity: low, atMostDays: 90 }\n"
    )
    after = _suite("  - { id: a, severity: low, atMostDays: 80 }\n")
    found = suite.compare_suites([before], [after])
    assert found.removed_case_ids == ("b",)
    assert found.changed_case_ids == ("a",)


def _shorten(policy_id: str, clock: str, minutes: int) -> CompiledSla:
    base = compile_baseline()
    policy = base.policies[policy_id]
    changed = replace(
        policy,
        targets=tuple(
            replace(t, minutes=minutes) if t.name == clock else t for t in policy.targets
        ),
    )
    return _with_policy(changed)


def test_working_minutes_compare_by_their_longest_wall_time() -> None:
    assert upper_bound_minutes(1440, business_hours=False) == 1440
    assert upper_bound_minutes(1440, business_hours=True) == 1440 + 2880
    assert at_most(1440, False, 1440, True)
    assert not at_most(1440, True, 1440, False)


def test_a_shorter_target_is_narrower_and_a_longer_one_wider() -> None:
    base = compile_baseline()
    shorter = impact.structural_diff(base, _shorten("incident-high", "containment", 30))
    assert [(line.path, line.direction) for line in shorter] == [
        ("assignments.ticketTypes.incident.high.containment", ImpactDirection.NARROWER)
    ]
    longer = impact.structural_diff(base, _shorten("incident-high", "containment", 90))
    assert [line.direction for line in longer] == [ImpactDirection.WIDER]
    to_working_days = _with_policy(
        replace(
            base.policies["incident-high"],
            targets=tuple(
                replace(t, business_hours=True) if t.name == "containment" else t
                for t in base.policies["incident-high"].targets
            ),
        )
    )
    assert [line.direction for line in impact.structural_diff(base, to_working_days)] == [
        ImpactDirection.WIDER
    ]
    assert impact.structural_diff(base, base) == []


def test_no_sla_any_more_is_wider_and_a_new_sla_narrower() -> None:
    base = compile_baseline()
    dropped = _assigned(TicketType.PROBLEM, Priority.LOW, None)
    assert {line.direction for line in impact.structural_diff(base, dropped)} == {
        ImpactDirection.WIDER
    }
    request_critical = Policy(
        "request-critical", "Requests critical", Priority.CRITICAL, (Target("resolution", 1440),)
    )
    added = replace(
        _with_policy(request_critical),
        assignments={
            **base.assignments,
            TicketType.SERVICE_REQUEST: {
                **base.assignments[TicketType.SERVICE_REQUEST],
                Priority.CRITICAL: "request-critical",
            },
        },
    )
    assert guardrails.check_compiled(added) == []
    assert {line.direction for line in impact.structural_diff(base, added)} == {
        ImpactDirection.NARROWER
    }


def test_vulnerability_days_lines() -> None:
    base = compile_baseline()
    table = {e: dict(m) for e, m in base.host_days_table.items()}
    table[Environment.PROD][ServiceCriticality.TIER0] = 5
    lines = impact.structural_diff(base, replace(base, host_days_table=table))
    assert [(line.path, line.before, line.after, line.direction) for line in lines] == [
        ("vulnerability.hostDays.PROD.tier0", "7d", "5d", ImpactDirection.NARROWER)
    ]


def _gate_facts(after: CompiledSla) -> ConfigVersionFacts:
    spec = spec_for(ConfigDomainId.SLA)
    report = diff_report(
        spec,
        impact_id="00000000-0000-4000-8000-000000000001",
        version=2,
        against_version=1,
        before=compile_baseline(),
        after=after,
        now=NOW,
    )
    digest = after.sha256()
    return ConfigVersionFacts(
        domain=ConfigDomainId.SLA,
        version=2,
        commit_sha="a" * 40,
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
        justification="Containment of high incidents within 30 minutes (SOC lead).",
        shadow_not_applicable=spec.shadow.reason if spec.shadow else None,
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


ADMIN2 = Actor(user_id="admin2", roles=frozenset({Role.PLATFORM_ADMIN}))


def test_a_shorter_target_is_promoted_without_the_owner_approval() -> None:
    facts = _gate_facts(_shorten("incident-high", "containment", 30))
    assert not owner_approval_needed(facts)
    gate = config_promotion_allowed(ADMIN2, facts, _promote(facts))
    assert gate.allowed, gate.checks
    checks = {c.name: c for c in gate.checks}
    assert checks[ConfigGateCheckName.SHADOW].waived, "no shadow for a domain without one"
    assert checks[ConfigGateCheckName.OWNER_APPROVAL].waived


def test_a_longer_target_needs_the_owner_approval() -> None:
    facts = _gate_facts(_shorten("incident-high", "containment", 90))
    assert owner_approval_needed(facts)
    gate = config_promotion_allowed(ADMIN2, facts, _promote(facts))
    assert not gate.allowed
    assert gate.refusal is ConfigGateRefusal.OWNER_APPROVAL_MISSING


def test_the_author_still_never_promotes() -> None:
    facts = _gate_facts(_shorten("incident-high", "containment", 30))
    admin1 = Actor(user_id="admin1", roles=frozenset({Role.PLATFORM_ADMIN}))
    gate = config_promotion_allowed(admin1, facts, _promote(facts))
    assert gate.refusal is ConfigGateRefusal.OWN_COMMIT


def test_an_emergency_claimed_for_a_longer_target_is_refused() -> None:
    facts = _gate_facts(_shorten("incident-high", "containment", 90))
    confirmed = replace(_promote(facts), emergency=True)
    gate = config_promotion_allowed(ADMIN2, facts, confirmed)
    shadow = next(c for c in gate.checks if c.name is ConfigGateCheckName.SHADOW)
    assert shadow.refusal is ConfigGateRefusal.NOT_AN_EMERGENCY


def test_nothing_is_active_until_bound_and_the_code_table_decides() -> None:
    assert active_sla() is None
    assert code_sla.vulnerability_sla_days(Environment.PROD, ServiceCriticality.TIER0) == 7
    table = {e: dict(m) for e, m in compile_baseline().host_days_table.items()}
    table[Environment.PROD][ServiceCriticality.TIER0] = 5
    with use_sla(replace(compile_baseline(), host_days_table=table)):
        assert code_sla.vulnerability_sla_days(Environment.PROD, ServiceCriticality.TIER0) == 5
    assert active_sla() is None


def _rows(compiled: CompiledSla) -> list[legacy.TableRow]:
    return [
        legacy.TableRow(p.id, p.name, p.priority, p.targets) for p in compiled.policies.values()
    ]


def test_the_seeded_table_matches_the_baseline_and_an_empty_one_does_not() -> None:
    assert legacy.matches_baseline(_rows(compile_baseline()))
    assert not legacy.matches_baseline([]), "an empty table meant no clocks: held"


def test_a_changed_table_holds_the_baseline_and_exports_its_own_documents() -> None:
    rows = _rows(_shorten("incident-high", "containment", 45))
    assert not legacy.matches_baseline(rows)
    files = legacy.table_documents(rows)
    adopted = legacy.adoptable(files, rows)
    assert adopted.policies["incident-high"].target("containment") == Target("containment", 45)
    with pytest.raises(ValueError, match="decide something else"):
        legacy.adoptable(baseline_documents(), rows)
