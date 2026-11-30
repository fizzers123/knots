"""CF-011: the guardrail suite, a sweep over every reachable role set x action x
synthetic resource (ADR 0017 section 3).

It passes on the baseline, in well under 30 s, with more than half a million decisions.
Candidates that break an invariant (built directly as a ``PolicySet``, past the compiler)
are caught with the guardrail that holds it. What only code decides (canary items,
watches, clearance, four-eyes parties) cannot be broken by a ``PolicySet`` at all.
"""

import time
from dataclasses import replace
from datetime import timedelta

import pytest

from vibesoar_contracts.enums import Role
from vibesoar_policy import BASELINE
from vibesoar_policy.config.compiler import compile_baseline
from vibesoar_policy.config.refusals import Guardrail
from vibesoar_policy.config.sweep import Invariant, guardrail_sweep
from vibesoar_policy.model import Action
from vibesoar_policy.policy_set import ApprovalRequirement, ApprovalStep, PolicySet, Scope

SINGLE_POLICY_SOURCE = True
"""The sweep takes its policy as an argument: run once, not once per source."""

LIMIT_SECONDS = 30


def _grant(policy: PolicySet, role: Role, action: Action, scope: Scope) -> PolicySet:
    rules = {r: dict(row) for r, row in policy.rules.items()}
    rules[role][action] = scope
    return replace(policy, rules=rules)


@pytest.mark.serial
def test_the_sweep_passes_on_the_baseline_in_under_30_seconds() -> None:
    started = time.monotonic()
    result = guardrail_sweep(compile_baseline().policy)
    elapsed = time.monotonic() - started
    assert result.passed, [f.to_json() for f in result.failures[:5]]
    assert result.failure_count == 0
    assert result.decisions > 500_000
    assert elapsed < LIMIT_SECONDS


def test_the_sweep_passes_on_the_code_tables() -> None:
    assert guardrail_sweep(BASELINE).passed


@pytest.mark.parametrize(
    ("policy", "invariant"),
    [
        (
            _grant(BASELINE, Role.PLATFORM_ADMIN, Action.TICKET_READ, Scope.GLOBAL),
            Invariant.ADMIN_ADDS_NO_BUSINESS_DATA,
        ),
        (
            _grant(BASELINE, Role.PLATFORM_ADMIN, Action.SIGNAL_READ, Scope.GLOBAL),
            Invariant.ADMIN_ADDS_NO_BUSINESS_DATA,
        ),
        (
            _grant(BASELINE, Role.AUDITOR, Action.TICKET_COMMENT, Scope.GLOBAL),
            Invariant.AUDITOR_ADDS_NO_MUTATION,
        ),
        (
            _grant(BASELINE, Role.AUDITOR, Action.TICKET_UPDATE, Scope.GLOBAL),
            Invariant.AUDITOR_ADDS_NO_MUTATION,
        ),
        (
            _grant(BASELINE, Role.EMPLOYEE, Action.TICKET_READ, Scope.GLOBAL),
            Invariant.PORTAL_NAMED_ONLY,
        ),
        (
            _grant(BASELINE, Role.EMPLOYEE, Action.SIGNAL_READ, Scope.GLOBAL),
            Invariant.PORTAL_NAMED_ONLY,
        ),
        (
            _grant(BASELINE, Role.ANALYST_L1, Action.CID_REVEAL, Scope.GLOBAL),
            Invariant.REVEAL_AT_MOST_INVOLVED,
        ),
        (replace(BASELINE, step_up_roles=frozenset({Role.APPROVER})), Invariant.STEP_UP_FLOOR),
        (
            replace(
                BASELINE,
                max_duration={**BASELINE.max_duration, Role.PLATFORM_ADMIN: timedelta(hours=8)},
            ),
            Invariant.DURATION_CEILING,
        ),
        (
            replace(
                BASELINE, roles_with_need_to_know=BASELINE.roles_with_need_to_know | {Role.AUDITOR}
            ),
            Invariant.NEED_TO_KNOW_CEILING,
        ),
    ],
    ids=lambda value: value.value if isinstance(value, Invariant) else "candidate",
)
def test_a_candidate_that_breaks_an_invariant_is_caught(
    policy: PolicySet, invariant: Invariant
) -> None:
    result = guardrail_sweep(policy)
    assert not result.passed
    assert invariant in {f.invariant for f in result.failures}
    assert result.by_guardrail
    assert sum(result.by_guardrail.values()) == result.failure_count


def test_without_the_base_conflicts_the_role_sets_break_g6_and_g7() -> None:
    found = {f.invariant for f in guardrail_sweep(replace(BASELINE, conflict_matrix=())).failures}
    assert {Invariant.AUDITOR_ALONE, Invariant.ADMIN_NEVER_WITH_BUSINESS_ROLE} <= found


def test_a_failure_names_enums_only() -> None:
    result = guardrail_sweep(
        _grant(BASELINE, Role.PLATFORM_ADMIN, Action.TICKET_READ, Scope.GLOBAL)
    )
    failure = next(
        f for f in result.failures if f.invariant is Invariant.ADMIN_ADDS_NO_BUSINESS_DATA
    )
    assert failure.guardrail is Guardrail.G6
    assert set(failure.to_json()) == {
        "invariant",
        "guardrail",
        "roles",
        "action",
        "kind",
        "ticketType",
        "classification",
        "relation",
        "canary",
        "linked",
    }


def test_four_eyes_parties_cannot_be_made_approvers_by_a_policy_set() -> None:
    """Even a candidate whose steps take any role keeps requester, creator and the person
    a request is for from deciding (code, G4): the sweep finds no party deciding."""
    anyone = ApprovalRequirement(steps=(ApprovalStep(frozenset(Role)),))
    wide = replace(
        BASELINE,
        request_requirements=dict.fromkeys(BASELINE.request_requirements, anyone),
        access_session_requirement=anyone,
    )
    result = guardrail_sweep(wide)
    assert Invariant.PARTY_NEVER_DECIDES not in {f.invariant for f in result.failures}


def test_canary_items_stay_read_only_whatever_the_policy_grants() -> None:
    """G8 is code: granting every action on every role leaves canary items read only. The
    grants themselves break G6, G7 and G9, so the sweep fails, never on these invariants."""
    rules = {role: dict.fromkeys(Action, Scope.GLOBAL) for role in Role}
    result = guardrail_sweep(replace(BASELINE, rules=rules))
    assert not result.passed
    assert Invariant.CANARY_READ_ONLY not in {f.invariant for f in result.failures}
    assert Invariant.WATCH_GRANTS_NOTHING not in {f.invariant for f in result.failures}
    assert Invariant.MENTION_GRANTS_NOTHING not in {f.invariant for f in result.failures}
