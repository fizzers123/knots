"""AN-040: the guardrail sweep's ``granted`` applies the floor of ``PolicySet.work_scope``
(ADR 0028 PD7, AN-015), as the engine does.

The sweep's actors are members of a synthetic team, never of a bound group
(``groupBoundApprovers``). So an ``approver`` among them works no breach: the engine says so
through the floor, and ``only_granted`` now says so too. An engine that lost the floor
grants an approver of any team the breach work, and the sweep catches it. With the floor
removed from ``granted`` (the mutation check of AN-040) the second test fails: the sweep
then counts the role's row as the grant and passes such an engine.
"""

from functools import cache
from pathlib import Path

import pytest

from vibesoar_contracts.enums import Role, TicketType
from vibesoar_policy import engine
from vibesoar_policy.config.compiler import compile_rbac
from vibesoar_policy.config.sweep import Invariant, guardrail_sweep
from vibesoar_policy.config.vocabulary import work_by_type_actions
from vibesoar_policy.model import Subject
from vibesoar_policy.policy_set import PolicySet, Scope

SINGLE_POLICY_SOURCE = True
"""Each test names the version it decides under (the demo's next one)."""

NEXT = Path(__file__).resolve().parents[3] / "config" / "rbac" / "next"


@cache
def next_policy() -> PolicySet:
    return compile_rbac({p.stem: p.read_bytes() for p in sorted(NEXT.glob("*.yaml"))}).policy


def test_the_next_version_names_breach_work_for_approver_and_binds_the_dpo_teams() -> None:
    policy = next_policy()
    assert policy.work_type_rules[Role.APPROVER][TicketType.DATA_BREACH] is Scope.WORK
    assert policy.group_bound_approvers == {"dpo-ch", "dpo-eu"}
    assert policy.work_scope(Role.APPROVER, TicketType.DATA_BREACH, {"dpo-ch"}) is Scope.WORK
    assert policy.work_scope(Role.APPROVER, TicketType.DATA_BREACH, {"ciso-office"}) is None


def test_the_sweep_passes_on_the_next_version_with_the_floor() -> None:
    result = guardrail_sweep(next_policy())
    assert result.passed, [f.to_json() for f in result.failures]


def test_the_sweep_catches_an_engine_without_the_floor(monkeypatch: pytest.MonkeyPatch) -> None:
    """The leaks are the breach work an approver of any team would gain (the failures are
    capped at MAX_FAILURES, so a subset of them)."""

    def no_floor(subject: Subject, role: Role, ticket_type: TicketType) -> Scope | None:
        del subject
        return next_policy().work_type_rules.get(role, {}).get(ticket_type)

    monkeypatch.setattr(engine, "_work_scope", no_floor)
    result = guardrail_sweep(next_policy())

    assert not result.passed
    leaks = {
        (f.action, f.ticket_type)
        for f in result.failures
        if f.invariant is Invariant.ONLY_GRANTED and Role.APPROVER in f.roles
    }
    assert leaks, [f.to_json() for f in result.failures]
    assert {ticket_type for _, ticket_type in leaks} == {TicketType.DATA_BREACH}
    assert {action for action, _ in leaks} <= work_by_type_actions(TicketType.DATA_BREACH)
