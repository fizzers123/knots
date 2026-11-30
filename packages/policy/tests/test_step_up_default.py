"""AN-045: a role that needs step-up never opens by default at sign-in.

- Per step-up role, under the shipped version and the demo's analyst version
  (``config/rbac/next``): a person whose only eligible business role it is starts with it
  inactive, also when the IdP's ``knots_default_role`` names it.
- Code, not content: a version that empties ``stepUp`` still never opens the step-up
  floor or a case role by default.
- The sweep: sbrunner and the four DPOs right after sign-in, over every action on a
  synthetic grid, decide nothing and read nothing an ``employee`` of the same team does not;
  after activating ``approver`` their decisions pass.
"""

from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from functools import cache
from itertools import product
from pathlib import Path

import pytest

from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_policy.active import active_policy, use_policy
from vibesoar_policy.baseline import BASELINE
from vibesoar_policy.config.compiler import compile_rbac
from vibesoar_policy.config.vocabulary import STEP_UP_FLOOR
from vibesoar_policy.engine import ACTION_KINDS, can
from vibesoar_policy.model import TICKET_BOUND_KINDS, Action, Actor, Resource, decision_state
from vibesoar_policy.policy_set import LATE_ROLES, PolicySet
from vibesoar_policy.roles import (
    NEVER_DEFAULT,
    Activation,
    default_role,
    effective_roles,
    may_be_default,
)

SINGLE_POLICY_SOURCE = True
"""Each test names the versions it decides under."""

NEXT = Path(__file__).resolve().parents[3] / "config" / "rbac" / "next"
NOW = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
HOURS = timedelta(hours=8)
OTHER = "requester-x"

PEOPLE = (
    ("nmarti", "dpo-ch"),
    ("abrunold", "dpo-ch"),
    ("lschmit", "dpo-eu"),
    ("pwagner", "dpo-eu"),
    ("sbrunner", "ciso-office"),
)
"""The realm's ``approver``-only people (``infra/keycloak``, ``seed/demo/org.py``)."""


@cache
def next_policy() -> PolicySet:
    return compile_rbac({p.stem: p.read_bytes() for p in sorted(NEXT.glob("*.yaml"))}).policy


def versions() -> list[tuple[str, PolicySet]]:
    return [("shipped", BASELINE), ("analyst", next_policy())]


def step_up_cases() -> list[tuple[str, Role]]:
    return [(name, role) for name, policy in versions() for role in sorted(policy.step_up_roles)]


def test_the_floor_and_the_case_roles_are_never_default() -> None:
    assert STEP_UP_FLOOR <= NEVER_DEFAULT
    assert LATE_ROLES <= NEVER_DEFAULT
    for _, policy in versions():
        assert policy.step_up_roles >= STEP_UP_FLOOR
        configured_case_roles = LATE_ROLES & set(policy.role_order)
        assert configured_case_roles <= policy.step_up_roles


@pytest.mark.parametrize(("version", "role"), step_up_cases())
def test_a_person_whose_only_role_needs_step_up_signs_in_with_it_inactive(
    version: str, role: Role
) -> None:
    """The analyst roles stay the default when a step-up role is also eligible."""
    policy = dict(versions())[version]
    with use_policy(policy):
        assert not may_be_default(role)
        for preferred in (None, role.value):
            assert default_role({role}, preferred) is None, (role, preferred)
            assert default_role({Role.EMPLOYEE, role}, preferred) is Role.EMPLOYEE
            assert default_role({Role.ANALYST_L2, role}, preferred) is Role.ANALYST_L2
        assert effective_roles({role}, (), NOW) == frozenset()


@pytest.mark.parametrize("version", ["shipped", "analyst"])
def test_the_roles_without_step_up_still_open_by_default(version: str) -> None:
    policy = dict(versions())[version]
    with use_policy(policy):
        free = [r for r in policy.role_order if r not in policy.step_up_roles]
        assert free == [Role.EMPLOYEE, Role.ANALYST_L1, Role.ANALYST_L2]
        for role in free:
            assert default_role({role}) is role
            assert default_role({role, Role.SOC_LEAD}, role.value) is role


def test_no_content_makes_a_step_up_role_the_default() -> None:
    """A version without ``stepUp`` (the guardrails refuse it; code decides anyway) and
    with the order reversed: the floor and the case roles still never open."""
    emptied = replace(
        next_policy(), step_up_roles=frozenset(), role_order=next_policy().role_order[::-1]
    )
    with use_policy(emptied):
        for role in sorted(NEVER_DEFAULT & set(emptied.role_order)):
            assert default_role({role}, role.value) is None, role
        assert default_role({Role.ANALYST_L1, Role.ANALYST_L2}) is Role.ANALYST_L2


def signed_in_roles() -> frozenset[Role]:
    """The roles of sbrunner and the DPOs right after sign-in, for the sweep."""
    eligible = frozenset({Role.APPROVER})
    default = default_role(eligible)
    opened = [Activation(default, NOW, NOW + HOURS)] if default is not None else []
    return effective_roles(eligible, opened, NOW)


def grid(action: Action, user_id: str, team: str) -> Iterator[Resource]:
    """Every kind of the action; ticket-bound kinds over every type and classification,
    unrelated, of the person's team, assigned, and with a step routed to them."""
    for kind in sorted(ACTION_KINDS.get(action, frozenset())):
        types: list[TicketType | None] = list(TicketType) if kind in TICKET_BOUND_KINDS else [None]
        for ticket_type, level in product(types, Classification):
            base = Resource(
                kind=kind,
                id="SEC-INC-1",
                ticket_id="SEC-INC-1",
                ticket_type=ticket_type,
                state=decision_state(ticket_type),
                classification=level,
                assignment_group_id="other-team",
                requester_id=OTHER,
                creator_id=OTHER,
                data_owner_id=OTHER,
            )
            yield base
            yield replace(base, assignment_group_id=team)
            yield replace(base, assignee_id=user_id)
            yield replace(base, approver_ids=frozenset({user_id}), step_assignees=(user_id, OTHER))


def actor(user_id: str, team: str, roles: frozenset[Role]) -> Actor:
    return Actor(
        user_id=user_id,
        roles=roles,
        group_ids=frozenset({team}),
        max_classification=Classification.CONFIDENTIAL,
    )


DECISIONS = frozenset(a for a in Action if "decide" in a.value or "approve" in a.value)


@pytest.mark.parametrize("version", ["shipped", "analyst"])
@pytest.mark.parametrize(("user_id", "team"), PEOPLE)
def test_a_fresh_sign_in_of_an_approver_only_person_holds_nothing_beyond_an_employee(
    version: str, user_id: str, team: str
) -> None:
    """After activating approver (with its step-up), their decisions pass. A group-bound
    DPO (the analyst version) decides only the breach steps naming their team, which
    ``decided`` counts; everyone else decides the request too."""
    with use_policy(dict(versions())[version]):
        roles = signed_in_roles()
        assert roles == frozenset()
        fresh = actor(user_id, team, roles)
        employee = actor(user_id, team, frozenset({Role.EMPLOYEE}))
        activated = actor(user_id, team, frozenset({Role.APPROVER}))
        decided = 0
        for action in Action:
            for resource in grid(action, user_id, team):
                answer = can(fresh, action, resource)
                if action in DECISIONS:
                    assert not answer.allowed, (action, resource.kind, resource.ticket_type)
                    decided += can(activated, action, resource).allowed
                elif answer.allowed:
                    assert can(employee, action, resource).allowed, (action, resource.kind)
        assert decided > 0
        ticket = Resource(
            kind=next(iter(ACTION_KINDS[Action.TICKET_DECIDE])),
            id="SVC-REQ-1",
            ticket_type=TicketType.SERVICE_REQUEST,
            state=decision_state(TicketType.SERVICE_REQUEST),
            assignment_group_id="service-desk",
            requester_id=OTHER,
            creator_id=OTHER,
        )
        assert not can(fresh, Action.TICKET_DECIDE, ticket).allowed
        bound = team in active_policy().group_bound_approvers
        assert can(activated, Action.TICKET_DECIDE, ticket).allowed is not bound
