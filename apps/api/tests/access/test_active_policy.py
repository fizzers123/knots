"""CF-012: the JIT access lookups follow the active ``PolicySet``.

``ticket_allows_sessions`` reads the open incident states, ``approval_requirement`` the
requirement for JIT access that is not auto-approved and ``may_decide`` the decide rule,
all from ``active_policy()``. Tier-0 accounts keep their two approvers (code).
"""

from dataclasses import replace

from vibesoar_api.access.service import (
    TIER0_REQUIREMENT,
    approval_requirement,
    may_decide,
    ticket_allows_sessions,
)
from vibesoar_api.access.targets import TIER0_ROLES, JitRole
from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_policy import BASELINE, Action, active_policy, use_policy
from vibesoar_policy.four_eyes import ApprovalRequirement, ApprovalStep

from .conftest import make_principal

APPROVER = make_principal("pfrei", Role.APPROVER, groups=("ciso-office",))
ONE_ROLE = JitRole.SERVER_ADMIN
"""A PAM role that is not tier-0."""


def test_open_incident_states_come_from_the_active_policy() -> None:
    """The other workflows are not part of the policy."""
    assert ticket_allows_sessions(TicketType.INCIDENT, "contained")
    assert not ticket_allows_sessions(TicketType.INCIDENT, "resolved")
    only_new = replace(BASELINE, open_incident_states=frozenset({"new"}))
    with use_policy(only_new):
        assert not ticket_allows_sessions(TicketType.INCIDENT, "contained")
        assert ticket_allows_sessions(TicketType.INCIDENT, "new")
        assert ticket_allows_sessions(TicketType.THREAT_HUNT, "in_progress")
        assert ticket_allows_sessions(TicketType.ACCESS_REQUEST, "approved")
    assert ticket_allows_sessions(TicketType.INCIDENT, "contained")
    assert active_policy() is BASELINE


def test_the_session_requirement_comes_from_the_active_policy() -> None:
    assert ONE_ROLE not in TIER0_ROLES
    assert approval_requirement(ONE_ROLE) is BASELINE.access_session_requirement
    two_steps = ApprovalRequirement(
        steps=(ApprovalStep(frozenset({Role.APPROVER})), ApprovalStep(frozenset({Role.AUDITOR})))
    )
    with use_policy(replace(BASELINE, access_session_requirement=two_steps)):
        assert approval_requirement(ONE_ROLE) is two_steps
        for role in TIER0_ROLES:
            assert approval_requirement(role) is TIER0_REQUIREMENT
    assert approval_requirement(ONE_ROLE) is BASELINE.access_session_requirement


def test_the_decide_rule_comes_from_the_active_policy() -> None:
    """The clearance still applies when the rule is back."""
    assert may_decide(APPROVER, Classification.INTERNAL)
    rules = {role: dict(row) for role, row in BASELINE.rules.items()}
    del rules[Role.APPROVER][Action.ACCESS_SESSION_DECIDE]
    with use_policy(replace(BASELINE, rules=rules)):
        assert not may_decide(APPROVER, Classification.INTERNAL)
    assert may_decide(APPROVER, Classification.INTERNAL)
    assert not may_decide(APPROVER, Classification.CID)
