"""Role activation (LV-040): defaults, time boxes, conflicts, and four-eyes per person.

The four-eyes part takes one person, ``X``, eligible for **every** role, and every set
of roles ``X`` can hold at once (``reachable_role_sets``). For each four-eyes path ``X``
starts the work (requests, proposes, authors, deploys, asks to enable, writes the
handover) and then tries to finish it in every reachable role set: always denied. A
different person with fitting roles is allowed, so each case is a real decision point.
"""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from vibesoar_contracts.enums import Classification, RiskClass, Role, TicketType
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.roles import RoleConflictRule
from vibesoar_policy import (
    Action,
    Actor,
    ApprovalRecord,
    AutomationFacts,
    Context,
    FlowVersionFacts,
    Reason,
    Resource,
    ResourceKind,
    can,
)
from vibesoar_policy.content_tests import promotion_allowed
from vibesoar_policy.four_eyes import REQUEST_REQUIREMENTS
from vibesoar_policy.model import WAITING_FOR_APPROVAL, ContentTestFacts
from vibesoar_policy.platform_changes import (
    ChangeState,
    PendingChange,
    PlatformChangeKind,
    decide,
    may_apply,
)
from vibesoar_policy.roles import (
    ALWAYS_ACTIVE,
    CONFLICT_MATRIX,
    MIN_DURATION,
    STANDING_ROLES_MAX_UNCONFIRMED,
    STEP_UP_ROLES,
    Activation,
    ActivationRefusal,
    check_activation,
    conflict,
    conflict_free,
    conflicts_with,
    default_duration,
    default_role,
    effective_roles,
    eligible_conflicts,
    max_duration,
    reachable_role_sets,
    standing_roles,
    step_up_fresh,
)

NOW = datetime(2026, 10, 31, 9, 0, tzinfo=UTC)
X = "rkeller"
OTHER = "msteiner"
GROUP = "soc-l2"
EVERY_ROLE = frozenset(Role)
SETS = reachable_role_sets(EVERY_ROLE)
BUSINESS = (Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.APPROVER, Role.SOC_LEAD)


def person(user_id: str, roles: frozenset[Role]) -> Actor:
    """``user_id`` in every team that matters, cleared for CID: only the roles differ."""
    return Actor(
        user_id=user_id,
        roles=roles,
        group_ids=frozenset({GROUP, "network-security", "soc-leads", "platform"}),
        max_classification=Classification.CID,
    )


def x_in_every_role_set() -> list[Actor]:
    return [person(X, roles) for roles in SETS]


def test_default_role_is_the_idp_attribute_when_eligible() -> None:
    eligible = {Role.EMPLOYEE, Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER}
    assert default_role(eligible, "analyst_l2") is Role.ANALYST_L2


@pytest.mark.parametrize("preferred", [None, "", "approver", "root"])
def test_default_role_falls_back_to_the_least_privileged(preferred: str | None) -> None:
    """AN-045: a role that needs step-up never opens by default, even when the IdP names it
    (before: PLATFORM_ADMIN, and APPROVER for the preferred "approver")."""
    assert default_role({Role.SOC_LEAD, Role.ANALYST_L2}, preferred) is Role.ANALYST_L2
    assert default_role({Role.PLATFORM_ADMIN}, preferred) is None
    assert default_role({Role.EMPLOYEE, Role.APPROVER}, preferred) is Role.EMPLOYEE
    assert default_role(set(), preferred) is None


def test_time_boxes() -> None:
    assert max_duration(Role.PLATFORM_ADMIN) == timedelta(hours=4)
    assert default_duration(Role.PLATFORM_ADMIN) == timedelta(hours=4)
    for role in (*BUSINESS, Role.AUDITOR):
        assert max_duration(role) == timedelta(hours=8)
        assert default_duration(role) == timedelta(hours=8)


def test_step_up_roles_are_exactly_r2() -> None:
    assert {
        Role.APPROVER,
        Role.INCIDENT_RESPONDER,
        Role.SOC_LEAD,
        Role.AUDITOR,
        Role.PLATFORM_ADMIN,
    } == STEP_UP_ROLES


def test_conflict_matrix_is_r3() -> None:
    """``case_role_alone`` is in the matrix of a version that configures the case roles
    (AN-020, tests/test_insider.py); version 1 keeps its two rules."""
    for role in Role:
        if role not in (Role.AUDITOR, Role.EMPLOYEE):
            assert conflict(Role.AUDITOR, role) is RoleConflictRule.AUDITOR_ALONE
            assert conflict(role, Role.AUDITOR) is RoleConflictRule.AUDITOR_ALONE
    assert conflict(Role.AUDITOR, Role.EMPLOYEE) is None
    for role in BUSINESS:
        assert conflict(Role.PLATFORM_ADMIN, role) is RoleConflictRule.PLATFORM_ADMIN_SEPARATE
    assert conflict(Role.PLATFORM_ADMIN, Role.EMPLOYEE) is None
    for a in BUSINESS:
        for b in BUSINESS:
            assert conflict(a, b) is None
    assert {e.rule for e in CONFLICT_MATRIX} == set(RoleConflictRule) - {
        RoleConflictRule.CASE_ROLE_ALONE
    }


def test_reachable_sets_never_combine_conflicting_roles() -> None:
    assert all(conflict_free(s) for s in SETS)
    assert frozenset({Role.EMPLOYEE, Role.AUDITOR}) in SETS
    assert frozenset({Role.EMPLOYEE, Role.PLATFORM_ADMIN}) in SETS
    assert frozenset({Role.EMPLOYEE, *BUSINESS}) in SETS
    assert all(s >= ALWAYS_ACTIVE for s in SETS)


def test_eligible_conflicts_of_msteiner() -> None:
    (approver, auditor) = eligible_conflicts({Role.APPROVER, Role.AUDITOR})
    assert (approver.role, approver.conflicts_with) == (Role.APPROVER, frozenset({Role.AUDITOR}))
    assert (auditor.role, auditor.rule) == (Role.AUDITOR, RoleConflictRule.AUDITOR_ALONE)


def _check(
    role: Role,
    active: set[Role],
    *,
    eligible: frozenset[Role] = EVERY_ROLE,
    duration: timedelta = timedelta(hours=1),
    step_up_at: datetime | None = NOW,
) -> ActivationRefusal | None:
    return check_activation(
        role, eligible=eligible, active=active, duration=duration, step_up_at=step_up_at, now=NOW
    ).refusal


def test_activation_refusals() -> None:
    employee = {Role.EMPLOYEE}
    assert _check(Role.APPROVER, employee, eligible=frozenset({Role.ANALYST_L2})) is (
        ActivationRefusal.NOT_ELIGIBLE
    )
    assert _check(Role.EMPLOYEE, employee) is ActivationRefusal.ALWAYS_ACTIVE
    assert _check(Role.ANALYST_L2, {Role.ANALYST_L2}) is ActivationRefusal.ALREADY_ACTIVE
    assert _check(Role.PLATFORM_ADMIN, employee, duration=timedelta(hours=5)) is (
        ActivationRefusal.DURATION_TOO_LONG
    )
    assert _check(Role.ANALYST_L1, employee, duration=MIN_DURATION / 2) is (
        ActivationRefusal.DURATION_TOO_SHORT
    )
    check = check_activation(
        Role.AUDITOR,
        eligible=EVERY_ROLE,
        active={Role.EMPLOYEE, Role.APPROVER},
        duration=timedelta(hours=1),
        step_up_at=NOW,
        now=NOW,
    )
    assert check.refusal is ActivationRefusal.ROLE_CONFLICT
    assert check.conflicts == {Role.APPROVER}
    assert _check(Role.ANALYST_L2, {Role.PLATFORM_ADMIN}) is ActivationRefusal.ROLE_CONFLICT


def test_conflicts_count_the_other_sessions_of_the_person() -> None:
    check = check_activation(
        Role.AUDITOR,
        eligible=EVERY_ROLE,
        active={Role.EMPLOYEE},
        duration=timedelta(hours=1),
        step_up_at=NOW,
        now=NOW,
        elsewhere={Role.APPROVER},
    )
    assert check.refusal is ActivationRefusal.ROLE_CONFLICT
    assert check.conflicts == {Role.APPROVER}
    same_role_elsewhere = check_activation(
        Role.APPROVER,
        eligible=EVERY_ROLE,
        active=set(),
        duration=timedelta(hours=1),
        step_up_at=NOW,
        now=NOW,
        elsewhere={Role.APPROVER},
    )
    assert same_role_elsewhere


@pytest.mark.parametrize("role", sorted(STEP_UP_ROLES))
def test_privileged_roles_need_a_fresh_step_up(role: Role) -> None:
    assert _check(role, set(), step_up_at=None) is ActivationRefusal.STEP_UP_REQUIRED
    stale = NOW - timedelta(minutes=5, seconds=1)
    assert _check(role, set(), step_up_at=stale) is ActivationRefusal.STEP_UP_REQUIRED
    future = NOW + timedelta(seconds=1)
    assert _check(role, set(), step_up_at=future) is ActivationRefusal.STEP_UP_REQUIRED
    assert _check(role, set(), step_up_at=NOW - timedelta(minutes=5)) is None


@pytest.mark.parametrize("role", [Role.ANALYST_L1, Role.ANALYST_L2])
def test_analysts_activate_without_step_up(role: Role) -> None:
    assert _check(role, {Role.EMPLOYEE}, step_up_at=None) is None


def test_step_up_fresh() -> None:
    assert not step_up_fresh(None, NOW)
    assert step_up_fresh(NOW, NOW)


def _activation(role: Role, minutes_ago: int, minutes_left: int = 60) -> Activation:
    return Activation(
        role, NOW - timedelta(minutes=minutes_ago), NOW + timedelta(minutes=minutes_left)
    )


def test_effective_roles_are_active_and_eligible() -> None:
    """A role removed in the IdP no longer counts its activation; an expired activation no
    longer counts, whatever the database says."""
    eligible = frozenset({Role.EMPLOYEE, Role.ANALYST_L2, Role.INCIDENT_RESPONDER})
    activations = [_activation(Role.ANALYST_L2, 30), _activation(Role.INCIDENT_RESPONDER, 10)]
    assert effective_roles(eligible, activations, NOW) == eligible
    assert effective_roles(eligible - {Role.INCIDENT_RESPONDER}, activations, NOW) == {
        Role.EMPLOYEE,
        Role.ANALYST_L2,
    }
    expired = [_activation(Role.ANALYST_L2, 30, minutes_left=0)]
    assert effective_roles(eligible, expired, NOW) == {Role.EMPLOYEE}


def test_effective_roles_ignore_a_later_conflicting_activation() -> None:
    eligible = EVERY_ROLE
    racing = [_activation(Role.APPROVER, 10), _activation(Role.AUDITOR, 5)]
    assert effective_roles(eligible, racing, NOW) == {Role.EMPLOYEE, Role.APPROVER}
    racing = [_activation(Role.AUDITOR, 10), _activation(Role.APPROVER, 5)]
    assert effective_roles(eligible, racing, NOW) == {Role.EMPLOYEE, Role.AUDITOR}


def test_conflicts_with() -> None:
    assert conflicts_with(Role.AUDITOR, {Role.EMPLOYEE, Role.APPROVER}) == {Role.APPROVER}
    assert conflicts_with(Role.AUDITOR, {Role.AUDITOR}) == frozenset()


def _denied_for_x_in_every_set(
    action: Action, resource: Resource, context: Context | None = None
) -> None:
    """Four-eyes: no path is passed by switching roles (R4)."""
    for actor in x_in_every_role_set():
        decision = can(actor, action, resource, context)
        assert not decision, (sorted(actor.roles), decision)


REQUEST_TYPES = sorted(t for t, r in REQUEST_REQUIREMENTS.items() if r.steps)


def _request(ticket_type: TicketType, **people: str) -> Resource:
    state = "assessing" if ticket_type is TicketType.SECURITY_EXCEPTION else WAITING_FOR_APPROVAL
    base = Resource(
        kind=ResourceKind.TICKET,
        id="SVC-REQ-10001",
        ticket_type=ticket_type,
        state=state,
        classification=Classification.CONFIDENTIAL,
        assignment_group_id=GROUP,
        requester_id="jmeier",
        data_owner_id=OTHER,
    )
    return replace(
        base,
        requester_id=people.get("requester_id", base.requester_id),
        creator_id=people.get("creator_id"),
        requested_for_id=people.get("requested_for_id"),
        data_owner_id=people.get("data_owner_id", base.data_owner_id),
    )


@pytest.mark.parametrize("ticket_type", REQUEST_TYPES)
@pytest.mark.parametrize("party", ["requester_id", "creator_id", "requested_for_id"])
def test_a_request_is_never_decided_by_its_party(ticket_type: TicketType, party: str) -> None:
    """X is the requester (or creator, or the person it is for) and even the data owner."""
    resource = _request(ticket_type, **{party: X, "data_owner_id": X})
    _denied_for_x_in_every_set(Action.TICKET_DECIDE, resource)
    assert can(
        person(OTHER, frozenset({Role.APPROVER})), Action.TICKET_DECIDE, _request(ticket_type)
    )


def test_a_routed_access_request_is_never_decided_by_its_requester() -> None:
    resource = replace(
        _request(TicketType.ACCESS_REQUEST, requester_id=X), step_assignees=(X, "nammann")
    )
    _denied_for_x_in_every_set(Action.TICKET_DECIDE, resource)


@pytest.mark.parametrize("risk", [RiskClass.MEDIUM, RiskClass.HIGH, RiskClass.CRITICAL])
def test_an_action_run_is_never_approved_by_its_requester(risk: RiskClass) -> None:
    run = Resource(
        kind=ResourceKind.ACTION_RUN,
        id="run-1",
        ticket_id="SEC-INC-48213",
        classification=Classification.CONFIDENTIAL,
        assignment_group_id=GROUP,
        risk_class=risk,
        state=WAITING_FOR_APPROVAL,
        requester_id=X,
    )
    _denied_for_x_in_every_set(Action.ACTION_RUN_DECIDE, run)
    other = person(OTHER, frozenset({Role.INCIDENT_RESPONDER}))
    assert can(other, Action.ACTION_RUN_DECIDE, replace(run, requester_id="pfrei"))


def test_one_person_never_fills_two_steps_whatever_role_they_switch_to() -> None:
    """X approved step 1 as incident responder, then switches to approver for step 2."""
    run = Resource(
        kind=ResourceKind.ACTION_RUN,
        id="run-2",
        ticket_id="SEC-INC-48213",
        classification=Classification.CONFIDENTIAL,
        assignment_group_id=GROUP,
        risk_class=RiskClass.CRITICAL,
        state=WAITING_FOR_APPROVAL,
        requester_id="pfrei",
    )
    step_one = Context(approvals=(ApprovalRecord(step=1, approver_id=X, approved=True),))
    _denied_for_x_in_every_set(Action.ACTION_RUN_DECIDE, run, step_one)
    second = can(person(OTHER, frozenset({Role.APPROVER})), Action.ACTION_RUN_DECIDE, run, step_one)
    assert second
    assert second.step == 2


def test_jit_access_is_never_approved_by_its_requester() -> None:
    access = Resource(
        kind=ResourceKind.ACCESS_SESSION,
        id="session-1",
        ticket_id="SEC-INC-48213",
        classification=Classification.CONFIDENTIAL,
        assignment_group_id=GROUP,
        state=WAITING_FOR_APPROVAL,
        requester_id=X,
    )
    _denied_for_x_in_every_set(Action.ACCESS_SESSION_DECIDE, access)
    other = person(OTHER, frozenset({Role.APPROVER}))
    assert can(other, Action.ACCESS_SESSION_DECIDE, replace(access, requester_id="pfrei"))


def test_a_platform_change_is_never_approved_or_applied_by_its_proposer() -> None:
    change = PendingChange("chg-1", PlatformChangeKind.ROLES, "user:avogel", requested_by=X)
    for actor in x_in_every_role_set():
        assert not decide(actor, change, approve=True)[0]
    self_approved = replace(
        change,
        state=ChangeState.APPROVED,
        approvals=(ApprovalRecord(step=1, approver_id=X, approved=True),),
    )
    for actor in x_in_every_role_set():
        assert not may_apply(actor, self_approved)
    admin2 = person("admin2", frozenset({Role.PLATFORM_ADMIN}))
    decision, approved = decide(admin2, change, approve=True)
    assert decision
    assert may_apply(person(X, frozenset({Role.PLATFORM_ADMIN})), approved)


def test_a_classification_downgrade_is_never_decided_or_applied_by_its_proposer() -> None:
    proposal = Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-47702",
        ticket_type=TicketType.INCIDENT,
        state=WAITING_FOR_APPROVAL,
        classification=Classification.CID,
        assignment_group_id=GROUP,
        requester_id=X,
        data_owner_id=X,
    )
    _denied_for_x_in_every_set(Action.TICKET_RECLASSIFY_DECIDE, proposal)
    own = Context(
        approvals=(ApprovalRecord(step=1, approver_id=X, approved=True),),
        new_classification=Classification.INTERNAL,
    )
    _denied_for_x_in_every_set(
        Action.TICKET_RECLASSIFY, replace(proposal, state="in_progress"), own
    )


VERSION = FlowVersionFacts(
    author_id=X,
    author_is_platform_admin=True,
    status=FlowVersionStatus.IN_TEST,
    commit_sha="a" * 40,
    notebook_sha256="b" * 64,
    test_sha256="c" * 64,
    test_passed=True,
    tests_run=4,
    coverage_percent=100.0,
    contributor_ids=frozenset({X}),
    contributors_are_admins=True,
    clean_test_run=True,
    deployed_by="admin1",
    content_tests=ContentTestFacts(version=1),
)
CONFIRMED = Context(
    confirmed_commit_sha="a" * 40,
    confirmed_notebook_sha256="b" * 64,
    confirmed_test_sha256="c" * 64,
    reviewed_shadow_run_ids=frozenset(),
)


@pytest.mark.parametrize(
    "facts",
    [
        VERSION,
        replace(VERSION, author_id="admin1", contributor_ids=frozenset({"admin1", X})),
        replace(VERSION, author_id="admin1", contributor_ids=frozenset({"admin1"}), deployed_by=X),
    ],
    ids=["author", "contributor", "deployer"],
)
def test_a_flow_version_is_never_promoted_by_its_author_or_deployer(
    facts: FlowVersionFacts,
) -> None:
    version = Resource(kind=ResourceKind.FLOW_VERSION, id="flow:1", flow_version=facts)
    _denied_for_x_in_every_set(Action.FLOW_PROMOTE, version, CONFIRMED)
    for actor in x_in_every_role_set():
        assert not promotion_allowed(actor, version, CONFIRMED).allowed
    admin2 = person("admin2", frozenset({Role.PLATFORM_ADMIN}))
    assert can(admin2, Action.FLOW_PROMOTE, version, CONFIRMED)


def test_an_automation_is_never_switched_on_by_who_asked_for_it() -> None:
    rule = Resource(
        kind=ResourceKind.AUTOMATION_RULE,
        id="isolate-on-ransomware",
        automation=AutomationFacts(
            requires_approval=True,
            max_risk_class=RiskClass.HIGH,
            enabled=False,
            enable_requested_by=X,
        ),
    )
    _denied_for_x_in_every_set(Action.AUTOMATION_ENABLE, rule)
    kzimmermann = person("kzimmermann", frozenset({Role.SOC_LEAD}))
    assert can(kzimmermann, Action.AUTOMATION_ENABLE, rule)


def test_a_shift_handover_is_never_acknowledged_by_its_author() -> None:
    handover = Resource(kind=ResourceKind.SHIFT_HANDOVER, assignment_group_id=GROUP, creator_id=X)
    _denied_for_x_in_every_set(Action.SHIFT_HANDOVER_ACKNOWLEDGE, handover)
    other = person("pfrei", frozenset({Role.ANALYST_L2}))
    assert can(other, Action.SHIFT_HANDOVER_ACKNOWLEDGE, handover)


def test_every_decision_reason_of_these_paths_names_the_person() -> None:
    """The reasons the four-eyes paths deny with are about people, not roles: otherwise no
    rule for the role, or (platform_admin) no business data at all."""
    resource = _request(TicketType.SERVICE_REQUEST, requester_id=X)
    reasons = {can(a, Action.TICKET_DECIDE, resource).reason for a in x_in_every_role_set()}
    assert reasons <= {Reason.SELF_APPROVAL, Reason.NO_RULE, Reason.CLASSIFICATION}
    assert Reason.SELF_APPROVAL in reasons


def test_standing_roles_need_a_recent_idp_confirmation() -> None:
    """Background authority and the IdP (review RR-3)."""
    now = datetime(2026, 10, 31, 12, tzinfo=UTC)
    held = ["employee", "soc_lead"]
    assert standing_roles(held, None, now) == {"employee", "soc_lead"}
    recent = now - STANDING_ROLES_MAX_UNCONFIRMED
    assert standing_roles(held, recent, now) == {"employee", "soc_lead"}
    stale = recent - timedelta(seconds=1)
    assert standing_roles(held, stale, now) == {"employee"}
    assert standing_roles(["soc_lead"], stale, now) == frozenset()
