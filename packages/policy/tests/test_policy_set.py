"""CF-010: one frozen ``PolicySet`` for every rule table, read through ``active_policy()``.

- the golden snapshot is the canonical JSON of ``BASELINE``, byte for byte, and loads back
  to an equal ``PolicySet``;
- every module name of a table is an alias of a ``BASELINE`` field;
- a ``PolicySet`` passed with ``use_policy`` changes the decisions of every module that
  reads a table, and ``BASELINE`` is back afterwards, also after an exception and across
  ``asyncio`` tasks.
"""

import asyncio
import hashlib
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType, ModuleType

import pytest
from pydantic import JsonValue, ValidationError

from vibesoar_contracts.enums import Classification, Priority, RiskClass, Role, TicketType
from vibesoar_policy import (
    BASELINE,
    Action,
    Actor,
    PolicySet,
    Reason,
    Resource,
    ResourceKind,
    active_policy,
    can,
    engine,
    four_eyes,
    jit,
    need_to_know,
    roles,
    use_policy,
)
from vibesoar_policy.engine import SOC_ROLES, Scope, globally_read_types
from vibesoar_policy.four_eyes import (
    ApprovalRequirement,
    ApprovalStep,
    requirement_for,
    requirement_for_action,
    requirement_for_request,
)
from vibesoar_policy.jit import EntityLink, JitOutcome, JitReason, JitRequest, JitTicket
from vibesoar_policy.model import WAITING_FOR_APPROVAL
from vibesoar_policy.need_to_know import HR_GRANT
from vibesoar_policy.policy_set import PolicySnapshot

GOLDEN = Path(__file__).parent / "golden" / "policy-2026-11.json"

ALIASES: list[tuple[ModuleType, str, str]] = [
    (engine, "RULES", "rules"),
    (engine, "TYPE_READ_RULES", "type_read_rules"),
    (engine, "ROLE_MAX_RISK", "role_max_risk"),
    (engine, "PORTAL_TYPES", "portal_types"),
    (four_eyes, "ACTION_REQUIREMENTS", "action_requirements"),
    (four_eyes, "BLAST_RADIUS_STEP", "blast_radius_step"),
    (four_eyes, "REQUEST_REQUIREMENTS", "request_requirements"),
    (four_eyes, "ROUTED_REQUIREMENTS", "routed_requirements"),
    (four_eyes, "ACCESS_SESSION_REQUIREMENT", "access_session_requirement"),
    (four_eyes, "RECLASSIFY_DOWNGRADE_REQUIREMENT", "reclassify_downgrade_requirement"),
    (four_eyes, "PLATFORM_REQUIREMENT", "platform_requirement"),
    (roles, "ROLE_ORDER", "role_order"),
    (roles, "STEP_UP_ROLES", "step_up_roles"),
    (roles, "MAX_DURATION", "max_duration"),
    (roles, "CONFLICT_MATRIX", "conflict_matrix"),
    (roles, "STANDING_ROLES_MAX_UNCONFIRMED", "standing_roles_max_unconfirmed"),
    (jit, "OPEN_INCIDENT_STATES", "open_incident_states"),
    (jit, "AUTO_APPROVE_PRIORITIES", "auto_approve_priorities"),
    (jit, "DEFAULT_AUTO_APPROVE_ROLES", "auto_approve_roles"),
    (need_to_know, "ROLES_WITH_NEED_TO_KNOW", "roles_with_need_to_know"),
]
NO_MODULE_TABLE = frozenset(
    {
        "work_type_rules",
        "reveal_type_rules",
        "group_bound_approvers",
        "breach_requirements",
        "insider_requirements",
        "legal_hold_release_requirement",
    }
)
"""The tables of AN-010 (ADR 0028 PD7), AN-020 (ADR 0029) and AN-046 were never module tables in
code: content only."""

AUDITOR = Actor(user_id="auditor1", roles=frozenset({Role.AUDITOR}))
INCIDENT = Resource(
    kind=ResourceKind.TICKET,
    id="SEC-INC-48213",
    ticket_type=TicketType.INCIDENT,
    state="contained",
    assignment_group_id="soc-l2",
)
NO_AUDITOR_TICKETS = replace(
    BASELINE,
    rules={
        **BASELINE.rules,
        Role.AUDITOR: {
            a: s for a, s in BASELINE.rules[Role.AUDITOR].items() if a is not Action.TICKET_READ
        },
    },
)
"""``BASELINE`` without the auditor's ``ticket.read``: a narrowing that changes a decision."""


def _auditor_reads() -> bool:
    return bool(can(AUDITOR, Action.TICKET_READ, INCIDENT))


def test_golden_snapshot_is_the_canonical_json_of_baseline_byte_for_byte() -> None:
    assert GOLDEN.read_bytes() == BASELINE.to_json().encode()
    assert hashlib.sha256(GOLDEN.read_bytes()).hexdigest() == BASELINE.sha256()


def test_golden_snapshot_loads_back_to_baseline() -> None:
    loaded = PolicySet.from_json(GOLDEN.read_bytes())
    assert loaded == BASELINE
    assert loaded.to_json() == BASELINE.to_json()


def test_golden_snapshot_carries_the_rows_of_cn_001_and_ly_001() -> None:
    loaded = PolicySet.from_json(GOLDEN.read_bytes())
    assert loaded.rules[Role.SOC_LEAD][Action.CONNECTOR_EMERGENCY_STOP] is Scope.GLOBAL
    assert loaded.rules[Role.APPROVER][Action.LAYERS_BACKEND_APPROVE_OWNER] is Scope.GLOBAL
    assert {r for r, rules in loaded.rules.items() if Action.BRONZE_RAW_READ in rules} == {
        Role.ANALYST_L2,
        Role.INCIDENT_RESPONDER,
    }


@pytest.mark.parametrize(
    "change",
    [
        {"unknownTable": {}},
        {"rules": {"chief_hacker": {"ticket.read": "global"}}},
        {"rules": {"auditor": {"ticket.read": "everything"}}},
        {"roleMaxRisk": {"analyst_l1": "extreme"}},
    ],
)
def test_a_snapshot_with_unknown_keys_or_values_is_refused(change: dict[str, JsonValue]) -> None:
    valid = PolicySnapshot.of(BASELINE).model_dump(mode="json")
    with pytest.raises(ValidationError):
        PolicySnapshot.model_validate({**valid, **change})


def test_canonical_json_is_deterministic_and_order_independent() -> None:
    reordered = replace(
        BASELINE,
        rules=dict(reversed(list(BASELINE.rules.items()))),
        step_up_roles=frozenset(sorted(BASELINE.step_up_roles, reverse=True)),
    )
    assert reordered == BASELINE
    assert reordered.to_json() == BASELINE.to_json()
    assert replace(BASELINE, role_order=BASELINE.role_order[::-1]).to_json() != BASELINE.to_json()


@pytest.mark.parametrize(("module", "name", "field"), ALIASES)
def test_every_module_name_is_an_alias_of_baseline(
    module: ModuleType, name: str, field: str
) -> None:
    assert getattr(module, name) is getattr(BASELINE, field)


def test_the_aliases_cover_every_field() -> None:
    fields = set(PolicySet.__dataclass_fields__)
    assert {field for _, _, field in ALIASES} == fields - NO_MODULE_TABLE
    assert fields >= NO_MODULE_TABLE


@pytest.mark.parametrize("field", sorted(PolicySet.__dataclass_fields__))
def test_a_policy_set_cannot_be_changed(field: str) -> None:
    with pytest.raises(FrozenInstanceError):
        setattr(BASELINE, field, getattr(BASELINE, field))


def test_every_table_of_a_policy_set_is_read_only() -> None:
    tables = [
        BASELINE.rules,
        BASELINE.type_read_rules,
        BASELINE.role_max_risk,
        BASELINE.action_requirements,
        BASELINE.request_requirements,
        BASELINE.routed_requirements,
        BASELINE.max_duration,
        *BASELINE.rules.values(),
        *BASELINE.type_read_rules.values(),
    ]
    assert all(isinstance(table, MappingProxyType) for table in tables)
    sets = [
        BASELINE.portal_types,
        BASELINE.step_up_roles,
        BASELINE.open_incident_states,
        BASELINE.auto_approve_priorities,
        BASELINE.auto_approve_roles,
        BASELINE.roles_with_need_to_know,
    ]
    assert all(isinstance(values, frozenset) for values in sets)
    assert isinstance(BASELINE.role_order, tuple)
    assert isinstance(BASELINE.conflict_matrix, tuple)


def test_a_policy_set_copies_what_it_is_built_from() -> None:
    table = {role: dict(row) for role, row in BASELINE.rules.items()}
    policy = replace(BASELINE, rules=table)
    table[Role.AUDITOR][Action.TICKET_UPDATE] = Scope.GLOBAL
    assert Action.TICKET_UPDATE not in policy.rules[Role.AUDITOR]
    assert policy == BASELINE


def test_the_active_policy_is_baseline_by_default() -> None:
    assert active_policy() is BASELINE
    assert _auditor_reads()


def test_use_policy_changes_a_decision_and_restores_baseline() -> None:
    with use_policy(NO_AUDITOR_TICKETS) as policy:
        assert policy is NO_AUDITOR_TICKETS
        assert active_policy() is NO_AUDITOR_TICKETS
        decision = can(AUDITOR, Action.TICKET_READ, INCIDENT)
        assert not decision
        assert decision.reason is Reason.NO_RULE
    assert active_policy() is BASELINE
    assert _auditor_reads()


def test_use_policy_restores_baseline_after_an_exception() -> None:
    with pytest.raises(RuntimeError), use_policy(NO_AUDITOR_TICKETS):
        raise RuntimeError
    assert active_policy() is BASELINE
    assert _auditor_reads()


def test_use_policy_nests() -> None:
    with use_policy(NO_AUDITOR_TICKETS):
        with use_policy(BASELINE):
            assert _auditor_reads()
        assert not _auditor_reads()
    assert _auditor_reads()


async def test_use_policy_holds_per_asyncio_task() -> None:
    entered = asyncio.Event()
    checked = asyncio.Event()

    async def narrowed() -> tuple[bool, bool]:
        with use_policy(NO_AUDITOR_TICKETS):
            entered.set()
            inside = _auditor_reads()
            child = await asyncio.create_task(asyncio.to_thread(_auditor_reads))
            await checked.wait()
        return inside, child

    async def concurrent() -> bool:
        await entered.wait()
        reads = _auditor_reads()
        checked.set()
        return reads

    (inside, child), other = await asyncio.gather(narrowed(), concurrent())
    assert not inside, "the task that set the policy decides with it"
    assert not child, "a task and a thread created inside inherit it"
    assert other, "a concurrent task keeps BASELINE"
    assert active_policy() is BASELINE
    assert await asyncio.create_task(asyncio.to_thread(_auditor_reads))


def test_engine_follows_the_active_policy() -> None:
    analyst = Actor(user_id="a2", roles=frozenset({Role.ANALYST_L2}), group_ids=frozenset({"g"}))
    run = Resource(kind=ResourceKind.ACTION_RUN, risk_class=RiskClass.HIGH, assignment_group_id="g")
    employee = Actor(user_id="e1", roles=frozenset({Role.EMPLOYEE}))
    report = Resource(kind=ResourceKind.TICKET, ticket_type=TicketType.SECURITY_REPORT)
    assert can(analyst, Action.ACTION_RUN_REQUEST, run)
    assert can(employee, Action.PORTAL_CREATE, report)
    assert globally_read_types(SOC_ROLES)
    narrowed = replace(
        BASELINE,
        role_max_risk={**BASELINE.role_max_risk, Role.ANALYST_L2: RiskClass.MEDIUM},
        portal_types=frozenset({TicketType.ACCESS_REQUEST}),
        type_read_rules={},
    )
    with use_policy(narrowed):
        assert can(analyst, Action.ACTION_RUN_REQUEST, run).reason is Reason.RISK_TOO_HIGH
        assert can(employee, Action.PORTAL_CREATE, report).reason is Reason.NOT_A_PORTAL_TYPE
        assert globally_read_types(SOC_ROLES) == frozenset()
        assert engine.type_read_scope(Role.ANALYST_L1, TicketType.FIREWALL_REQUEST) is None


def test_four_eyes_follows_the_active_policy() -> None:
    step = ApprovalStep(frozenset({Role.SOC_LEAD}))
    two = ApprovalRequirement(steps=(step, step))
    changed = replace(
        BASELINE,
        action_requirements={**BASELINE.action_requirements, RiskClass.LOW: two},
        blast_radius_step=step,
        request_requirements={TicketType.LEAVER: two},
        routed_requirements={},
        access_session_requirement=two,
        platform_requirement=two,
    )
    platform = Resource(kind=ResourceKind.PLATFORM)
    session = Resource(kind=ResourceKind.ACCESS_SESSION)
    with use_policy(changed):
        assert requirement_for_action(RiskClass.LOW) is two
        assert requirement_for_action(RiskClass.HIGH, 6, 5).steps[-1] is step
        assert requirement_for_request(TicketType.LEAVER) is two
        assert requirement_for_request(TicketType.FIREWALL_REQUEST) is None
        assert requirement_for_request(TicketType.ACCESS_REQUEST, ("lm", "so")) is None
        assert requirement_for(session) is two
        assert requirement_for(platform) is two
    assert requirement_for_request(TicketType.LEAVER) == ApprovalRequirement(steps=())


def test_reclassification_follows_the_active_policy() -> None:
    owner = Actor(
        user_id="rhuber", roles=frozenset({Role.APPROVER}), max_classification=Classification.CID
    )
    proposal = Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-47702",
        ticket_type=TicketType.INCIDENT,
        state=WAITING_FOR_APPROVAL,
        classification=Classification.CID,
        assignment_group_id="soc-l2",
        requester_id="rkeller",
        data_owner_id="rhuber",
    )
    admins_only = ApprovalRequirement(steps=(ApprovalStep(frozenset({Role.PLATFORM_ADMIN})),))
    assert can(owner, Action.TICKET_RECLASSIFY_DECIDE, proposal)
    with use_policy(replace(BASELINE, reclassify_downgrade_requirement=admins_only)):
        decision = can(owner, Action.TICKET_RECLASSIFY_DECIDE, proposal)
    assert decision.reason is Reason.NOT_ELIGIBLE_APPROVER


def test_roles_follow_the_active_policy() -> None:
    """The default role's order follows the version; the step-up floor never opens by
    default, even with the version's stepUp emptied (AN-045: before, this was AUDITOR)."""
    now = datetime(2026, 11, 2, 9, 0, tzinfo=UTC)
    eligible = frozenset({Role.ANALYST_L1, Role.AUDITOR})
    assert roles.requires_step_up(Role.APPROVER)
    assert roles.max_duration(Role.PLATFORM_ADMIN) == timedelta(hours=4)
    assert roles.default_role(eligible) is Role.ANALYST_L1
    assert roles.conflict(Role.AUDITOR, Role.ANALYST_L1) is not None
    stale = roles.standing_roles(["soc_lead"], now - timedelta(days=31), now)
    assert stale == frozenset()
    changed = replace(
        BASELINE,
        step_up_roles=frozenset(),
        max_duration={**BASELINE.max_duration, Role.PLATFORM_ADMIN: timedelta(hours=1)},
        role_order=BASELINE.role_order[::-1],
        conflict_matrix=(),
        standing_roles_max_unconfirmed=timedelta(days=60),
    )
    with use_policy(changed):
        assert not roles.requires_step_up(Role.APPROVER)
        assert roles.max_duration(Role.PLATFORM_ADMIN) == timedelta(hours=1)
        assert roles.default_role({Role.ANALYST_L1, Role.ANALYST_L2}) is Role.ANALYST_L2
        assert roles.default_role(eligible) is Role.ANALYST_L1
        assert roles.conflict(Role.AUDITOR, Role.ANALYST_L1) is None
        assert frozenset({Role.AUDITOR, Role.ANALYST_L1}) in roles.reachable_role_sets(eligible)
        assert roles.standing_roles(["soc_lead"], now - timedelta(days=31), now) == {"soc_lead"}


def test_jit_follows_the_active_policy() -> None:
    subject = Actor(
        user_id="rkeller", roles=frozenset({Role.ANALYST_L2}), group_ids=frozenset({"g"})
    )
    session = Resource(
        kind=ResourceKind.ACCESS_SESSION, assignment_group_id="g", requester_id="rkeller"
    )
    ticket = JitTicket(
        id="SEC-INC-48213",
        type=TicketType.INCIDENT,
        state="contained",
        priority=Priority.HIGH,
        assignee_id="rkeller",
        links=(EntityLink("device:laptop-zh-0412", None),),
        priority_set_by=None,
        assigned_by="lead1",
    )
    request = JitRequest(ticket, "device:laptop-zh-0412", "workstation_admin", 60)
    assert jit.evaluate(subject, session, request).outcome is JitOutcome.AUTO_APPROVE
    cases = [
        (
            replace(BASELINE, auto_approve_roles=frozenset({"edr_live_response"})),
            JitReason.ROLE_NOT_ALLOWLISTED,
        ),
        (
            replace(BASELINE, open_incident_states=frozenset({"new"})),
            JitReason.INCIDENT_CLOSED,
        ),
        (
            replace(BASELINE, auto_approve_priorities=frozenset({Priority.CRITICAL})),
            JitReason.PRIORITY_TOO_LOW,
        ),
    ]
    for policy, reason in cases:
        with use_policy(policy):
            decision = jit.evaluate(subject, session, request)
        assert (decision.outcome, decision.reason) == (JitOutcome.NEEDS_APPROVAL, reason)
    started = datetime(2026, 11, 2, 9, 0, tzinfo=UTC)
    expiry = started + timedelta(hours=1)
    assert jit.may_extend(started, expiry, 30, ticket=ticket, requester_id="rkeller")
    with use_policy(replace(BASELINE, open_incident_states=frozenset({"new"}))):
        assert not jit.may_extend(started, expiry, 30, ticket=ticket, requester_id="rkeller")


def test_need_to_know_follows_the_active_policy() -> None:
    envelope: JsonValue = {"restricted": True, "needToKnow": "hr", "classification": "internal"}
    analyst = Actor(user_id="a1", roles=frozenset({Role.ANALYST_L1}), grants=frozenset({HR_GRANT}))
    assert need_to_know.may_read(analyst, envelope)
    with use_policy(replace(BASELINE, roles_with_need_to_know=frozenset())):
        assert not need_to_know.may_read(analyst, envelope)
