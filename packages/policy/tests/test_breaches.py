"""AN-010 (ADR 0028 PD3, PD7): the ``group`` step scope, the group-bound guard, the
per-type rules for ``data_breach`` and the breach decisions, on the shipped baseline and on
the demo's next ``rbac`` version (``config/rbac/next/``)."""

from dataclasses import replace
from functools import cache
from pathlib import Path

import pytest

from vibesoar_contracts.enums import Classification, RiskClass, Role, TicketType
from vibesoar_policy.active import use_policy
from vibesoar_policy.baseline import BASELINE
from vibesoar_policy.breaches import (
    CORRECTION_STATES,
    may_decide_breach,
    may_decide_breach_correction,
    may_open_breach,
    steps_match,
)
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_baseline, compile_rbac
from vibesoar_policy.config.impact import full_structural_diff, permissions
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail, RefusalReason
from vibesoar_policy.config.suite import load_suites, run_suites
from vibesoar_policy.config.vocabulary import (
    PER_TYPE_ONLY_TYPES,
    WORK_BY_TYPE_ACTIONS,
    work_by_type_actions,
)
from vibesoar_policy.engine import can, ticket_type_enabled
from vibesoar_policy.four_eyes import check_approver, check_steps
from vibesoar_policy.model import (
    Action,
    Actor,
    ApprovalRecord,
    Reason,
    Resource,
    ResourceKind,
    TicketScope,
)
from vibesoar_policy.policy_set import (
    ApprovalRequirement,
    ApprovalStep,
    ApproverScope,
    BreachStep,
    InsiderStep,
    PolicySet,
    Scope,
)
from vibesoar_policy.roles import reachable_role_sets

SINGLE_POLICY_SOURCE = True
"""Each test names the version it decides under (the baseline or the demo's next one)."""

A = Action
R = Reason
REPO = Path(__file__).resolve().parents[3]
NEXT = REPO / "config" / "rbac" / "next"
SUITES = (REPO / "config" / "rbac" / "tests", NEXT / "tests")
CH, EU = "example-privatbank-ag", "eu-subsidiary"


def _documents() -> dict[str, bytes]:
    return {p.stem: p.read_bytes() for p in sorted(NEXT.glob("*.yaml"))}


@cache
def demo() -> CompiledRbac:
    return compile_rbac(_documents())


def _refusals(document: str, old: str, new: str) -> set[tuple[str, str, Guardrail | None]]:
    files = _documents()
    text = files[document].decode()
    assert old in text, old
    files[document] = text.replace(old, new, 1).encode()
    with pytest.raises(ConfigRefusedError) as raised:
        compile_rbac(files)
    return {(r.path, r.reason.value, r.guardrail) for r in raised.value.refusals}


def person(
    user_id: str,
    *roles: Role,
    teams: tuple[str, ...] = (),
    clearance: Classification = Classification.CONFIDENTIAL,
) -> Actor:
    return Actor(user_id, frozenset(roles), frozenset(teams), clearance)


DPO_CH = person("dpo-ch-1", Role.APPROVER, teams=("dpo-ch",))
DPO_CH_SECOND = person("dpo-ch-2", Role.APPROVER, teams=("dpo-ch",))
DPO_CH_IN_SOC = person("dpo-ch-3", Role.APPROVER, teams=("dpo-ch", "soc-l2"))
DPO_EU = person("dpo-eu-1", Role.APPROVER, teams=("dpo-eu",))
APPROVER = person("approver-1", Role.APPROVER)
L1 = person("l1", Role.ANALYST_L1, teams=("dpo-ch", "soc-l1"))
L2 = person("l2", Role.ANALYST_L2, teams=("soc-l2",))
OPENER = person("opener", Role.ANALYST_L1, teams=("soc-l2",))

BREACH_CH = Resource(
    kind=ResourceKind.TICKET,
    id="SEC-PDB-48301",
    ticket_type=TicketType.DATA_BREACH,
    state="assessing",
    classification=Classification.CONFIDENTIAL,
    assignment_group_id="dpo-ch",
    requester_id="opener",
    creator_id="opener",
)
BREACH_EU = replace(BREACH_CH, id="SEC-PDB-48302", assignment_group_id="dpo-eu")
INCIDENT = Resource(
    kind=ResourceKind.TICKET,
    id="SEC-INC-48213",
    ticket_type=TicketType.INCIDENT,
    state="contained",
    classification=Classification.CONFIDENTIAL,
    assignment_group_id="soc-l2",
    breach_children=(TicketScope(assignment_group_id="dpo-ch"),),
)


def run(
    risk: RiskClass,
    *,
    ticket_type: TicketType = TicketType.INCIDENT,
    destructive: bool = False,
    target_count: int = 0,
    blast_radius_limit: int | None = None,
) -> Resource:
    return Resource(
        kind=ResourceKind.ACTION_RUN,
        ticket_type=ticket_type,
        state="waiting_for_approval",
        assignment_group_id="soc-l2",
        requester_id="l2",
        creator_id="l2",
        risk_class=risk,
        destructive=destructive,
        target_count=target_count,
        blast_radius_limit=blast_radius_limit,
    )


def request(ticket_type: TicketType, state: str = "waiting_for_approval") -> Resource:
    return Resource(
        kind=ResourceKind.TICKET,
        id="ACC-JNR-1001",
        ticket_type=ticket_type,
        state=state,
        assignment_group_id="iam",
        requester_id="l1",
        creator_id="l1",
        data_owner_id="approver-1",
    )


TWO_GROUP_STEPS = ApprovalRequirement(
    steps=(
        ApprovalStep(frozenset({Role.APPROVER}), ApproverScope.GROUP, "hr-er"),
        ApprovalStep(frozenset({Role.APPROVER}), ApproverScope.GROUP, "legal"),
    )
)
"""The group scope of ADR 0028 PD7, reused by ADR 0029."""
CASE = Resource(
    kind=ResourceKind.TICKET,
    ticket_type=TicketType.SECURITY_EXCEPTION,
    state="assessing",
    requester_id="requester",
    creator_id="creator",
    assignment_group_id="insider-risk",
)


def test_a_group_step_names_its_group_and_only_a_group_step_does() -> None:
    with pytest.raises(ValueError, match="group"):
        ApprovalStep(frozenset({Role.APPROVER}), ApproverScope.GROUP)
    with pytest.raises(ValueError, match="group"):
        ApprovalStep(frozenset({Role.APPROVER}), ApproverScope.ANY, "dpo-ch")


def test_the_group_scope_takes_a_member_of_the_group() -> None:
    member = person("hr-1", Role.APPROVER, teams=("hr-er",))
    assert check_steps(member, CASE, (), TWO_GROUP_STEPS) == check_steps(
        member, CASE, (), TWO_GROUP_STEPS
    )
    assert check_steps(member, CASE, (), TWO_GROUP_STEPS).step == 1


def test_the_group_scope_refuses_a_person_outside_the_group() -> None:
    outsider = person("other", Role.APPROVER, teams=("insider-risk",))
    assert check_steps(outsider, CASE, (), TWO_GROUP_STEPS).reason is R.NOT_ELIGIBLE_APPROVER
    wrong_role = person("hr-2", Role.ANALYST_L2, teams=("hr-er",))
    assert check_steps(wrong_role, CASE, (), TWO_GROUP_STEPS).reason is R.NOT_ELIGIBLE_APPROVER


def test_the_group_scope_refuses_the_requester_and_the_creator() -> None:
    for uid in ("requester", "creator"):
        member = person(uid, Role.APPROVER, teams=("hr-er", "legal"))
        assert check_steps(member, CASE, (), TWO_GROUP_STEPS).reason is R.SELF_APPROVAL


def test_the_group_scope_refuses_who_filled_an_earlier_step() -> None:
    both = person("both", Role.APPROVER, teams=("hr-er", "legal"))
    first = (ApprovalRecord(step=1, approver_id="both", approved=True),)
    assert check_steps(both, CASE, first, TWO_GROUP_STEPS).reason is R.SAME_APPROVER_TWICE
    legal = person("legal-1", Role.APPROVER, teams=("legal",))
    assert check_steps(legal, CASE, (), TWO_GROUP_STEPS).reason is R.NOT_ELIGIBLE_APPROVER
    assert check_steps(legal, CASE, first, TWO_GROUP_STEPS).step == 2


def test_the_baseline_still_equals_the_golden_snapshot() -> None:
    golden = (Path(__file__).parent / "golden" / "policy-2026-11.json").read_text()
    assert compile_baseline().policy.to_json() == golden
    assert BASELINE.work_type_rules == {}
    assert BASELINE.group_bound_approvers == frozenset()
    assert BASELINE.breach_requirements == {}


def test_with_the_baseline_no_role_reads_or_creates_a_breach() -> None:
    assert {TicketType.DATA_BREACH, TicketType.INSIDER_CASE} == PER_TYPE_ONLY_TYPES
    with use_policy(BASELINE):
        assert not ticket_type_enabled(TicketType.DATA_BREACH)
        for roles in reachable_role_sets(frozenset(Role)):
            for teams in ((), ("dpo-ch",)):
                subject = Actor(
                    "subject",
                    roles,
                    frozenset(teams),
                    Classification.CID,
                    frozenset({"ticket:SEC-PDB-48301", "reveal:ticket:SEC-PDB-48301"}),
                )
                for resource in (
                    BREACH_CH,
                    replace(BREACH_CH, assignee_id="subject"),
                    replace(BREACH_CH, requester_id="subject", creator_id="subject"),
                ):
                    for action in (A.TICKET_READ, A.TICKET_CREATE, A.TICKET_COMMENT, A.CID_REVEAL):
                        decision = can(subject, action, resource)
                        assert not decision, (roles, action)
                opened = may_open_breach(
                    subject, BREACH_CH, parent=INCIDENT, dpo_team_ids={"dpo-ch"}
                )
                assert opened.reason is R.NO_RULE


def test_the_next_version_compiles_and_passes_every_suite_and_the_sweep() -> None:
    compiled = demo()
    files = {p.stem: p.read_bytes() for d in SUITES for p in sorted(d.glob("*.yaml"))}
    result = run_suites(compiled.policy, load_suites(files))
    assert result.failures == ()
    assert "dpo-bound-medium-run" in result.passed_case_ids


def test_the_next_version_proposes_the_rules_of_pd7() -> None:
    """AN-026 merged the insider rules (AN-020) into this version: per-type work on
    ``data_breach`` is still the approver's alone, and no other type gains any."""
    policy = demo().policy
    assert policy.group_bound_approvers == {"dpo-ch", "dpo-eu"}
    breach_work = {
        r: dict(m) for r, m in policy.work_type_rules.items() if TicketType.DATA_BREACH in m
    }
    assert breach_work == {Role.APPROVER: {TicketType.DATA_BREACH: "work"}}
    assert {t for m in policy.work_type_rules.values() for t in m} == {
        TicketType.DATA_BREACH,
        TicketType.INSIDER_CASE,
    }
    assert steps_match_under(policy, CH, "dpo-ch")
    assert steps_match_under(policy, EU, "dpo-eu")
    assert {"dpo-ch", "dpo-eu"} <= set(demo().attributes.teams)
    assert demo().attributes.need_to_know["hr"].granted_to_teams == {"insider-risk"}


def steps_match_under(policy: PolicySet, controller: str, team: str) -> bool:
    with use_policy(policy):
        return steps_match(controller, team)


@pytest.mark.parametrize("action", sorted(work_by_type_actions(TicketType.DATA_BREACH)))
def test_an_approver_of_dpo_ch_works_a_breach_of_dpo_ch(action: Action) -> None:
    with use_policy(demo().policy):
        assert can(DPO_CH, action, BREACH_CH), action
        assert not can(DPO_CH, action, BREACH_EU), action
        assert can(DPO_EU, action, BREACH_EU), action


@pytest.mark.parametrize("action", sorted(work_by_type_actions(TicketType.DATA_BREACH)))
def test_an_analyst_l1_does_not_work_one(action: Action) -> None:
    with use_policy(demo().policy):
        assert not can(L1, action, BREACH_CH), action


def test_the_opener_reads_the_breach_and_nothing_more() -> None:
    with use_policy(demo().policy):
        assert can(OPENER, A.TICKET_READ, BREACH_CH)
        for action in WORK_BY_TYPE_ACTIONS - {A.TICKET_READ, A.TICKET_WATCH}:
            assert not can(OPENER, action, BREACH_CH)
        assert not can(OPENER, A.BREACH_ASSESS, BREACH_CH)


def test_no_general_action_reaches_a_breach() -> None:
    """AN-046: ``cid.reveal`` reaches a breach only through ``revealByTicketType`` and
    ``cid`` clearance (``test_breach_reveal.py``); the general rule never does."""
    with use_policy(demo().policy):
        for action in (
            A.TICKET_CREATE,
            A.TICKET_DECIDE,
            A.TICKET_RECLASSIFY,
            A.SUPPRESSION_CREATE,
        ):
            assert can(DPO_CH, action, BREACH_CH).reason is R.NO_RULE, action
        assert can(DPO_CH, A.CID_REVEAL, BREACH_CH).reason is R.CLASSIFICATION
        assert can(L2, A.CID_REVEAL, BREACH_CH).reason is R.NO_RULE
        run_on_breach = run(RiskClass.LOW, ticket_type=TicketType.DATA_BREACH)
        assert can(L2, A.ACTION_RUN_REQUEST, run_on_breach).reason is R.NO_RULE
        granted = Actor("x", frozenset({Role.ANALYST_L1}), grants=frozenset({"ticket:x"}))
        assert not can(granted, A.TICKET_READ, replace(BREACH_CH, id="x"))


def test_breach_actions_exist_only_on_breaches() -> None:
    with use_policy(demo().policy):
        auditor = person("auditor-1", Role.AUDITOR)
        assert can(auditor, A.BREACH_REGISTER_READ, INCIDENT).reason is R.WRONG_RESOURCE
        assert can(DPO_CH, A.BREACH_ASSESS, INCIDENT).reason is R.NO_RULE


def test_the_dpo_reads_the_parent_incident_read_only_and_cid_masked() -> None:
    with use_policy(demo().policy):
        assert can(DPO_CH, A.TICKET_READ, INCIDENT)
        assert not can(DPO_EU, A.TICKET_READ, INCIDENT)
        assert not can(DPO_CH, A.TICKET_READ, replace(INCIDENT, breach_children=()))
        for action in (A.TICKET_COMMENT, A.TICKET_UPDATE, A.CID_REVEAL, A.ACTION_RUN_REQUEST):
            assert not can(DPO_CH, action, INCIDENT), action
        cid = replace(INCIDENT, classification=Classification.CID)
        internal_only = replace(DPO_CH, max_classification=Classification.INTERNAL)
        assert can(internal_only, A.TICKET_READ, cid).reason is R.ALLOWED_MASKED
        cleared = replace(DPO_CH, max_classification=Classification.CID)
        assert can(cleared, A.TICKET_READ, cid)
        assert not can(cleared, A.CID_REVEAL, cid)
        signal = replace(INCIDENT, kind=ResourceKind.SIGNAL, ticket_id=INCIDENT.id)
        assert not can(DPO_CH, A.SIGNAL_READ, signal)
        other_type = replace(INCIDENT, ticket_type=TicketType.PROBLEM, state="open")
        assert not can(DPO_CH, A.TICKET_READ, other_type)


def test_a_bound_approver_reads_and_comments_on_no_waiting_request() -> None:
    """AN-090: the ``approval`` scope lets an approver read, watch and comment on every
    work item waiting for a decision. A bound approver (the DPO teams) decides only its own
    group steps, so it gets none of that: the bound group wins (PD7). A general approver
    keeps it."""
    waiting = [
        request(TicketType.JOINER),
        request(TicketType.ACCESS_REQUEST),
        request(TicketType.FIREWALL_CHANGE),
        request(TicketType.SERVICE_REQUEST),
    ]
    with use_policy(demo().policy):
        for item in waiting:
            assert can(APPROVER, A.TICKET_READ, item), item.ticket_type
            for dpo in (DPO_CH, DPO_EU, DPO_CH_IN_SOC):
                for action in (A.TICKET_READ, A.TICKET_WATCH, A.TICKET_COMMENT):
                    assert not can(dpo, action, item), (dpo.user_id, action, item.ticket_type)
            named = replace(item, data_owner_id=DPO_CH.user_id)
            assert can(DPO_CH, A.TICKET_READ, named), "named as its data owner: involved"


GUARDED: list[tuple[str, Action, Resource]] = [
    ("medium action run", A.ACTION_RUN_DECIDE, run(RiskClass.MEDIUM)),
    ("high action run", A.ACTION_RUN_DECIDE, run(RiskClass.HIGH)),
    ("critical action run", A.ACTION_RUN_DECIDE, run(RiskClass.CRITICAL)),
    (
        "blast radius",
        A.ACTION_RUN_DECIDE,
        run(RiskClass.LOW, destructive=True, target_count=8, blast_radius_limit=5),
    ),
    (
        "access session",
        A.ACCESS_SESSION_DECIDE,
        Resource(
            kind=ResourceKind.ACCESS_SESSION,
            state="waiting_for_approval",
            assignment_group_id="soc-l2",
            requester_id="l2",
        ),
    ),
    ("joiner", A.TICKET_DECIDE, request(TicketType.JOINER)),
    ("service request", A.TICKET_DECIDE, request(TicketType.SERVICE_REQUEST)),
    ("security exception", A.TICKET_DECIDE, request(TicketType.SECURITY_EXCEPTION, "assessing")),
    (
        "reclassification",
        A.TICKET_RECLASSIFY_DECIDE,
        replace(
            INCIDENT, data_owner_id="dpo-ch-1", requester_id="l2", state="waiting_for_approval"
        ),
    ),
]
"""What the guard of ADR 0028 PD7 takes away from a group-bound approver: each decision
here is allowed to the same person under the baseline."""


@pytest.mark.parametrize(("label", "action", "resource"), GUARDED, ids=[g[0] for g in GUARDED])
def test_an_approver_of_dpo_ch_is_refused_with_approver_group_bound(
    label: str, action: Action, resource: Resource
) -> None:
    with use_policy(demo().policy):
        for dpo in (DPO_CH, DPO_CH_IN_SOC):
            assert can(dpo, action, resource).reason is R.APPROVER_GROUP_BOUND, label
        with use_policy(BASELINE):
            assert can(DPO_CH, action, resource), label


def test_the_second_step_of_an_access_request_is_refused_too() -> None:
    access = request(TicketType.ACCESS_REQUEST)
    first = (ApprovalRecord(step=1, approver_id="approver-1", approved=True),)
    with use_policy(demo().policy):
        decision = check_approver(DPO_CH, access, first)
        assert decision.reason is R.APPROVER_GROUP_BOUND
        assert check_approver(person("x", Role.APPROVER), access, first).step == 2


def test_the_guard_holds_for_every_role_a_bound_member_holds() -> None:
    with use_policy(demo().policy):
        for roles in reachable_role_sets(frozenset(Role)):
            member = Actor("m", roles, frozenset({"dpo-ch", "soc-l2"}), Classification.CID)
            for label, action, resource in GUARDED:
                assert not can(member, action, resource), (roles, label)


def test_an_approver_outside_a_bound_group_keeps_todays_rights() -> None:
    with use_policy(demo().policy):
        for label, action, resource in GUARDED:
            owned = (
                replace(resource, data_owner_id="approver-1")
                if action is A.TICKET_RECLASSIFY_DECIDE
                else resource
            )
            assert can(APPROVER, action, owned), label


INSIDER_WORKERS = {Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD}
"""The roles AN-020's insider rules give ``workByTicketType: { insider_case: work }``;
AN-026 merged them into this version (one analyst version)."""
CASE_ROLES = {Role.HR_CASE_OFFICER, Role.LEGAL_COUNSEL}


def test_the_compiled_tables_of_every_other_role_are_unchanged() -> None:
    """The breach rules change only ``approver`` and ``auditor``; the insider rules merged
    into the same version (AN-026) add exactly their own: the SOC roles' work on
    ``insider_case``, the case roles, ``legal_hold.read`` for ``auditor`` and the case
    roles' step-up and duration. Nothing else differs from the baseline. The case roles
    get exactly their own rules (AN-044 adds ``insider.start_decide`` to ``legal_counsel``
    only)."""
    policy, base = demo().policy, BASELINE
    for role in Role:
        if role in {Role.APPROVER, Role.AUDITOR} | CASE_ROLES:
            continue
        assert dict(policy.rules[role]) == dict(base.rules[role]), role
        assert dict(policy.type_read_rules.get(role, {})) == dict(
            base.type_read_rules.get(role, {})
        )
        if role in INSIDER_WORKERS:
            assert dict(policy.work_type_rules[role]) == {TicketType.INSIDER_CASE: "work"}, role
        else:
            assert role not in policy.work_type_rules
    assert dict(policy.rules[Role.APPROVER]) == dict(base.rules[Role.APPROVER])
    added = set(policy.rules[Role.AUDITOR]) - set(base.rules[Role.AUDITOR])
    assert added == {A.BREACH_REGISTER_READ, A.BREACH_REGISTER_EXPORT, A.LEGAL_HOLD_READ}
    for role in CASE_ROLES:
        assert not base.rules[role]
        assert role not in policy.work_type_rules
        assert {a.value.split(".")[0] for a in policy.rules[role]} <= {"insider", "legal_hold"}
    involved, every = Scope.INVOLVED, Scope.GLOBAL
    assert dict(policy.rules[Role.HR_CASE_OFFICER]) == {
        A.INSIDER_OPEN: every,
        A.INSIDER_CASE_READ: involved,
        A.INSIDER_REVEAL_DECIDE: involved,
    }
    assert dict(policy.rules[Role.LEGAL_COUNSEL]) == {
        A.INSIDER_OPEN: every,
        A.INSIDER_CASE_READ: involved,
        A.INSIDER_REVEAL_DECIDE: involved,
        A.INSIDER_COLLECTION_DECIDE: involved,
        A.INSIDER_EXTENSION_DECIDE: involved,
        A.INSIDER_START_DECIDE: involved,
        A.LEGAL_HOLD_ORDER: every,
        A.LEGAL_HOLD_READ: every,
        A.LEGAL_HOLD_TASK: every,
        A.LEGAL_HOLD_RELEASE_REQUEST: every,
        A.LEGAL_HOLD_RELEASE_DECIDE: every,
    }
    start = policy.insider_requirements[InsiderStep.START]
    assert [(s.roles, s.scope, s.group) for s in start.steps] == [
        (frozenset({Role.LEGAL_COUNSEL}), ApproverScope.GROUP, "legal")
    ]
    assert set(policy.step_up_roles) - set(base.step_up_roles) == CASE_ROLES
    assert set(base.step_up_roles) <= set(policy.step_up_roles)
    assert {r: d for r, d in policy.max_duration.items() if r not in CASE_ROLES} == dict(
        base.max_duration
    )
    for name in (
        "action_requirements",
        "blast_radius_step",
        "request_requirements",
        "routed_requirements",
        "access_session_requirement",
        "reclassify_downgrade_requirement",
        "role_max_risk",
    ):
        assert getattr(policy, name) == getattr(base, name), name


def test_owner_approvals_of_content_are_not_decisions_of_the_guard() -> None:
    with use_policy(demo().policy):
        assert A.CONNECTOR_APPROVE_OWNER in demo().policy.rules[Role.APPROVER]
        version = Resource(kind=ResourceKind.CONNECTOR_VERSION)
        assert can(DPO_CH, A.CONNECTOR_APPROVE_OWNER, version)


def decide(
    subject: Actor,
    resource: Resource = BREACH_CH,
    step: BreachStep = BreachStep.ASSESSMENT,
    *,
    controller: str = CH,
    team: str = "dpo-ch",
    author: str = "assessor",
    approvals: tuple[ApprovalRecord, ...] = (),
    policy: PolicySet | None = None,
) -> Reason:
    with use_policy(policy or demo().policy):
        return may_decide_breach(
            subject,
            resource,
            step=step,
            controller_id=controller,
            dpo_team_id=team,
            author_id=author,
            approvals=approvals,
        ).reason


def test_an_approver_of_dpo_ch_signs_off_a_breach_of_dpo_ch() -> None:
    assert decide(DPO_CH) is R.ALLOWED
    assert decide(DPO_CH_IN_SOC) is R.ALLOWED
    signed = replace(BREACH_CH, state="signed_off")
    assert decide(DPO_CH, signed, BreachStep.DRAFT) is R.ALLOWED
    assert decide(DPO_CH, replace(signed, state="notifying"), BreachStep.NOTICE) is R.ALLOWED


def test_and_is_refused_on_a_breach_of_dpo_eu() -> None:
    assert decide(DPO_CH, BREACH_EU, controller=EU, team="dpo-eu") is not R.ALLOWED
    assert decide(DPO_CH, BREACH_EU, controller=EU, team="dpo-eu") in {
        R.OUT_OF_SCOPE,
        R.APPROVER_GROUP_BOUND,
        R.NOT_ELIGIBLE_APPROVER,
    }
    in_both_reads = replace(DPO_CH, group_ids=frozenset({"dpo-ch"}))
    ch_steps_on_eu = replace(BREACH_EU, assignment_group_id="dpo-ch")
    assert decide(in_both_reads, ch_steps_on_eu, controller=EU, team="dpo-eu") is (
        R.APPROVER_GROUP_BOUND
    )


def test_an_approver_outside_the_dpo_teams_never_signs_off() -> None:
    assert decide(APPROVER) is not R.ALLOWED


def test_the_assessor_the_requester_and_the_creator_never_sign_off() -> None:
    assert decide(DPO_CH, author="dpo-ch-1") is R.SELF_APPROVAL
    opener = person("opener", Role.APPROVER, teams=("dpo-ch",))
    assert decide(opener) is R.SELF_APPROVAL
    unknown_requester = replace(BREACH_CH, requester_id=None)
    assert decide(DPO_CH, unknown_requester) is R.SELF_APPROVAL


def test_one_person_fills_one_step_and_a_rejection_ends_it() -> None:
    approved = (ApprovalRecord(step=1, approver_id="dpo-ch-2", approved=True),)
    assert decide(DPO_CH, approvals=approved) is R.ALREADY_DECIDED
    rejected = (ApprovalRecord(step=1, approver_id="dpo-ch-2", approved=False),)
    assert decide(DPO_CH, approvals=rejected) is R.ALREADY_DECIDED


def test_decisions_wait_for_their_state() -> None:
    assert decide(DPO_CH, replace(BREACH_CH, state="new")) is R.NOT_WAITING
    assert decide(DPO_CH, replace(BREACH_CH, state="signed_off")) is R.NOT_WAITING
    assert decide(DPO_CH, BREACH_CH, BreachStep.DRAFT) is R.NOT_WAITING


def test_steps_naming_another_group_are_breach_steps_mismatch() -> None:
    assert decide(DPO_CH, team="dpo-eu") is R.BREACH_STEPS_MISMATCH
    assert decide(DPO_CH, controller="unknown-controller") is R.BREACH_STEPS_MISMATCH
    assert decide(DPO_CH, policy=BASELINE) is R.BREACH_STEPS_MISMATCH


def test_a_breach_decision_needs_a_breach() -> None:
    assert decide(DPO_CH, INCIDENT) is R.WRONG_RESOURCE


def test_l1_never_signs_off() -> None:
    assert decide(person("l1-dpo", Role.ANALYST_L1, teams=("dpo-ch",))) is R.NO_RULE


def test_who_opens_a_breach() -> None:
    teams = {"dpo-ch", "dpo-eu"}
    with use_policy(demo().policy):
        assert may_open_breach(L2, BREACH_CH, parent=INCIDENT, dpo_team_ids=teams)
        assert may_open_breach(DPO_CH, BREACH_CH, parent=None, dpo_team_ids=teams)
        assert not may_open_breach(DPO_CH, BREACH_EU, parent=None, dpo_team_ids=teams)
        assert not may_open_breach(L1, BREACH_CH, parent=None, dpo_team_ids=teams)
        unrelated = replace(INCIDENT, assignment_group_id="network-security", breach_children=())
        assert not may_open_breach(OPENER, BREACH_CH, parent=unrelated, dpo_team_ids=teams)
        elsewhere = replace(BREACH_CH, assignment_group_id="soc-l2")
        assert may_open_breach(L2, elsewhere, parent=INCIDENT, dpo_team_ids=teams).reason is (
            R.WRONG_RESOURCE
        )
        assert not may_open_breach(L2, BREACH_CH, parent=BREACH_EU, dpo_team_ids=teams)


G4, G14 = Guardrail.G4, Guardrail.G14
CH_ASSESSMENT = "    assessment: [{ roles: approver, scope: group, group: dpo-ch }]"


def test_a_group_step_for_approver_naming_an_unbound_group_is_refused() -> None:
    found = _refusals(
        "approvals",
        CH_ASSESSMENT,
        "    assessment: [{ roles: approver, scope: group, group: iam }]",
    )
    path = "approvals.breaches.example-privatbank-ag.assessment[0].group"
    assert (path, "group_step_not_bound", G4) in found


def test_an_unbound_list_refuses_every_dpo_step() -> None:
    found = _refusals(
        "approvals", "groupBoundApprovers: [dpo-ch, dpo-eu]", "groupBoundApprovers: []"
    )
    assert {r for r in found if r[1] == "group_step_not_bound"} == {
        (f"approvals.breaches.{c}.{s.value}[0].group", "group_step_not_bound", G4)
        for c in (CH, EU)
        for s in BreachStep
    }


def test_a_bound_group_never_fills_a_step_of_the_general_tables() -> None:
    found = _refusals(
        "approvals",
        "accessSession: [{ roles: approver }]",
        "accessSession: [{ roles: approver, scope: group, group: dpo-ch }]",
    )
    assert ("approvals.accessSession[0].group", "bound_group_step_not_allowed", G4) in found


def test_a_breach_step_is_a_group_step() -> None:
    found = _refusals("approvals", CH_ASSESSMENT, "    assessment: [{ roles: approver }]")
    path = "approvals.breaches.example-privatbank-ag.assessment[0]"
    assert (path, "breach_step_not_group", G4) in found
    empty = _refusals("approvals", CH_ASSESSMENT, "    assessment: []")
    assert ("approvals.breaches.example-privatbank-ag.assessment", "below_floor", G4) in empty


def test_a_group_without_its_scope_and_an_unknown_team_are_refused() -> None:
    found = _refusals(
        "approvals", CH_ASSESSMENT, "    assessment: [{ roles: approver, group: dpo-ch }]"
    )
    path = "approvals.breaches.example-privatbank-ag.assessment[0].group"
    assert (path, "group_without_group_scope", G4) in found
    unknown = _refusals(
        "approvals", "groupBoundApprovers: [dpo-ch, dpo-eu]", "groupBoundApprovers: [dpo-ch, dpo-x]"
    )
    assert ("approvals.groupBoundApprovers", "unknown_team", G4) in unknown


def test_work_by_ticket_type_is_never_wider_than_work() -> None:
    found = _refusals(
        "roles", "      data_breach: work # read", "      data_breach: involved # read"
    )
    path = "roles.approver.workByTicketType.data_breach"
    assert (path, "work_by_type_too_wide", G14) in found
    other = _refusals("roles", "      data_breach: work # read", "      incident: work # read")
    assert ("roles.approver.workByTicketType.incident", "work_by_type_not_allowed", G14) in other


def test_work_by_ticket_type_only_for_business_roles() -> None:
    found = _refusals(
        "roles",
        "      data_breach: global # read only (G7); every read of a breach is audited\n",
        "      data_breach: global\n    workByTicketType:\n      data_breach: work\n",
    )
    assert ("roles.auditor.workByTicketType.data_breach", "not_for_kind", Guardrail.G7) in found


def test_breach_parent_only_reads_the_parent_incident() -> None:
    found = _refusals("roles", "      incident: breach_parent", "      problem: breach_parent")
    path = "roles.approver.readByTicketType.problem"
    assert (path, RefusalReason.SCOPE_NOT_FOR_ACTION.value, G14) in found
    as_action = _refusals(
        "roles", "      ticket.read: approval\n", "      ticket.read: breach_parent\n"
    )
    assert ("roles.approver.actions.ticket.read", "scope_not_for_action", G14) in as_action


def test_the_impact_report_lists_the_change() -> None:
    lines = {(d.path, d.direction.value) for d in full_structural_diff(compile_baseline(), demo())}
    assert ("roles.approver.workByTicketType.data_breach", "wider") in lines
    assert ("roles.approver.readByTicketType.incident", "wider") in lines
    assert ("approvals.groupBoundApprovers", "narrower") in lines
    assert ("approvals.breaches.example-privatbank-ag.assessment", "narrower") in lines
    back = {(d.path, d.direction.value) for d in full_structural_diff(demo(), compile_baseline())}
    assert ("approvals.groupBoundApprovers", "wider") in back


def test_a_dpo_gains_the_breach_work_in_the_impact_report() -> None:
    gained = permissions(demo(), frozenset({Role.APPROVER}), frozenset({"dpo-ch"}))
    assert ("breach.assess", TicketType.DATA_BREACH, "work", None) in gained
    assert ("ticket.comment", TicketType.DATA_BREACH, "work", None) in gained


def test_the_compiled_value_keeps_the_group_and_loads_back() -> None:
    compiled = demo()
    assert '"group": "dpo-ch"' in compiled.to_json()
    assert '"groupBoundApprovers"' in compiled.policy.to_json()
    assert PolicySet.from_json(compiled.policy.to_json()) == compiled.policy


CISO_OFFICE_OWNER = person("ciso-1", Role.APPROVER, teams=("ciso-office",))
BREACH_IN_CISO_OFFICE = replace(BREACH_CH, id="SEC-PDB-48303", assignment_group_id="ciso-office")
"""The approver floor (AN-015): per-type work only in a bound group, never in the
approver's own team."""


@pytest.mark.parametrize("action", sorted(work_by_type_actions(TicketType.DATA_BREACH)))
def test_an_approver_outside_the_bound_groups_works_no_breach(action: Action) -> None:
    """Even a breach routed to their own team: ``workByTicketType`` of ``approver`` applies
    only to a member of ``groupBoundApprovers`` (``PolicySet.work_scope``)."""
    with use_policy(demo().policy):
        assert not can(CISO_OFFICE_OWNER, action, BREACH_IN_CISO_OFFICE), action
        assert not can(APPROVER, action, BREACH_CH), action
        assert can(DPO_CH, action, BREACH_CH), action


def test_an_approver_outside_the_bound_groups_reads_no_breach_parent() -> None:
    with use_policy(demo().policy):
        parent = replace(
            INCIDENT, breach_children=(TicketScope(assignment_group_id="ciso-office"),)
        )
        assert not can(CISO_OFFICE_OWNER, A.TICKET_READ, parent)


def test_the_work_scope_floor_names_approver_and_the_bound_groups_only() -> None:
    policy = demo().policy
    assert policy.work_scope(Role.APPROVER, TicketType.DATA_BREACH, {"ciso-office"}) is None
    assert policy.work_scope(Role.APPROVER, TicketType.DATA_BREACH, set()) is None
    assert policy.work_scope(Role.APPROVER, TicketType.DATA_BREACH, {"dpo-eu"}) is not None
    assert (
        policy.work_scope(Role.APPROVER, TicketType.DATA_BREACH, {"dpo-ch", "soc-l2"}) is not None
    )


def test_the_owner_team_gains_nothing_and_a_dpo_gains_twelve() -> None:
    """sbrunner (``approver``, ``ciso-office``) is no gainer of the breach version, so the
    owner approval is not refused with ``owner_is_gainer`` (G5); each DPO gains the twelve
    breach permissions."""
    c14 = compile_rbac(
        {
            **{p.stem: p.read_bytes() for p in sorted((REPO / "config" / "rbac").glob("*.yaml"))},
            "attributes": _documents()["attributes"],
        }
    )
    owner = permissions(demo(), frozenset({Role.APPROVER}), frozenset({"ciso-office"}))
    before = permissions(c14, frozenset({Role.APPROVER}), frozenset({"ciso-office"}))
    assert owner == before
    for team in ("dpo-ch", "dpo-eu"):
        dpo = permissions(demo(), frozenset({Role.APPROVER}), frozenset({team}))
        was = permissions(c14, frozenset({Role.APPROVER}), frozenset({team}))
        gained = dpo - was
        assert len(gained) == 12, sorted(str(g) for g in gained)
        assert all(t in {TicketType.DATA_BREACH, TicketType.INCIDENT} for _, t, _, _ in gained)


def correct(
    subject: Actor,
    resource: Resource = BREACH_CH,
    *,
    requester: str = "dpo-ch-2",
    approvals: tuple[ApprovalRecord, ...] = (),
    team: str = "dpo-ch",
    policy: PolicySet | None = None,
) -> Reason:
    """The decision on a correction of awareness (AN-060)."""
    with use_policy(policy or demo().policy):
        return may_decide_breach_correction(
            subject,
            resource,
            controller_id=CH,
            dpo_team_id=team,
            requester_id=requester,
            approvals=approvals,
        ).reason


@pytest.mark.parametrize("state", sorted(CORRECTION_STATES))
def test_another_dpo_of_the_team_decides_a_correction_in_every_open_state(state: str) -> None:
    assert correct(DPO_CH, replace(BREACH_CH, state=state)) is R.ALLOWED


def test_a_correction_of_a_closed_breach_is_never_decided() -> None:
    assert correct(DPO_CH, replace(BREACH_CH, state="closed")) is R.NOT_WAITING


def test_the_requester_the_breach_requester_and_the_creator_never_decide_a_correction() -> None:
    assert correct(DPO_CH, requester="dpo-ch-1") is R.SELF_APPROVAL
    opener = person("opener", Role.APPROVER, teams=("dpo-ch",))
    assert correct(opener) is R.SELF_APPROVAL


def test_a_correction_is_decided_by_the_team_only_once_and_never_by_l1() -> None:
    assert correct(APPROVER) is not R.ALLOWED
    assert correct(DPO_EU) is not R.ALLOWED
    assert correct(person("l1-dpo", Role.ANALYST_L1, teams=("dpo-ch",))) is R.NO_RULE
    approved = (ApprovalRecord(step=1, approver_id="dpo-ch-3", approved=True),)
    assert correct(DPO_CH, approvals=approved) is R.ALREADY_DECIDED
    assert correct(DPO_CH, team="dpo-eu") is R.BREACH_STEPS_MISMATCH
    assert correct(DPO_CH, policy=BASELINE) is R.BREACH_STEPS_MISMATCH
    assert correct(DPO_CH, INCIDENT) is R.WRONG_RESOURCE
