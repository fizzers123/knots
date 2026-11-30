"""AN-020 (ADR 0029 IR2, IR3, IR5, IR7): insider cases (the stub, the case and the identity),
the two case roles, the reveal, collection and extension steps, and legal holds, on the
shipped baseline and on the demo's analyst ``rbac`` version (``config/rbac/next/``).
"""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from functools import cache
from pathlib import Path

import pytest

from vibesoar_contracts.enums import Classification, RiskClass, Role, TicketType
from vibesoar_contracts.insider import InsiderTriggerKind
from vibesoar_contracts.legal_holds import LegalHoldStatus
from vibesoar_contracts.roles import RoleConflictRule
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.baseline import BASELINE
from vibesoar_policy.classification import has_read_grant, ticket_grant
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_baseline, compile_rbac, load_compiled
from vibesoar_policy.config.impact import full_structural_diff, permissions
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail
from vibesoar_policy.config.suite import load_suites, run_suites
from vibesoar_policy.config.sweep import guardrail_sweep
from vibesoar_policy.config.vocabulary import BASE_CONFLICTS, LATE_ROLES
from vibesoar_policy.engine import can, ticket_type_enabled
from vibesoar_policy.four_eyes import check_approver
from vibesoar_policy.insider import (
    hold_resource,
    may_decide_case_step,
    may_name_reader,
    may_open_case,
    may_request,
    owning_teams,
    read_level,
)
from vibesoar_policy.model import (
    Action,
    Actor,
    ApprovalRecord,
    Decision,
    InsiderCaseFacts,
    InsiderReadLevel,
    PendingStep,
    Reason,
    Resource,
    ResourceKind,
)
from vibesoar_policy.policy_set import InsiderStep
from vibesoar_policy.roles import (
    ActivationRefusal,
    check_activation,
    conflict,
    reachable_role_sets,
)

SINGLE_POLICY_SOURCE = True
"""Each test names the version it decides under (the baseline or the demo's insider one)."""

A, R, L = Action, Reason, InsiderReadLevel
REPO = Path(__file__).resolve().parents[3]
DEMO = REPO / "config" / "rbac" / "next"
SUITES = (REPO / "config" / "rbac" / "tests", DEMO / "tests")
DPO_RELEASE = (
    "  release: [{ roles: [legal_counsel], scope: group, group: legal }]\n",
    "  release: [{ roles: [approver], scope: group, group: dpo-ch }]\n",
)


def _documents() -> dict[str, bytes]:
    return {p.stem: p.read_bytes() for p in sorted(DEMO.glob("*.yaml"))}


@cache
def demo() -> CompiledRbac:
    return compile_rbac(_documents())


def _edited(*edits: tuple[str, str, str]) -> dict[str, bytes]:
    files = _documents()
    for document, old, new in edits:
        text = files[document].decode()
        assert old in text, old
        files[document] = text.replace(old, new, 1).encode()
    return files


def _refusals(*edits: tuple[str, str, str]) -> set[tuple[str, str, Guardrail | None]]:
    with pytest.raises(ConfigRefusedError) as raised:
        compile_rbac(_edited(*edits))
    return {(r.path, r.reason.value, r.guardrail) for r in raised.value.refusals}


@contextmanager
def under(compiled: CompiledRbac) -> Iterator[None]:
    with use_policy(compiled.policy), use_attributes(compiled.attributes):
        yield


def person(
    user_id: str,
    *roles: Role,
    teams: tuple[str, ...] = (),
    clearance: Classification = Classification.CID,
    grants: frozenset[str] = frozenset(),
) -> Actor:
    return Actor(user_id, frozenset(roles), frozenset(teams), clearance, grants)


INVESTIGATOR = person("pfrei", Role.ANALYST_L2, teams=("insider-risk",))
COLLEAGUE = person("irt2", Role.ANALYST_L2, teams=("insider-risk",))
RESPONDER = person("irt3", Role.INCIDENT_RESPONDER, teams=("insider-risk",))
SOC_L2 = person("soc2", Role.ANALYST_L2, teams=("soc-l2",))
SOC_L1 = person("soc1", Role.ANALYST_L1, teams=("soc-l1",))
SOC_LEAD = person("lead", Role.SOC_LEAD, teams=("soc-leads",))
L1_IN_TEAM = person("irt-l1", Role.ANALYST_L1, teams=("insider-risk",))
APPROVER_IN_TEAM = person("irt-approver", Role.APPROVER, teams=("insider-risk",))
AUDITOR = person("audit", Role.AUDITOR, clearance=Classification.CONFIDENTIAL)
ADMIN = person("admin", Role.PLATFORM_ADMIN)
EMPLOYEE = person("u10227", Role.EMPLOYEE)
HR = person("hbaer", Role.HR_CASE_OFFICER, teams=("hr-er",))
HR_OUTSIDE = person("hr-other", Role.HR_CASE_OFFICER, teams=("service-desk",))
LEGAL = person("ylang", Role.LEGAL_COUNSEL, teams=("legal",))
LEGAL_SECOND = person("mkessler", Role.LEGAL_COUNSEL, teams=("legal",))
DPO = person("nmarti", Role.APPROVER, teams=("dpo-ch",))

HR_STEP = PendingStep(frozenset({Role.HR_CASE_OFFICER}), "hr-er")
LEGAL_STEP = PendingStep(frozenset({Role.LEGAL_COUNSEL}), "legal")
CASE = Resource(
    kind=ResourceKind.TICKET,
    id="SEC-ITP-48401",
    ticket_type=TicketType.INSIDER_CASE,
    state="investigating",
    classification=Classification.CONFIDENTIAL,
    assignment_group_id="insider-risk",
    requester_id="pfrei",
    creator_id="pfrei",
    insider=InsiderCaseFacts(),
)
TRIGGER = Resource(
    kind=ResourceKind.TICKET,
    id="SEC-INC-48198",
    ticket_type=TicketType.INCIDENT,
    state="contained",
    classification=Classification.CID,
    assignment_group_id="insider-risk",
)
SIGNAL = replace(CASE, kind=ResourceKind.SIGNAL, id="sig-1", ticket_id=CASE.id)
EVERYONE = (
    INVESTIGATOR,
    COLLEAGUE,
    RESPONDER,
    SOC_L2,
    SOC_L1,
    SOC_LEAD,
    L1_IN_TEAM,
    APPROVER_IN_TEAM,
    AUDITOR,
    ADMIN,
    EMPLOYEE,
    HR,
    LEGAL,
    DPO,
)


def facts(
    *,
    named_ids: frozenset[str] = frozenset(),
    pending_steps: tuple[PendingStep, ...] = (),
    revealed_to: frozenset[str] = frozenset(),
) -> Resource:
    return replace(
        CASE,
        insider=InsiderCaseFacts(
            named_ids=named_ids, pending_steps=pending_steps, revealed_to=revealed_to
        ),
    )


def test_the_baseline_is_unchanged_and_names_no_insider_case() -> None:
    golden = REPO / "packages" / "policy" / "tests" / "golden" / "policy-2026-11.json"
    assert compile_baseline().policy.to_json() == golden.read_text(encoding="utf-8")
    assert BASELINE.conflict_matrix == BASE_CONFLICTS
    assert not BASELINE.insider_requirements
    assert BASELINE.legal_hold_release_requirement is None
    assert all(not BASELINE.rules[role] for role in LATE_ROLES)
    assert not set(BASELINE.role_order) & LATE_ROLES


def test_with_the_baseline_nobody_reads_or_opens_a_case() -> None:
    """Nobody, in every role set that one person eligible for every role can hold."""
    with use_policy(compile_baseline().policy):
        assert not ticket_type_enabled(TicketType.INSIDER_CASE)
        case = facts(revealed_to=frozenset({p.user_id for p in EVERYONE}))
        for subject in EVERYONE:
            assert read_level(subject, case) is L.NONE, subject.user_id
            for action in (A.TICKET_READ, A.TICKET_COMMENT, A.TICKET_WATCH, A.INSIDER_OPEN):
                assert not can(subject, action, case), (subject.user_id, action)
            assert not can(subject, A.SIGNAL_READ, SIGNAL)
            for kind in InsiderTriggerKind:
                assert not may_open_case(subject, CASE, trigger_kind=kind, trigger=TRIGGER)
        for roles in reachable_role_sets(frozenset(Role)):
            subject = person("someone", *roles, teams=("insider-risk", "hr-er", "legal"))
            assert read_level(subject, case) is L.NONE


def test_with_the_baseline_a_case_role_cannot_be_activated() -> None:
    from datetime import UTC, datetime, timedelta

    now = datetime(2026, 11, 17, tzinfo=UTC)
    with use_policy(compile_baseline().policy):
        for role in LATE_ROLES:
            check = check_activation(
                role,
                eligible=frozenset({role, Role.EMPLOYEE}),
                active=frozenset({Role.EMPLOYEE}),
                duration=timedelta(hours=1),
                step_up_at=now,
                now=now,
            )
            assert check.refusal is ActivationRefusal.NOT_ELIGIBLE
            assert conflict(role, Role.AUDITOR) is RoleConflictRule.AUDITOR_ALONE
            assert conflict(role, Role.ANALYST_L2) is RoleConflictRule.CASE_ROLE_ALONE
            assert conflict(role, Role.EMPLOYEE) is None


def test_the_demo_version_compiles_passes_every_suite_and_the_sweep() -> None:
    compiled = demo()
    assert load_compiled(compiled.to_json()) == compiled
    files = {p.stem: p.read_bytes() for d in SUITES for p in sorted(d.glob("*.yaml"))}
    with under(compiled):
        result = run_suites(compiled.policy, load_suites(files))
    assert result.failures == (), result.failures
    assert "soc-reads-no-case" in result.passed_case_ids
    assert guardrail_sweep(compiled.policy).passed


def test_the_owning_team_is_the_one_holding_the_topic() -> None:
    with under(demo()):
        assert owning_teams() == frozenset({"insider-risk"})


@pytest.mark.parametrize("subject", [SOC_L2, SOC_L1, SOC_LEAD, L1_IN_TEAM])
def test_a_soc_reader_outside_the_case_sees_only_the_stub(subject: Actor) -> None:
    """The ticket's own data never widens it: requester, assignee, a grant."""
    case = facts(named_ids=frozenset({subject.user_id}), revealed_to=frozenset({subject.user_id}))
    with under(demo()):
        assert read_level(subject, case) is L.STUB
        for action in (A.TICKET_READ, A.TICKET_WATCH, A.TICKET_COMMENT, A.CID_REVEAL):
            assert not can(subject, action, case), action
        assert not can(subject, A.SIGNAL_READ, SIGNAL)
        for variant in (
            replace(case, requester_id=subject.user_id, creator_id=subject.user_id),
            replace(case, assignee_id=subject.user_id, data_owner_id=subject.user_id),
        ):
            assert not can(subject, A.TICKET_READ, variant)
        granted = replace(subject, grants=frozenset({ticket_grant(CASE.id)}))
        assert has_read_grant(granted, CASE.id)
        assert not can(granted, A.TICKET_READ, case)


@pytest.mark.parametrize("subject", [INVESTIGATOR, COLLEAGUE, RESPONDER])
def test_the_owning_team_reads_and_works_the_case_pseudonymised(subject: Actor) -> None:
    with under(demo()):
        assert read_level(subject, CASE) is L.CASE
        for action in (
            A.TICKET_READ,
            A.TICKET_WATCH,
            A.TICKET_COMMENT,
            A.TICKET_UPDATE,
            A.TICKET_TRANSITION,
            A.TICKET_ASSIGN,
            A.INSIDER_REVEAL_REQUEST,
            A.INSIDER_COLLECTION_REQUEST,
            A.INSIDER_EXTENSION_REQUEST,
        ):
            assert can(subject, action, CASE), action
        assert can(subject, A.SIGNAL_READ, SIGNAL)
        for action in (A.TICKET_RECLASSIFY, A.CID_REVEAL, A.TICKET_DECIDE, A.TICKET_CREATE):
            assert not can(subject, action, CASE), action


def test_the_team_alone_or_the_hr_topic_gives_nothing() -> None:
    """Without the topic the investigator still sees the stub, because ``hr`` is still
    granted to the team; an approver in the team is not of the topic."""
    without_topic = compile_rbac(
        _edited(
            (
                "attributes",
                "ceiling in code: the SOC roles\n    grantedToTeams: [insider-risk]",
                "ceiling in code: the SOC roles\n    grantedToTeams: []",
            )
        )
    )
    with under(without_topic):
        assert read_level(INVESTIGATOR, CASE) is L.STUB
        assert not can(INVESTIGATOR, A.TICKET_READ, CASE)
    with under(demo()):
        assert read_level(APPROVER_IN_TEAM, CASE) is L.NONE
        outside = person("irt-x", Role.ANALYST_L2, teams=("soc-l2",), grants=frozenset())
        assert read_level(outside, CASE) is L.STUB


def test_the_identity_only_for_a_named_reader_of_an_active_reveal() -> None:
    case = facts(revealed_to=frozenset({"pfrei"}))
    with under(demo()):
        assert read_level(INVESTIGATOR, case) is L.IDENTITY
        assert read_level(COLLEAGUE, case) is L.CASE
        assert (
            read_level(
                SOC_L2,
                replace(case, insider=replace(InsiderCaseFacts(), revealed_to=frozenset({"soc2"}))),
            )
            is L.STUB
        )
        uncleared = replace(INVESTIGATOR, max_classification=Classification.INTERNAL)
        assert read_level(uncleared, case) is L.CASE
        assert can(uncleared, A.TICKET_READ, case).reason is R.ALLOWED_MASKED


def test_the_auditor_reads_the_case_pseudonymised_read_only() -> None:
    """Never the identity, even when named, and never the evidence payloads."""
    case = facts(revealed_to=frozenset({"audit"}))
    with under(demo()):
        assert read_level(AUDITOR, case) is L.CASE
        assert can(AUDITOR, A.TICKET_READ, case)
        cid = replace(case, classification=Classification.CID)
        assert can(AUDITOR, A.TICKET_READ, cid).reason is R.ALLOWED_MASKED
        for action in (A.TICKET_COMMENT, A.TICKET_WATCH, A.INSIDER_REVEAL_REQUEST):
            assert not can(AUDITOR, action, case), action
        assert not can(AUDITOR, A.SIGNAL_READ, SIGNAL)


@pytest.mark.parametrize("subject", [ADMIN, EMPLOYEE, DPO, APPROVER_IN_TEAM])
def test_platform_admin_employee_and_approvers_get_nothing(subject: Actor) -> None:
    case = facts(
        named_ids=frozenset({subject.user_id}),
        revealed_to=frozenset({subject.user_id}),
        pending_steps=(PendingStep(frozenset(Role), "insider-risk"),),
    )
    case = replace(case, requester_id=subject.user_id, creator_id=subject.user_id)
    with under(demo()):
        assert read_level(subject, case) is L.NONE
        for action in A:
            assert not can(subject, action, case), action


def test_a_case_role_reads_only_while_named_or_a_step_of_theirs_waits() -> None:
    with under(demo()):
        for subject in (HR, LEGAL):
            assert read_level(subject, CASE) is L.NONE
            assert read_level(subject, facts(named_ids=frozenset({subject.user_id}))) is L.CASE
        assert read_level(HR, facts(pending_steps=(HR_STEP,))) is L.CASE
        assert read_level(LEGAL, facts(pending_steps=(HR_STEP,))) is L.NONE
        assert read_level(LEGAL, facts(pending_steps=(LEGAL_STEP,))) is L.CASE
        assert read_level(HR_OUTSIDE, facts(pending_steps=(HR_STEP,))) is L.NONE
        named = facts(named_ids=frozenset({"hbaer"}), revealed_to=frozenset({"hbaer"}))
        assert read_level(HR, named) is L.IDENTITY
        for action in (A.TICKET_COMMENT, A.TICKET_UPDATE, A.TICKET_WATCH, A.INSIDER_REVEAL_REQUEST):
            assert not can(HR, action, named), action
        assert not can(HR, A.SIGNAL_READ, SIGNAL)


def test_case_roles_read_no_other_ticket_and_decide_nothing_general() -> None:
    incident = replace(TRIGGER, assignment_group_id="hr-er", requester_id="hbaer")
    run = Resource(
        kind=ResourceKind.ACTION_RUN,
        ticket_type=TicketType.INCIDENT,
        state="waiting_for_approval",
        assignment_group_id="legal",
        requester_id="x",
        creator_id="x",
        risk_class=RiskClass.MEDIUM,
    )
    with under(demo()):
        for subject in (HR, LEGAL):
            for action in (A.TICKET_READ, A.TICKET_CREATE, A.SIGNAL_READ, A.INVENTORY_READ):
                assert not can(subject, action, incident), (subject.user_id, action)
            assert not can(subject, A.ACTION_RUN_DECIDE, run)
            granted = replace(subject, grants=frozenset({ticket_grant(TRIGGER.id)}))
            assert not has_read_grant(granted, TRIGGER.id)
            assert not check_approver(subject, run)


def test_each_case_role_is_active_alone() -> None:
    rules = {e.rule for e in demo().policy.conflict_matrix}
    assert rules == set(RoleConflictRule)
    with under(demo()):
        for role in (Role.HR_CASE_OFFICER, Role.LEGAL_COUNSEL):
            for other in Role:
                if other in {role, Role.EMPLOYEE}:
                    continue
                assert conflict(role, other) is not None, (role, other)
        sets = reachable_role_sets(frozenset(Role))
        assert frozenset({Role.HR_CASE_OFFICER, Role.EMPLOYEE}) in sets
        assert all(
            len(s - {Role.EMPLOYEE}) == 1
            for s in sets
            if s & {Role.HR_CASE_OFFICER, Role.LEGAL_COUNSEL}
        )


def test_who_opens_a_case() -> None:
    """Opening (IR2): a DLP trigger needs its incident."""
    dlp, hr, legal = (
        InsiderTriggerKind.DLP_INCIDENT,
        InsiderTriggerKind.HR_REFERRAL,
        InsiderTriggerKind.LEGAL_REQUEST,
    )
    whistle = InsiderTriggerKind.WHISTLEBLOWING_REPORT
    with under(demo()):
        assert may_open_case(INVESTIGATOR, CASE, trigger_kind=dlp, trigger=TRIGGER)
        assert may_open_case(INVESTIGATOR, CASE, trigger_kind=whistle)
        assert not may_open_case(INVESTIGATOR, CASE, trigger_kind=dlp)
        unread = replace(TRIGGER, assignment_group_id="soc-l2")
        assert not may_open_case(INVESTIGATOR, CASE, trigger_kind=dlp, trigger=unread)
        assert not may_open_case(SOC_L2, CASE, trigger_kind=dlp, trigger=TRIGGER)
        assert not may_open_case(INVESTIGATOR, CASE, trigger_kind=hr)
        assert may_open_case(HR, CASE, trigger_kind=hr)
        assert not may_open_case(HR, CASE, trigger_kind=legal)
        assert not may_open_case(HR, CASE, trigger_kind=dlp, trigger=TRIGGER)
        assert may_open_case(LEGAL, CASE, trigger_kind=legal)
        refused = may_open_case(INVESTIGATOR, CASE, trigger_kind=whistle, by_person=False)
        assert refused.reason is R.TRIGGER_NOT_BY_PERSON
        elsewhere = replace(CASE, assignment_group_id="soc-l2")
        assert may_open_case(HR, elsewhere, trigger_kind=hr).reason is R.WRONG_RESOURCE


def reveal(
    subject: Actor,
    *,
    approvals: tuple[ApprovalRecord, ...] = (),
    case: Resource = CASE,
    readers: frozenset[str] = frozenset({"irt2"}),
) -> Reason | None:
    """The reveal step; collection and extension follow the same steps (IR5, IRG6, IR6)."""
    decision = may_decide_case_step(
        subject,
        case,
        step=InsiderStep.REVEAL,
        requester_id="pfrei",
        named_reader_ids=readers,
        approvals=approvals,
    )
    return None if decision else decision.reason


def test_hr_then_legal_two_distinct_people() -> None:
    """HR decides first."""
    hr_done = (ApprovalRecord(1, "hbaer", approved=True),)
    with under(demo()):
        assert reveal(HR) is None
        assert reveal(LEGAL) is R.NOT_ELIGIBLE_APPROVER
        assert reveal(LEGAL, approvals=hr_done) is None
        assert reveal(LEGAL_SECOND, approvals=hr_done) is None
        assert reveal(HR, approvals=hr_done) is R.SAME_APPROVER_TWICE


def test_the_reveal_steps_refuse_the_requester_a_named_reader_and_an_outsider() -> None:
    requester_in_hr = person("pfrei", Role.HR_CASE_OFFICER, teams=("hr-er",))
    reader_in_hr = person("irt2", Role.HR_CASE_OFFICER, teams=("hr-er",))
    opener_in_hr = person("opener", Role.HR_CASE_OFFICER, teams=("hr-er",))
    hr_done = (ApprovalRecord(1, "hbaer", approved=True),)
    with under(demo()):
        assert reveal(requester_in_hr) is R.SELF_APPROVAL
        assert reveal(reader_in_hr) is R.NAMED_READER
        assert reveal(opener_in_hr, case=replace(CASE, creator_id="opener")) is R.SELF_APPROVAL
        assert reveal(HR_OUTSIDE) is R.NOT_ELIGIBLE_APPROVER
        legal_outside = person("l-x", Role.LEGAL_COUNSEL, teams=("hr-er",))
        assert reveal(legal_outside, approvals=hr_done) is R.NOT_ELIGIBLE_APPROVER
        assert reveal(INVESTIGATOR) is R.NO_RULE
        assert reveal(DPO) is R.NO_RULE


def test_one_rejection_ends_a_reveal_and_a_closed_case_takes_none() -> None:
    rejected = (ApprovalRecord(1, "hbaer", approved=False),)
    with under(demo()):
        assert reveal(LEGAL, approvals=rejected) is R.ALREADY_DECIDED
        assert reveal(HR, case=replace(CASE, state="closed")) is R.CASE_CLOSED
        assert may_request(
            INVESTIGATOR, replace(CASE, state="closed"), InsiderStep.REVEAL
        ).reason is (R.CASE_CLOSED)


def test_collections_and_extensions_are_legals_never_the_requesters() -> None:
    with under(demo()):
        for step in (InsiderStep.COLLECTION, InsiderStep.EXTENSION):

            def decide(subject: Actor, step: InsiderStep = step) -> Decision:
                return may_decide_case_step(subject, CASE, step=step, requester_id="pfrei")

            assert decide(LEGAL)
            assert decide(HR).reason is R.NO_RULE
            assert decide(person("pfrei", Role.LEGAL_COUNSEL, teams=("legal",))).reason is (
                R.SELF_APPROVAL
            )
            assert may_request(INVESTIGATOR, CASE, step)
            assert not may_request(SOC_L2, CASE, step)


START = (
    "  start: [{ roles: [legal_counsel], scope: group, group: legal }]"
    " # IR2, AN-044: whistleblowing\n"
)
"""The demo's start step (AN-044) as ``approvals.yaml`` writes it."""


OPEN_CASE = replace(CASE, state="open")


def start(subject: Actor, *, requester: str = "pfrei", case: Resource = OPEN_CASE) -> Reason | None:
    decision = may_decide_case_step(subject, case, step=InsiderStep.START, requester_id=requester)
    return None if decision else decision.reason


def test_legal_decides_a_whistleblowing_start_never_its_requester() -> None:
    """AN-044 (ADR 0029 IR2): one Legal ``group`` step; the owning team asks. A team
    member who is also Legal and asked never decides it."""
    both = person("pfrei", Role.ANALYST_L2, Role.LEGAL_COUNSEL, teams=("insider-risk", "legal"))
    with under(demo()):
        assert start(LEGAL) is None
        assert start(LEGAL_SECOND) is None
        assert start(both) is R.SELF_APPROVAL
        assert start(person("l-x", Role.LEGAL_COUNSEL, teams=("hr-er",))) is (
            R.NOT_ELIGIBLE_APPROVER
        )
        for nobody in (HR, INVESTIGATOR, AUDITOR, DPO, ADMIN, SOC_L2):
            assert start(nobody) is R.NO_RULE, nobody.user_id
        assert start(LEGAL, case=replace(CASE, state="closed")) is R.CASE_CLOSED
        assert may_request(INVESTIGATOR, OPEN_CASE, InsiderStep.START)
        assert not may_request(SOC_L2, OPEN_CASE, InsiderStep.START)
        assert not may_request(AUDITOR, OPEN_CASE, InsiderStep.START)
        assert not may_request(LEGAL, OPEN_CASE, InsiderStep.START)


def test_a_version_without_the_start_step_compiles_and_decides_no_start() -> None:
    """A version stored before AN-044 has no ``insider.start``: it still compiles (the
    other steps are required as before) and refuses every start (fail closed)."""
    older = compile_rbac(_edited(("approvals", START, "")))
    assert InsiderStep.START not in older.policy.insider_requirements
    with under(older):
        assert start(LEGAL) is R.INSIDER_STEPS_MISSING
    assert InsiderStep.START in demo().policy.insider_requirements


def test_a_start_step_below_the_legal_floor_is_refused() -> None:
    for below in (
        "  start: [{ roles: [hr_case_officer], scope: group, group: hr-er }]\n",
        "  start: [{ roles: [legal_counsel] }]\n",
        "  start: []\n",
    ):
        found = _refusals(("approvals", START, below))
        assert ("approvals.insider.start", "insider_step_below_floor", Guardrail.G4) in found, below


def test_without_steps_every_decision_is_refused() -> None:
    with use_policy(compile_baseline().policy):
        assert reveal(HR) is R.WRONG_RESOURCE or reveal(HR) is R.NO_RULE
    no_steps = replace(demo().policy, insider_requirements={})
    with use_policy(no_steps), use_attributes(demo().attributes):
        assert reveal(HR) is R.INSIDER_STEPS_MISSING


def test_reveal_readers_are_the_team_or_a_case_role() -> None:
    with under(demo()):
        assert may_name_reader(COLLEAGUE, CASE)
        assert may_name_reader(LEGAL, CASE)
        assert not may_name_reader(SOC_L2, CASE)
        assert not may_name_reader(AUDITOR, CASE)
        assert not may_name_reader(DPO, CASE)


HOLD = hold_resource(
    "LH-1", LegalHoldStatus.RELEASE_REQUESTED, ordered_by="ylang", release_requested_by="mkessler"
)
"""A legal hold (IR7) whose release is requested."""


def test_legal_counsel_orders_reads_and_tracks_holds_auditor_reads() -> None:
    active = hold_resource("LH-1", LegalHoldStatus.ACTIVE, ordered_by="ylang")
    with under(demo()):
        for action in (
            A.LEGAL_HOLD_ORDER,
            A.LEGAL_HOLD_READ,
            A.LEGAL_HOLD_TASK,
            A.LEGAL_HOLD_RELEASE_REQUEST,
        ):
            assert can(LEGAL, action, active), action
            assert not can(HR, action, active), action
            assert not can(ADMIN, action, active), action
            assert not can(INVESTIGATOR, action, active), action
        assert can(AUDITOR, A.LEGAL_HOLD_READ, active)
        assert not can(AUDITOR, A.LEGAL_HOLD_ORDER, active)


def test_a_release_needs_a_second_person_never_the_requester_or_the_orderer() -> None:
    """``LEGAL`` ordered the hold."""
    third = person("third", Role.LEGAL_COUNSEL, teams=("legal",))
    with under(demo()):
        assert can(third, A.LEGAL_HOLD_RELEASE_DECIDE, HOLD)
        assert can(LEGAL, A.LEGAL_HOLD_RELEASE_DECIDE, HOLD).reason is R.SELF_APPROVAL
        assert can(LEGAL_SECOND, A.LEGAL_HOLD_RELEASE_DECIDE, HOLD).reason is R.SELF_APPROVAL
        active = replace(HOLD, state=LegalHoldStatus.ACTIVE.value)
        assert can(third, A.LEGAL_HOLD_RELEASE_DECIDE, active).reason is R.NOT_WAITING
        done = (ApprovalRecord(1, "third", approved=True),)
        from vibesoar_policy.model import Context

        assert not can(third, A.LEGAL_HOLD_RELEASE_DECIDE, HOLD, Context(approvals=done))
    no_release = replace(demo().policy, legal_hold_release_requirement=None)
    with use_policy(no_release):
        assert can(third, A.LEGAL_HOLD_RELEASE_DECIDE, HOLD).reason is R.INSIDER_STEPS_MISSING


def test_the_dpo_alternative_is_a_content_choice_the_guard_keeps_bound() -> None:
    alternative = compile_rbac(
        _edited(
            ("approvals", *DPO_RELEASE),
            (
                "roles",
                "      notebook.approve_owner: global # the owner team's approval of a notebook"
                " (NB-002, K5)\n",
                "      notebook.approve_owner: global # the owner team's approval of a notebook"
                " (NB-002, K5)\n"
                "      legal_hold.release_decide: global\n",
            ),
        )
    )
    run = Resource(
        kind=ResourceKind.ACTION_RUN,
        ticket_type=TicketType.INCIDENT,
        state="waiting_for_approval",
        assignment_group_id="soc-l2",
        requester_id="x",
        creator_id="x",
        risk_class=RiskClass.MEDIUM,
    )
    with under(alternative):
        assert can(DPO, A.LEGAL_HOLD_RELEASE_DECIDE, HOLD)
        assert not can(LEGAL_SECOND, A.LEGAL_HOLD_RELEASE_DECIDE, HOLD)
        assert can(DPO, A.ACTION_RUN_DECIDE, run).reason is R.APPROVER_GROUP_BOUND
        outside = person("approver-x", Role.APPROVER)
        assert not can(outside, A.LEGAL_HOLD_RELEASE_DECIDE, HOLD)


def test_a_case_role_beyond_its_ceiling_is_refused() -> None:
    found = _refusals(
        (
            "roles",
            "      insider.open: global # an HR referral (IR2); the case belongs to the owning"
            " team\n",
            "      insider.open: global\n      ticket.read: global\n     "
            " insider.collection_decide: involved\n",
        ),
    )
    assert (
        "roles.hr_case_officer.actions.ticket.read",
        "case_role_ceiling",
        Guardrail.G13,
    ) in found
    assert (
        "roles.hr_case_officer.actions.insider.collection_decide",
        "case_role_ceiling",
        Guardrail.G13,
    ) in found


def test_a_case_role_action_has_its_one_scope() -> None:
    found = _refusals(
        (
            "roles",
            "      insider.case_read: involved # named on a case or an HR step pending (code);"
            " pseudonymised\n",
            "      insider.case_read: global\n",
        ),
    )
    assert (
        "roles.hr_case_officer.actions.insider.case_read",
        "case_role_scope_fixed",
        Guardrail.G14,
    ) in found


def test_nobody_else_holds_the_case_roles_actions() -> None:
    found = _refusals(
        (
            "roles",
            "      inventory.read: global\n      tag.read: global\n      connector.approve_owner",
            "      inventory.read: global\n      tag.read: global\n      legal_hold.order: global\n"
            "      insider.case_read: involved\n      connector.approve_owner",
        ),
    )
    assert ("roles.approver.actions.legal_hold.order", "case_role_ceiling", Guardrail.G13) in found
    assert ("roles.approver.actions.insider.case_read", "case_role_ceiling", Guardrail.G13) in found


def test_the_insider_topic_has_its_ceiling() -> None:
    found = _refusals(
        (
            "attributes",
            "    roles: [analyst_l2, incident_responder, soc_lead] # ceiling in code: the SOC"
            " roles",
            "    roles: [analyst_l2, approver]",
        ),
    )
    assert ("attributes.needToKnow.insider.roles", "need_to_know_ceiling", Guardrail.G13) in found


def test_only_the_auditor_reads_a_case_by_type_and_only_the_ceiling_works_one() -> None:
    found = _refusals(
        (
            "roles",
            "      firewall_request: global # GP-009, decision of the user 2026-11-01\n",
            "      firewall_request: global # GP-009, decision of the user 2026-11-01\n     "
            " insider_case: global\n",
        ),
    )
    assert (
        "roles.analyst_l1.readByTicketType.insider_case",
        "insider_read_not_allowed",
        Guardrail.G13,
    ) in found
    found = _refusals(
        (
            "roles",
            "      data_breach: work # read, watch, comment, update, transition, assign,"
            " breach.*; never wider\n",
            "      data_breach: work\n      insider_case: work\n",
        ),
    )
    assert (
        "roles.approver.workByTicketType.insider_case",
        "insider_work_not_allowed",
        Guardrail.G13,
    ) in found


def test_the_reveal_is_hr_then_legal_in_group_steps() -> None:
    one_step = _refusals(
        ("approvals", "    - { roles: [hr_case_officer], scope: group, group: hr-er }\n", ""),
    )
    assert ("approvals.insider.reveal", "insider_step_below_floor", Guardrail.G4) in one_step
    not_group = _refusals(
        (
            "approvals",
            "  collection: [{ roles: [legal_counsel], scope: group, group: legal }]",
            "  collection: [{ roles: [legal_counsel] }]",
        ),
    )
    assert ("approvals.insider.collection", "insider_step_below_floor", Guardrail.G4) in not_group
    hr_collects = _refusals(
        (
            "approvals",
            "  extension: [{ roles: [legal_counsel], scope: group, group: legal }]",
            "  extension: [{ roles: [hr_case_officer], scope: group, group: hr-er }]",
        ),
    )
    assert ("approvals.insider.extension", "insider_step_below_floor", Guardrail.G4) in hr_collects


def test_an_enabled_insider_case_needs_its_steps() -> None:
    text = _documents()["approvals"].decode()
    start = text.index("insider: #")
    end = text.index("legalHolds: #")
    files = _documents()
    files["approvals"] = (text[:start] + text[end:]).encode()
    with pytest.raises(ConfigRefusedError) as raised:
        compile_rbac(files)
    assert ("approvals.insider", "insider_steps_missing") in {
        (r.path, r.reason.value) for r in raised.value.refusals
    }


def test_a_case_role_fills_no_general_step_and_an_unbound_approver_no_release() -> None:
    found = _refusals(
        (
            "approvals",
            "accessSession: [{ roles: approver }]",
            "accessSession: [{ roles: [approver, legal_counsel] }]",
        ),
    )
    assert ("approvals.accessSession[0].roles", "case_role_step_not_allowed", Guardrail.G4) in found
    found = _refusals(
        (
            "approvals",
            DPO_RELEASE[0],
            "  release: [{ roles: [approver], scope: group, group: legal }]\n",
        ),
    )
    assert ("approvals.legalHolds.release[0].group", "group_step_not_bound", Guardrail.G4) in found


def test_a_late_role_is_configured_completely_or_not_at_all() -> None:
    found = _refusals(
        (
            "activation",
            "  - hr_case_officer # ADR 0029 IR3: each active alone (code, case_role_alone)\n",
            "",
        )
    )
    assert ("roles.hr_case_officer", "late_role_incomplete", Guardrail.G12) in found
    found = _refusals(
        (
            "activation",
            "[approver, incident_responder, soc_lead, auditor, platform_admin, hr_case_officer,"
            " legal_counsel]",
            "[approver, incident_responder, soc_lead, auditor, platform_admin, legal_counsel]",
        ),
    )
    assert ("activation.stepUp", "step_up_floor", Guardrail.G12) in found


def test_the_impact_report_names_the_new_rules() -> None:
    with use_policy(compile_baseline().policy):
        diff = full_structural_diff(compile_baseline(), demo())
    paths = {line.path for line in diff}
    assert "approvals.insider.reveal" in paths
    assert "approvals.legalHolds.release" in paths
    assert "roles.analyst_l2.workByTicketType.insider_case" in paths
    assert "roles.legal_counsel.actions.legal_hold.order" in paths
    widened = {line.path: line.direction.value for line in diff}
    assert widened["approvals.insider.reveal"] == "wider"


@pytest.mark.parametrize("role", [Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.SOC_LEAD])
def test_the_impact_report_counts_case_work_only_with_the_topic(role: Role) -> None:
    """``engine._insider_workers``: a SOC role works a case only holding the topic
    ``insider`` itself (the owning team). The report lists the work exactly there: the
    impact report counts insider case work as the engine grants it (AN-026)."""

    def works(teams: frozenset[str]) -> bool:
        return any(
            t is TicketType.INSIDER_CASE
            for _, t, _, _ in permissions(demo(), frozenset({role}), teams)
        )

    assert works(frozenset({"insider-risk"}))
    assert works(frozenset({"insider-risk", "soc-l2"}))
    assert not works(frozenset({"soc-l2"}))
    assert not works(frozenset())
    topic = ("", None, None, "insider")
    assert topic in permissions(demo(), frozenset({role}), frozenset({"insider-risk"}))
    assert topic not in permissions(demo(), frozenset({role}), frozenset({"soc-l2"}))
