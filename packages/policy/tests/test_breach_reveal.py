"""AN-046: ``cid`` for the controller's DPO team on its own breaches (ADR 0028 PD7).

- ``revealByTicketType: { data_breach: work }`` for ``approver`` in the demo's analyst
  version: ``cid.reveal`` on a breach for a member of the breach's DPO team with ``cid``
  clearance, never for another team, never without clearance, never by the general rule;
- the bound approver's limit in code (``classification.ceiling_clearance``): a bound
  approver's ``cid`` counts only on the breaches its role reveals; every other ``cid``
  ticket it reads masked or not at all (the parent incident included);
- a general approver (a data owner) with ``cid`` behaves exactly as before;
- the guardrails of ``revealByTicketType``, the impact report and the sweep.
"""

from dataclasses import replace
from functools import cache
from pathlib import Path

import pytest

from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_policy import classification as classification_module
from vibesoar_policy.active import use_policy
from vibesoar_policy.baseline import BASELINE
from vibesoar_policy.classification import ceiling_clearance, clearance, type_clearance
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_baseline, compile_rbac
from vibesoar_policy.config.impact import full_structural_diff, permissions
from vibesoar_policy.config.refusals import ConfigRefusedError, Guardrail
from vibesoar_policy.config.sweep import Invariant, guardrail_sweep
from vibesoar_policy.engine import can
from vibesoar_policy.model import Action, Actor, Reason, Resource, ResourceKind, TicketScope
from vibesoar_policy.policy_set import PolicySet, Scope

A = Action
R = Reason
CID = Classification.CID
REPO = Path(__file__).resolve().parents[3]
NEXT = REPO / "config" / "rbac" / "next"
REVEAL_RULE = (
    "    revealByTicketType: # AN-046: the controller's DPO team reveals CID on its own breaches\n"
    "      data_breach: work # only with cid clearance (code: an approver only in a bound group)\n"
)


def _documents() -> dict[str, bytes]:
    return {p.stem: p.read_bytes() for p in sorted(NEXT.glob("*.yaml"))}


@cache
def demo() -> CompiledRbac:
    return compile_rbac(_documents())


@cache
def without_reveal() -> CompiledRbac:
    """The analyst version as it was before AN-046: no ``revealByTicketType``."""
    files = _documents()
    roles = files["roles"].decode()
    assert REVEAL_RULE in roles
    files["roles"] = roles.replace(REVEAL_RULE, "", 1).encode()
    return compile_rbac(files)


def _refusals(old: str, new: str) -> set[tuple[str, str, Guardrail | None]]:
    files = _documents()
    roles = files["roles"].decode()
    assert old in roles, old
    files["roles"] = roles.replace(old, new, 1).encode()
    with pytest.raises(ConfigRefusedError) as raised:
        compile_rbac(files)
    return {(r.path, r.reason.value, r.guardrail) for r in raised.value.refusals}


def person(user_id: str, *teams: str, clearance: Classification = CID) -> Actor:
    return Actor(user_id, frozenset({Role.APPROVER}), frozenset(teams), clearance)


DPO_EU = person("lschmit", "dpo-eu")
DPO_EU_CONFIDENTIAL = person("pwagner", "dpo-eu", clearance=Classification.CONFIDENTIAL)
DPO_CH = person("nmarti", "dpo-ch", clearance=Classification.CONFIDENTIAL)
DPO_CH_CID = person("abrunold", "dpo-ch")
OWNER_CID = person("owner", "finance")
"""A general approver (a data owner) with ``cid``: not in a bound group."""
AUDITOR = Actor("auditor1", frozenset({Role.AUDITOR}), frozenset(), Classification.CONFIDENTIAL)
ADMIN = Actor("admin1", frozenset({Role.PLATFORM_ADMIN}), frozenset({"platform"}), CID)

BREACH_EU = Resource(
    kind=ResourceKind.TICKET,
    id="SEC-PDB-48420",
    ticket_type=TicketType.DATA_BREACH,
    state="assessing",
    classification=CID,
    assignment_group_id="dpo-eu",
    assignee_id="lschmit",
    requester_id="kzimmermann",
    creator_id="kzimmermann",
)
BREACH_CH = replace(BREACH_EU, id="SEC-PDB-48421", assignment_group_id="dpo-ch", assignee_id=None)
PARENT = Resource(
    kind=ResourceKind.TICKET,
    id="SEC-INC-48226",
    ticket_type=TicketType.INCIDENT,
    state="in_progress",
    classification=CID,
    assignment_group_id="soc-leads",
    breach_children=(TicketScope(assignment_group_id="dpo-eu", assignee_id="lschmit"),),
)


def test_a_dpo_eu_dpo_with_cid_reveals_and_works_their_teams_breach() -> None:
    with use_policy(demo().policy):
        assert can(DPO_EU, A.TICKET_READ, BREACH_EU).reason is R.ALLOWED
        assert can(DPO_EU, A.CID_REVEAL, BREACH_EU)
        for action in (A.BREACH_ASSESS, A.TICKET_COMMENT, A.TICKET_TRANSITION, A.BREACH_DRAFT):
            assert can(DPO_EU, action, BREACH_EU), action
        assert type_clearance(DPO_EU, TicketType.DATA_BREACH) is CID


def test_the_reveal_is_for_the_breachs_own_team_only() -> None:
    with use_policy(demo().policy):
        assert not can(DPO_EU, A.CID_REVEAL, BREACH_CH)
        assert not can(DPO_EU, A.TICKET_READ, BREACH_CH)
        assert can(DPO_CH_CID, A.CID_REVEAL, BREACH_EU).reason is R.OUT_OF_SCOPE


def test_without_cid_clearance_the_breach_stays_masked() -> None:
    with use_policy(demo().policy):
        assert can(DPO_EU_CONFIDENTIAL, A.CID_REVEAL, BREACH_EU).reason is R.CLASSIFICATION
        assert can(DPO_CH, A.CID_REVEAL, BREACH_CH).reason is R.CLASSIFICATION
        assert can(DPO_CH, A.TICKET_READ, BREACH_CH).reason is R.ALLOWED_MASKED
        assert can(DPO_CH, A.BREACH_ASSESS, BREACH_CH).reason is R.CLASSIFICATION


def test_nobody_else_reveals_a_breach() -> None:
    l2 = Actor("rkeller", frozenset({Role.ANALYST_L2}), frozenset({"dpo-eu"}), CID)
    with use_policy(demo().policy):
        for subject in (OWNER_CID, AUDITOR, ADMIN, l2):
            assert not can(subject, A.CID_REVEAL, BREACH_EU), subject.user_id
        assert can(AUDITOR, A.TICKET_READ, BREACH_EU).reason is R.ALLOWED_MASKED
        assert not can(ADMIN, A.TICKET_READ, BREACH_EU)
        assert not can(OWNER_CID, A.TICKET_READ, BREACH_EU)


def test_without_the_rule_no_dpo_reveals_and_their_cid_counts_nowhere() -> None:
    """The version without ``revealByTicketType``: a bound approver's ``cid`` never
    counts, so the breach is read masked and a ``cid`` assessment is refused."""
    with use_policy(without_reveal().policy):
        assert can(DPO_EU, A.CID_REVEAL, BREACH_EU).reason is R.NO_RULE
        assert can(DPO_EU, A.TICKET_READ, BREACH_EU).reason is R.ALLOWED_MASKED
        assert can(DPO_EU, A.BREACH_ASSESS, BREACH_EU).reason is R.CLASSIFICATION
        assert type_clearance(DPO_EU, TicketType.DATA_BREACH) is Classification.CONFIDENTIAL


def test_internal_audit_reads_a_cid_breach_in_the_register_masked() -> None:
    """AN-090 (ADR 0028 PD4): every breach is in the register, internal audit reads it
    masked. The auditor without `cid` reads the register entry (masked), never reveals
    it; a DPO without `cid` still finds a `cid` breach of the team left out."""
    with use_policy(demo().policy):
        for action in (A.BREACH_REGISTER_READ, A.BREACH_REGISTER_EXPORT):
            assert can(AUDITOR, action, BREACH_EU).reason is R.ALLOWED_MASKED, action
            assert can(DPO_EU_CONFIDENTIAL, action, BREACH_EU).reason is R.CLASSIFICATION
        assert can(AUDITOR, A.TICKET_READ, BREACH_EU).reason is R.ALLOWED_MASKED
        assert not can(AUDITOR, A.CID_REVEAL, BREACH_EU)
        assert not can(AUDITOR, A.BREACH_ASSESS, BREACH_EU)


def test_a_bound_approvers_cid_counts_on_no_other_ticket() -> None:
    """Every other ``cid`` ticket, whatever the relation: masked or not at all, never
    revealed; the parent incident of their own breach included (ADR 0028 PD7)."""
    team = Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-48500",
        ticket_type=TicketType.INCIDENT,
        state="in_progress",
        classification=CID,
        assignment_group_id="dpo-eu",
    )
    related = [
        PARENT,
        team,
        replace(team, assignee_id="lschmit"),
        replace(team, assignment_group_id="soc-l2", requester_id="lschmit"),
        replace(team, assignment_group_id="soc-l2", watcher_ids=frozenset({"lschmit"})),
        replace(team, assignment_group_id="soc-l2", mentioned_ids=frozenset({"lschmit"})),
        replace(team, assignment_group_id="soc-l2", data_owner_id="lschmit"),
        replace(team, ticket_type=TicketType.ACCESS_REQUEST, state="waiting_for_approval"),
    ]
    with use_policy(demo().policy):
        assert clearance(DPO_EU) is Classification.CONFIDENTIAL
        for resource in related:
            read = can(DPO_EU, A.TICKET_READ, resource)
            assert not read or read.reason is R.ALLOWED_MASKED, resource
            assert not can(DPO_EU, A.CID_REVEAL, resource), resource
        assert can(DPO_EU, A.TICKET_READ, PARENT).reason is R.ALLOWED_MASKED
        assert can(DPO_EU, A.CID_REVEAL, team).reason is R.APPROVER_GROUP_BOUND


def test_the_bound_approvers_general_reveal_rule_never_applies() -> None:
    """Even with ``cid`` granted on the type, the general ``cid.reveal: involved`` of
    ``approver`` is refused for a bound approver (``approver_group_bound``). With the
    limit switched off, the general rule is still refused by its own guard."""
    involved = replace(PARENT, assignee_id="lschmit")
    policy = demo().policy
    with use_policy(policy):
        assert Action.CID_REVEAL in policy.rules[Role.APPROVER]
        assert can(DPO_EU, A.CID_REVEAL, involved).reason in {
            R.APPROVER_GROUP_BOUND,
            R.CLASSIFICATION,
        }
    with (
        use_policy(policy),
        pytest.MonkeyPatch.context() as patch,
    ):
        patch.setattr(classification_module, "ceiling_clearance", lambda held, *_, **__: held)
        assert can(DPO_EU, A.CID_REVEAL, involved).reason is R.APPROVER_GROUP_BOUND


@pytest.mark.parametrize("compiled", [demo, without_reveal, compile_baseline])
def test_a_general_approver_with_cid_behaves_as_before(compiled: object) -> None:
    """Data owners and every approver outside a bound group keep what the IdP says, under
    every version: ``clearance`` and ``type_clearance`` are the raw value, and the
    decisions on ``cid`` items equal the decisions with the limit switched off."""
    assert callable(compiled)
    policy: PolicySet = compiled().policy
    request = Resource(
        kind=ResourceKind.TICKET,
        id="ACC-REQ-48600",
        ticket_type=TicketType.ACCESS_REQUEST,
        state="waiting_for_approval",
        classification=CID,
        assignment_group_id="iam",
        requester_id="someone",
        creator_id="someone",
        data_owner_id="owner",
    )
    items = [request, replace(PARENT, assignee_id="owner"), BREACH_EU]
    actions = [A.TICKET_READ, A.CID_REVEAL, A.TICKET_DECIDE, A.TICKET_RECLASSIFY_DECIDE]
    with use_policy(policy):
        assert clearance(OWNER_CID) is CID
        for ticket_type in TicketType:
            assert type_clearance(OWNER_CID, ticket_type) is CID
        before = [
            (can(OWNER_CID, a, r).allowed, can(OWNER_CID, a, r).reason)
            for a in actions
            for r in items
        ]
    with use_policy(policy), pytest.MonkeyPatch.context() as patch:
        patch.setattr(classification_module, "ceiling_clearance", lambda held, *_, **__: held)
        unlimited = [
            (can(OWNER_CID, a, r).allowed, can(OWNER_CID, a, r).reason)
            for a in actions
            for r in items
        ]
    assert before == unlimited
    with use_policy(policy):
        assert can(OWNER_CID, A.CID_REVEAL, request)


@pytest.mark.parametrize(
    ("held", "roles", "teams", "on_type", "expected"),
    [
        (CID, {Role.APPROVER}, {"dpo-eu"}, False, Classification.CONFIDENTIAL),
        (CID, {Role.APPROVER}, {"dpo-eu"}, True, CID),
        (CID, {Role.APPROVER, Role.EMPLOYEE}, {"dpo-eu"}, False, Classification.CONFIDENTIAL),
        (CID, {Role.APPROVER}, {"dpo-eu", "soc-l2"}, False, Classification.CONFIDENTIAL),
        (CID, {Role.APPROVER, Role.ANALYST_L2}, {"dpo-eu", "soc-l2"}, False, CID),
        (CID, {Role.APPROVER}, {"finance"}, False, CID),
        (CID, {Role.ANALYST_L2}, {"dpo-eu"}, False, CID),
        (
            Classification.CONFIDENTIAL,
            {Role.APPROVER},
            {"dpo-eu"},
            True,
            Classification.CONFIDENTIAL,
        ),
        (Classification.INTERNAL, {Role.APPROVER}, {"dpo-eu"}, True, Classification.INTERNAL),
    ],
)
def test_the_limit_only_lowers_a_bound_approvers_cid(
    held: Classification,
    roles: set[Role],
    teams: set[str],
    on_type: bool,
    expected: Classification,
) -> None:
    """With another business role active, its own rules decide: the approver's general
    reveal still never applies (``test_the_bound_approvers_general_reveal_rule_never_applies``)."""
    bound = frozenset({"dpo-ch", "dpo-eu"})
    found = ceiling_clearance(
        held, frozenset(roles), frozenset(teams), bound, on_revealed_type=on_type
    )
    assert found is expected


def test_without_bound_groups_nobody_is_limited() -> None:
    """The shipped baseline and C14 have no bound groups: nothing changes there."""
    assert BASELINE.group_bound_approvers == frozenset()
    with use_policy(BASELINE):
        assert clearance(DPO_EU) is CID


def test_reveal_by_type_only_for_a_breach_the_role_works_and_at_most_work() -> None:
    path = "roles.approver.revealByTicketType.data_breach"
    assert _refusals(
        "      data_breach: work # only with", "      data_breach: involved # only with"
    ) == {(path, "reveal_scope_too_wide", Guardrail.G3)}
    assert _refusals(
        "      data_breach: work # only with", "      data_breach: global # only with"
    ) == {(path, "reveal_scope_too_wide", Guardrail.G3)}
    case = "roles.approver.revealByTicketType.insider_case"
    assert (case, "reveal_by_type_not_allowed", Guardrail.G3) in _refusals(
        "      data_breach: work # only with", "      insider_case: work # only with"
    )
    incident = "roles.approver.revealByTicketType.incident"
    assert (incident, "reveal_by_type_not_allowed", Guardrail.G3) in _refusals(
        "      data_breach: work # only with", "      incident: work # only with"
    )


def test_reveal_by_type_needs_the_work_of_the_same_type() -> None:
    analyst = "  analyst_l2:\n    kind: business\n"
    files = _documents()
    roles = files["roles"].decode()
    assert analyst in roles
    index = roles.index(analyst) + len(analyst)
    files["roles"] = (
        roles[:index] + "    revealByTicketType: { data_breach: work }\n" + roles[index:]
    ).encode()
    with pytest.raises(ConfigRefusedError) as raised:
        compile_rbac(files)
    found = {(r.path, r.reason.value) for r in raised.value.refusals}
    assert (
        "roles.analyst_l2.revealByTicketType.data_breach",
        "reveal_by_type_without_work",
    ) in found


def test_reveal_by_type_for_a_kind_that_never_works_is_refused() -> None:
    files = _documents()
    roles = files["roles"].decode()
    anchor = "    kind: auditor # read only: the compiler refuses every mutating action (G7)\n"
    assert anchor in roles
    files["roles"] = roles.replace(
        anchor, anchor + "    revealByTicketType: { data_breach: work }\n", 1
    ).encode()
    with pytest.raises(ConfigRefusedError) as raised:
        compile_rbac(files)
    paths = {(r.path, r.reason.value) for r in raised.value.refusals}
    assert ("roles.auditor.revealByTicketType.data_breach", "reveal_without_business_role") in paths


def test_the_rule_round_trips_and_the_baseline_keeps_its_bytes() -> None:
    compiled = demo()
    assert compiled.policy.reveal_type_rules == {
        Role.APPROVER: {TicketType.DATA_BREACH: Scope.WORK}
    }
    again = PolicySet.from_json(compiled.policy.to_json())
    assert again == compiled.policy
    assert '"revealTypeRules"' in compiled.policy.to_json()
    assert '"revealTypeRules"' not in BASELINE.to_json()


def test_the_structural_diff_names_the_new_rule() -> None:
    lines = full_structural_diff(without_reveal(), demo())
    found = [line for line in lines if "revealByTicketType" in line.path]
    assert [(line.path, line.after, line.action) for line in found] == [
        ("roles.approver.revealByTicketType.data_breach", "work", "cid.reveal")
    ]


def test_the_impact_lists_the_reveal_only_with_cid_clearance() -> None:
    reveal = (A.CID_REVEAL.value, TicketType.DATA_BREACH, Scope.WORK, None)
    approver = frozenset({Role.APPROVER})
    compiled = demo()
    assert reveal in permissions(compiled, approver, frozenset({"dpo-eu"}), CID)
    assert reveal not in permissions(compiled, approver, frozenset({"dpo-eu"}))
    assert reveal not in permissions(
        compiled, approver, frozenset({"dpo-eu"}), Classification.CONFIDENTIAL
    )
    assert reveal not in permissions(compiled, approver, frozenset({"ciso-office"}), CID)
    assert reveal not in permissions(without_reveal(), approver, frozenset({"dpo-eu"}), CID)


def test_the_sweep_passes_and_catches_a_bound_approver_reading_cid_unmasked() -> None:
    policy = demo().policy
    with use_policy(policy):
        assert guardrail_sweep(policy).failures == ()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(classification_module, "ceiling_clearance", lambda held, *_, **__: held)
        with use_policy(policy):
            failures = guardrail_sweep(policy).failures
    assert {f.invariant for f in failures} == {Invariant.BOUND_CID_ON_BREACHES_ONLY}
