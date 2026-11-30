"""AN-047: a ``cid``-cleared Insider Risk investigator (ADR 0029 IR1, IR3).

- the limit in code (``classification.ceiling_clearance``): a person whose teams all own
  insider risk (``needToKnow.insider.grantedToTeams`` and their IdP groups) keeps the
  IdP's ``cid`` on ``insider_case`` only; every other ``cid`` ticket, the team's own
  incidents included, is read masked or not at all, never revealed, its signals unread;
- the investigator reads and works the team's ``cid`` cases; the team's ``confidential``
  people read them masked and do not work them;
- nobody reclassifies a case through the general rules (``ticket.reclassify`` and
  ``ticket.reclassify_decide`` refused on a case, whatever its trigger);
- the limit needs no content change: the analyst version is unchanged, and while no
  version names the insider teams (the baseline, C14) nobody is limited (the accepted
  residual);
- the sweep's invariant ``insider_cid_on_cases_only``.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from functools import cache
from pathlib import Path

import pytest

from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_contracts.insider import InsiderTriggerKind
from vibesoar_policy import classification as classification_module
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.classification import (
    INSIDER_TOPIC as CLASSIFICATION_INSIDER_TOPIC,
)
from vibesoar_policy.classification import (
    ceiling_clearance,
    clearance,
    insider_groups,
    row_clearance,
    type_clearance,
)
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_baseline, compile_rbac
from vibesoar_policy.config.sweep import Invariant, guardrail_sweep
from vibesoar_policy.config.vocabulary import INSIDER_TOPIC
from vibesoar_policy.engine import can, insider_read_level
from vibesoar_policy.insider import may_open_case
from vibesoar_policy.model import (
    Action,
    Actor,
    Context,
    InsiderReadLevel,
    Reason,
    Resource,
    ResourceKind,
)

A = Action
R = Reason
CID = Classification.CID
CONFIDENTIAL = Classification.CONFIDENTIAL
REPO = Path(__file__).resolve().parents[3]
NEXT = REPO / "config" / "rbac" / "next"
TEAM = "insider-risk"


@cache
def demo() -> CompiledRbac:
    return compile_rbac({p.stem: p.read_bytes() for p in sorted(NEXT.glob("*.yaml"))})


@contextmanager
def analyst_version(compiled: CompiledRbac | None = None) -> Iterator[None]:
    version = demo() if compiled is None else compiled
    with use_policy(version.policy), use_attributes(version.attributes):
        yield


INVESTIGATOR = Actor("esutter", frozenset({Role.ANALYST_L2}), frozenset({TEAM}), CID)
PFREI = Actor(
    "pfrei",
    frozenset({Role.ANALYST_L2}),
    frozenset({"soc-l2", "soc-leads", TEAM}),
    CONFIDENTIAL,
)
CID_ANALYST_TWO_TEAMS = Actor(
    "cid-two-teams", frozenset({Role.ANALYST_L2}), frozenset({TEAM, "soc-l2"}), CID
)
"""A ``cid`` analyst who is also in a SOC team: that team's work decides, no limit."""

CASE = Resource(
    kind=ResourceKind.TICKET,
    id="SEC-ITP-48500",
    ticket_type=TicketType.INSIDER_CASE,
    state="investigating",
    classification=CID,
    assignment_group_id=TEAM,
    requester_id="someone-else",
    creator_id="someone-else",
)
TRIGGER = Resource(
    kind=ResourceKind.TICKET,
    id="SEC-INC-48198",
    ticket_type=TicketType.INCIDENT,
    state="in_progress",
    classification=CID,
    assignment_group_id=TEAM,
)
"""The demo's DLP incident: ``cid``, the team's own."""


def _cells(ticket_type: TicketType) -> list[Resource]:
    """A ``cid`` ticket of ``ticket_type`` in every relation to the investigator."""
    base = Resource(
        kind=ResourceKind.TICKET,
        id="SEC-INC-48501",
        ticket_type=ticket_type,
        state="in_progress",
        classification=CID,
        assignment_group_id="soc-l2",
        requester_id="someone-else",
        creator_id="someone-else",
        data_owner_id="someone-else",
    )
    uid = INVESTIGATOR.user_id
    return [
        base,
        replace(base, assignment_group_id=TEAM),
        replace(base, assignment_group_id=TEAM, assignee_id=uid),
        replace(base, assignee_id=uid),
        replace(base, requester_id=uid),
        replace(base, creator_id=uid),
        replace(base, data_owner_id=uid),
        replace(base, requested_for_id=uid),
        replace(base, watcher_ids=frozenset({uid})),
        replace(base, mentioned_ids=frozenset({uid})),
        replace(base, approver_ids=frozenset({uid}), step_assignees=(uid, "someone-else")),
        replace(base, state="waiting_for_approval"),
    ]


def test_the_investigator_reads_and_works_the_teams_cid_cases() -> None:
    with analyst_version():
        assert can(INVESTIGATOR, A.TICKET_READ, CASE).reason is R.ALLOWED
        assert insider_read_level(INVESTIGATOR, CASE) is InsiderReadLevel.CASE
        for action in (
            A.TICKET_COMMENT,
            A.TICKET_TRANSITION,
            A.INSIDER_REVEAL_REQUEST,
            A.INSIDER_COLLECTION_REQUEST,
            A.INSIDER_EXTENSION_REQUEST,
        ):
            assert can(INVESTIGATOR, action, CASE), action
        assert type_clearance(INVESTIGATOR, TicketType.INSIDER_CASE) is CID


def test_the_investigator_opens_a_cid_case_from_the_cid_incident() -> None:
    new = replace(CASE, id="", state="open", requester_id="esutter", creator_id="esutter")
    with analyst_version():
        assert can(INVESTIGATOR, A.TICKET_READ, TRIGGER).reason is R.ALLOWED_MASKED
        assert may_open_case(
            INVESTIGATOR, new, trigger_kind=InsiderTriggerKind.DLP_INCIDENT, trigger=TRIGGER
        )
        refused = may_open_case(
            PFREI, new, trigger_kind=InsiderTriggerKind.DLP_INCIDENT, trigger=TRIGGER
        )
        assert refused.reason is R.CLASSIFICATION


def test_the_teams_confidential_people_read_a_cid_case_masked_and_do_not_work_it() -> None:
    with analyst_version():
        assert can(PFREI, A.TICKET_READ, CASE).reason is R.ALLOWED_MASKED
        assert can(PFREI, A.TICKET_COMMENT, CASE).reason is R.CLASSIFICATION
        assert can(PFREI, A.INSIDER_REVEAL_REQUEST, CASE).reason is R.CLASSIFICATION


def test_the_investigator_reads_no_case_of_another_team() -> None:
    other = replace(CASE, assignment_group_id="soc-l2")
    with analyst_version():
        assert insider_read_level(INVESTIGATOR, other) is InsiderReadLevel.STUB
        assert not can(INVESTIGATOR, A.TICKET_READ, other)
        assert not can(INVESTIGATOR, A.TICKET_COMMENT, other)


def test_nobody_reveals_cid_on_a_case_through_the_general_rule() -> None:
    with analyst_version():
        assert not can(INVESTIGATOR, A.CID_REVEAL, CASE)


@pytest.mark.parametrize("kind", list(InsiderTriggerKind))
def test_no_general_rule_reclassifies_a_case_of_any_trigger_kind(
    kind: InsiderTriggerKind,
) -> None:
    """A case's classification never changes through ``ticket.reclassify`` (or its
    decision), whatever the trigger: the policy never lets the general rules reach a case
    (``engine._insider_case``). The trigger kind is not a fact of the policy, so every
    kind meets the same answer; the API and the database prove the rest
    (``apps/api/tests/insider_cases/test_classification_floor.py``)."""
    case = replace(CASE, id=f"SEC-ITP-4850{list(InsiderTriggerKind).index(kind)}")
    pfrei_soc_lead = replace(PFREI, roles=frozenset({Role.SOC_LEAD}))
    with analyst_version():
        for subject in (INVESTIGATOR, PFREI, pfrei_soc_lead):
            for action in (A.TICKET_RECLASSIFY, A.TICKET_RECLASSIFY_DECIDE):
                for level in Classification:
                    context = Context(new_classification=level)
                    assert not can(subject, action, case, context), (
                        subject.user_id,
                        action,
                        level,
                    )


def test_the_investigators_cid_counts_on_no_other_ticket() -> None:
    """Every other ``cid`` ticket, whatever the relation and type: masked or not at all,
    never revealed, its signals unread; the team's own incident included."""
    with analyst_version():
        assert clearance(INVESTIGATOR) is CONFIDENTIAL
        for ticket_type in TicketType:
            if ticket_type is TicketType.INSIDER_CASE:
                continue
            assert type_clearance(INVESTIGATOR, ticket_type) is CONFIDENTIAL, ticket_type
            for cell in _cells(ticket_type):
                read = can(INVESTIGATOR, A.TICKET_READ, cell)
                assert not read or read.reason is R.ALLOWED_MASKED, cell
                assert not can(INVESTIGATOR, A.CID_REVEAL, cell), cell
                signal = replace(cell, kind=ResourceKind.SIGNAL, id="s", ticket_id=cell.id)
                assert not can(INVESTIGATOR, A.SIGNAL_READ, signal), cell
            unlinked = Resource(
                kind=ResourceKind.SIGNAL, id="s", ticket_type=ticket_type, classification=CID
            )
            assert not can(INVESTIGATOR, A.SIGNAL_READ, unlinked), ticket_type
        assert can(INVESTIGATOR, A.TICKET_READ, TRIGGER).reason is R.ALLOWED_MASKED
        assert can(INVESTIGATOR, A.CID_REVEAL, TRIGGER).reason is R.CLASSIFICATION


def test_row_level_security_returns_the_teams_cid_cases() -> None:
    """``row_clearance`` is the widest type clearance: ``cid`` for the cases; the engine
    keeps every other ``cid`` ticket masked or hidden."""
    with analyst_version():
        assert row_clearance(INVESTIGATOR) is CID


def test_a_group_that_is_no_team_does_not_lift_the_limit() -> None:
    """AN-090: the IdP sends every directory group (``all-staff``, a building, a
    distribution list), not only teams. Only a team counts as "another team": with a group
    no team of the version maps, the investigator is held at ``confidential`` all the
    same, never reveals the team's ``cid`` incident and reads no ``cid`` signal."""
    in_directory = replace(INVESTIGATOR, group_ids=frozenset({TEAM, "all-staff", "zurich"}))
    with analyst_version():
        assert clearance(in_directory) is CONFIDENTIAL
        assert type_clearance(in_directory, TicketType.INCIDENT) is CONFIDENTIAL
        assert type_clearance(in_directory, TicketType.INSIDER_CASE) is CID
        assert can(in_directory, A.TICKET_READ, TRIGGER).reason is R.ALLOWED_MASKED
        assert not can(in_directory, A.CID_REVEAL, TRIGGER)
        signal = replace(TRIGGER, kind=ResourceKind.SIGNAL, id="s", ticket_id=TRIGGER.id)
        assert not can(in_directory, A.SIGNAL_READ, signal)
        in_two_teams = replace(in_directory, group_ids=in_directory.group_ids | {"soc-l2"})
        assert clearance(in_two_teams) is CID, "another team decides"


def test_the_sweep_catches_a_directory_group_lifting_the_limit() -> None:
    """The sweep's investigator holds a directory group too: counting it as a team (the
    limit before AN-090) fails ``insider_cid_on_cases_only``."""
    policy = demo().policy
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            classification_module,
            "team_groups",
            lambda: frozenset({"sweep-directory-group", *classification_module.insider_groups()}),
        )
        with use_policy(policy):
            failures = guardrail_sweep(policy).failures
    assert {f.invariant for f in failures} == {Invariant.INSIDER_CID_ON_CASES_ONLY}


def test_a_cid_analyst_in_another_team_too_is_not_limited() -> None:
    with analyst_version():
        assert clearance(CID_ANALYST_TWO_TEAMS) is CID
        assert can(CID_ANALYST_TWO_TEAMS, A.CID_REVEAL, TRIGGER)


@pytest.mark.parametrize("compiled", [compile_baseline])
def test_without_insider_teams_nobody_is_limited(compiled: object) -> None:
    """The accepted residual (ADR 0029, AN-047): a version that names no insider team (the
    baseline, C14) has nothing to apply the limit to; E. Sutter is then a plain ``cid``
    analyst of ``insider-risk``, and the homelab creates her only after the analyst version
    is in PROD."""
    assert callable(compiled)
    version: CompiledRbac = compiled()
    with analyst_version(version):
        assert insider_groups() == frozenset()
        assert clearance(INVESTIGATOR) is CID


def test_the_insider_groups_are_the_owning_teams_and_their_idp_groups() -> None:
    assert CLASSIFICATION_INSIDER_TOPIC == INSIDER_TOPIC
    with analyst_version():
        assert insider_groups() == frozenset({TEAM})


@pytest.mark.parametrize(
    ("held", "roles", "groups", "on_case", "expected"),
    [
        (CID, {Role.ANALYST_L2}, {TEAM}, False, CONFIDENTIAL),
        (CID, {Role.ANALYST_L2}, {TEAM}, True, CID),
        (CID, {Role.INCIDENT_RESPONDER, Role.SOC_LEAD}, {TEAM}, False, CONFIDENTIAL),
        (CID, {Role.AUDITOR}, {TEAM}, False, CONFIDENTIAL),
        (CID, {Role.ANALYST_L2}, {TEAM, "soc-l2"}, False, CID),
        (CID, {Role.ANALYST_L2}, set(), False, CID),
        (CID, {Role.ANALYST_L2}, {"soc-l2"}, False, CID),
        (CONFIDENTIAL, {Role.ANALYST_L2}, {TEAM}, True, CONFIDENTIAL),
        (Classification.INTERNAL, {Role.ANALYST_L2}, {TEAM}, True, Classification.INTERNAL),
        (CID, {Role.EMPLOYEE}, {TEAM}, False, CID),
    ],
)
def test_the_limit_only_lowers_an_insider_investigators_cid(
    held: Classification,
    roles: set[Role],
    groups: set[str],
    on_case: bool,
    expected: Classification,
) -> None:
    found = ceiling_clearance(
        held,
        frozenset(roles),
        frozenset(groups),
        frozenset(),
        insider_teams=frozenset({TEAM}),
        on_case=on_case,
    )
    assert found is expected


def test_without_insider_teams_the_function_limits_nobody() -> None:
    assert (
        ceiling_clearance(CID, frozenset({Role.ANALYST_L2}), frozenset({TEAM}), frozenset()) is CID
    )


def test_the_sweep_passes_and_catches_an_investigator_reading_cid_unmasked() -> None:
    """It catches it with the insider limit off (no insider teams) and AN-046's limit on."""
    policy = demo().policy
    with use_policy(policy):
        assert guardrail_sweep(policy).failures == ()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(classification_module, "insider_groups", frozenset)
        with use_policy(policy):
            failures = guardrail_sweep(policy).failures
    assert {f.invariant for f in failures} == {Invariant.INSIDER_CID_ON_CASES_ONLY}
