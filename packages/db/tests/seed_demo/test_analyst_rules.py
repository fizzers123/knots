"""AN-026: the demo's analyst ``rbac`` version (``config/rbac/next/``: the breach rules of
AN-010 and the insider rules of AN-020, rbac demo version 3) over the demo people.

Against the version PROD runs when it is proposed (version 1 with the demo change C14), by
person of the realm (their eligible roles and IdP groups, as a sign-in brings them):

- the owner team of ``rbac`` (``ciso-office``: S. Brunner) gains nothing at all, so the
  owner approval is not refused with ``owner_is_gainer`` (G5);
- no ``approver`` gains the insider topic or a legal hold decision: ``legalHolds.release``
  is a second counsel's, the topic ``insider`` the owning team's;
- the gainers are the DPOs (breaches), HR and Legal (their case roles), the owning team's
  investigator (the topic ``insider`` and the case work) and the auditors, nobody else;
- for every person and role set, the impact report lists ``insider_case`` work exactly
  where the engine grants it (the topic floor, ``engine._insider_workers``);
- AN-046: ``cid.reveal`` on ``data_breach`` (``revealByTicketType``) is gained by exactly
  the dpo-eu people, the only ones the realm clears for ``cid``, and the impact report
  lists it exactly where the engine grants it.
"""

import json
from dataclasses import replace
from functools import cache
from pathlib import Path

from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.classification import type_clearance
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_rbac
from vibesoar_policy.config.impact import Permission, permissions, role_sets
from vibesoar_policy.config.vocabulary import work_by_type_actions
from vibesoar_policy.engine import can
from vibesoar_policy.insider import may_decide_case_step
from vibesoar_policy.model import (
    Action,
    Actor,
    InsiderCaseFacts,
    PendingStep,
    Reason,
    Resource,
    ResourceKind,
)
from vibesoar_policy.policy_set import InsiderStep, Scope

ROOT = Path(__file__).resolve().parents[4]
RBAC = ROOT / "config" / "rbac"
REALM = ROOT / "infra" / "keycloak" / "import" / "vibesoar-realm.json"
HR_BEFORE = (
    "    grantedToTeams: [] # today nobody holds it;"
    " the demo change v2 proposes insider-risk (C14)\n"
)
HR_AFTER = (
    "    grantedToTeams: [insider-risk] # C14: Insider Risk reads HR context, owner-approved\n"
)
"""``scripts/demo_config.py``'s C14 (``HR_BEFORE``, ``HR_AFTER``)."""


@cache
def c14() -> CompiledRbac:
    files = {p.stem: p.read_bytes() for p in sorted(RBAC.glob("*.yaml"))}
    attributes = files["attributes"].decode()
    assert HR_BEFORE in attributes
    files["attributes"] = attributes.replace(HR_BEFORE, HR_AFTER, 1).encode()
    return compile_rbac(files)


@cache
def analyst() -> CompiledRbac:
    return compile_rbac({p.stem: p.read_bytes() for p in sorted((RBAC / "next").glob("*.yaml"))})


def people() -> dict[str, tuple[frozenset[Role], frozenset[str]]]:
    realm = json.loads(REALM.read_text(encoding="utf-8"))
    return {
        str(u["username"]): (
            frozenset(Role(r) for r in u["realmRoles"]),
            frozenset(str(g).lstrip("/") for g in u["groups"]),
        )
        for u in realm["users"]
    }


def clearances() -> dict[str, Classification]:
    """Each realm person's ``clearance`` attribute (``users.clearance`` after a sign-in)."""
    realm = json.loads(REALM.read_text(encoding="utf-8"))
    return {
        str(u["username"]): Classification(u["attributes"].get("clearance", ["internal"])[0])
        for u in realm["users"]
    }


def gained(
    login: str, with_role: Role | None = None, before: CompiledRbac | None = None
) -> set[Permission]:
    """What ``login`` gains under any role set they can hold (with ``with_role`` in it),
    against ``before`` (default: C14, the version PROD runs)."""
    roles, groups = people()[login]
    clearance = clearances()[login]
    old = c14() if before is None else before
    found: set[Permission] = set()
    for held in {*role_sets(old, roles), *role_sets(analyst(), roles)}:
        if with_role is not None and with_role not in held:
            continue
        found |= permissions(analyst(), held, groups, clearance) - permissions(
            old, held, groups, clearance
        )
    return found


def insider_part(found: set[Permission]) -> set[Permission]:
    """What of a gain comes from the insider rules: insider cases, legal holds, the topic."""
    return {
        p
        for p in found
        if p[1] is TicketType.INSIDER_CASE
        or p[0].startswith(("insider.", "legal_hold."))
        or p[3] == "insider"
    }


def test_the_owner_team_gains_nothing() -> None:
    assert people()["sbrunner"] == (frozenset({Role.APPROVER}), frozenset({"ciso-office"}))
    assert gained("sbrunner") == set()


def test_no_approver_gains_the_insider_topic_or_a_hold_decision() -> None:
    """Checked as an approver only: M. Steiner's auditor role works alone and reads holds as
    auditor."""
    for login, (roles, _) in people().items():
        if Role.APPROVER not in roles:
            continue
        found = insider_part(gained(login, Role.APPROVER))
        assert not [p for p in found if p[3] == "insider"], login
        assert not [p for p in found if p[0].startswith("legal_hold.")], login
        assert not [p for p in found if p[1] is TicketType.INSIDER_CASE], login
    release = analyst().policy.legal_hold_release_requirement
    assert release is not None
    assert {r for step in release.steps for r in step.roles} == {Role.LEGAL_COUNSEL}
    holder = analyst().attributes.need_to_know["insider"]
    assert holder.granted_to_teams == {"insider-risk"}
    assert Role.APPROVER not in holder.roles


DPO_APPROVERS = {"nmarti", "abrunold", "lschmit", "pwagner"}
"""Approvers in ``dpo-ch`` (nmarti, abrunold) and ``dpo-eu`` (lschmit, pwagner): they gain
the breaches of their controller (AN-010)."""
HR_AND_LEGAL = {"hbaer", "ylang", "mkessler"}
"""The ``hr_case_officer`` of ``hr-er`` and the two ``legal_counsel`` of ``legal``."""
INSIDER_RISK_ANALYSTS = {"pfrei", "esutter"}
"""``insider-risk``: the topic ``insider`` and ``insider_case`` work (esutter: AN-047)."""
AUDITORS = {"auditor1", "msteiner"}
"""auditor1: the breach register, insider cases read, ``legal_hold.read``; msteiner is an
eligible auditor."""
EXPECTED_GAINERS = DPO_APPROVERS | HR_AND_LEGAL | INSIDER_RISK_ANALYSTS | AUDITORS
EXPECTED_INSIDER_GAINERS = EXPECTED_GAINERS - DPO_APPROVERS


def test_the_gainers_by_person() -> None:
    assert {login for login in people() if gained(login)} == EXPECTED_GAINERS
    found = {login for login in people() if insider_part(gained(login))}
    assert found == EXPECTED_INSIDER_GAINERS


def _case(team: str = "insider-risk") -> Resource:
    return Resource(
        kind=ResourceKind.TICKET,
        id="SEC-ITP-48399",
        ticket_type=TicketType.INSIDER_CASE,
        state="investigating",
        classification=Classification.CONFIDENTIAL,
        assignment_group_id=team,
        requester_id="someone-else",
        creator_id="someone-else",
    )


def test_the_engine_and_the_impact_report_agree_on_case_work_for_every_person() -> None:
    """For every demo person and every role set they can hold: the report lists a case
    work action exactly when the engine grants it on a case of one of the person's teams
    (a SOC analyst of another team is listed for nothing and granted nothing). An action a
    held role grants by its own rule (``insider.open`` of HR and Legal) is not the work and
    is skipped."""
    compiled = analyst()
    checked = 0
    for login, (roles, groups) in people().items():
        for held in role_sets(compiled, roles):
            counted = permissions(compiled, held, groups)
            actor = Actor(login, held, groups, Classification.CONFIDENTIAL)
            own_role_rules = {a for r in held for a in compiled.policy.rules.get(r, {})}
            for action in work_by_type_actions(TicketType.INSIDER_CASE):
                if action in own_role_rules:
                    continue
                listed = any(
                    a == action.value and t is TicketType.INSIDER_CASE for a, t, _, _ in counted
                )
                with use_policy(compiled.policy), use_attributes(compiled.attributes):
                    granted = any(
                        bool(can(actor, action, _case(team))) for team in sorted(groups) or ["none"]
                    )
                assert listed == granted, (login, sorted(held), action)
                checked += 1
    assert checked > 0
    for login in ("rkeller", "bfrei", "kzimmermann"):
        assert not insider_part(gained(login)), login


def _whistleblowing_case() -> Resource:
    """An open whistleblowing case whose start waits for Legal (AN-044)."""
    return replace(
        _case(),
        state="open",
        insider=InsiderCaseFacts(
            pending_steps=(PendingStep(roles=frozenset({Role.LEGAL_COUNSEL}), group="legal"),)
        ),
    )


def test_the_start_decision_reaches_legal_counsel_in_legal_only() -> None:
    """AN-044: ``insider.start_decide`` for every demo person and every role set they can
    hold: the impact report lists it exactly for a role set with ``legal_counsel``, the
    engine lets exactly a ``legal_counsel`` of ``legal`` decide the start (never the
    requester), and S. Brunner of the owner team gains nothing."""
    compiled = analyst()
    listed_by: set[str] = set()
    granted_by: set[str] = set()
    for login, (roles, groups) in people().items():
        for held in role_sets(compiled, roles):
            listed = any(
                p[0] == Action.INSIDER_START_DECIDE.value
                for p in permissions(compiled, held, groups)
            )
            assert listed == (Role.LEGAL_COUNSEL in held), (login, sorted(held))
            actor = Actor(login, held, groups, Classification.CONFIDENTIAL)
            with use_policy(compiled.policy), use_attributes(compiled.attributes):
                decision = may_decide_case_step(
                    actor, _whistleblowing_case(), step=InsiderStep.START, requester_id="pfrei"
                )
                own = may_decide_case_step(
                    actor, _whistleblowing_case(), step=InsiderStep.START, requester_id=login
                )
            assert not own, login
            if decision:
                assert listed, (login, sorted(held))
                assert "legal" in groups, (login, sorted(held))
                granted_by.add(login)
            if listed:
                listed_by.add(login)
    assert granted_by == listed_by == {"ylang", "mkessler"}
    assert not [p for p in gained("sbrunner") if "start" in p[0]]
    outsider = Actor("legal-elsewhere", frozenset({Role.LEGAL_COUNSEL}), frozenset({"hr-er"}))
    with use_policy(compiled.policy), use_attributes(compiled.attributes):
        refused = may_decide_case_step(
            outsider, _whistleblowing_case(), step=InsiderStep.START, requester_id="pfrei"
        )
    assert refused.reason is Reason.NOT_ELIGIBLE_APPROVER


REVEAL_RULE = (
    "    revealByTicketType: # AN-046: the controller's DPO team reveals CID on its own breaches\n"
    "      data_breach: work # only with cid clearance (code: an approver only in a bound group)\n"
)
REVEAL: Permission = (Action.CID_REVEAL.value, TicketType.DATA_BREACH, Scope.WORK, None)
EXPECTED_REVEALERS = {"lschmit", "pwagner"}
"""AN-046: the dpo-eu people, the only ones the realm clears for ``cid``."""


@cache
def before_an046() -> CompiledRbac:
    """The analyst version without AN-046's ``revealByTicketType``."""
    files = {p.stem: p.read_bytes() for p in sorted((RBAC / "next").glob("*.yaml"))}
    roles = files["roles"].decode()
    assert REVEAL_RULE in roles
    files["roles"] = roles.replace(REVEAL_RULE, "", 1).encode()
    return compile_rbac(files)


INVESTIGATORS = {"esutter"}
"""AN-047: the ``cid``-cleared investigator of Insider Risk, in ``insider-risk`` only."""


def test_the_realm_clears_exactly_the_dpo_eu_people_and_the_investigator_for_cid() -> None:
    cid = {login for login, level in clearances().items() if level is Classification.CID}
    assert cid == EXPECTED_REVEALERS | INVESTIGATORS
    assert people()["esutter"] == (frozenset({Role.ANALYST_L2}), frozenset({"insider-risk"}))
    for login in EXPECTED_REVEALERS:
        assert people()[login] == (frozenset({Role.APPROVER}), frozenset({"dpo-eu"}))


def test_the_reveal_is_gained_by_exactly_the_dpo_eu_people() -> None:
    """Against C14 and against the analyst version before AN-046: the only reveal gained
    is ``cid.reveal`` on ``data_breach``, by the dpo-eu people and nobody else (the dpo-ch
    people, the general approvers sbrunner, rhuber and msteiner, the auditor and the
    admins gain no reveal)."""
    for before in (c14(), before_an046()):
        revealers = {
            login
            for login in people()
            if any(p[0] == Action.CID_REVEAL.value for p in gained(login, before=before))
        }
        assert revealers == EXPECTED_REVEALERS
        for login in EXPECTED_REVEALERS:
            assert REVEAL in gained(login, before=before), login
    every = {login for login in people() if gained(login, before=before_an046())}
    assert every == EXPECTED_REVEALERS, "AN-046 alone: nobody else gains anything"
    assert gained("sbrunner") == set()


def _cid_breach(team: str) -> Resource:
    return Resource(
        kind=ResourceKind.TICKET,
        id="SEC-PDB-48499",
        ticket_type=TicketType.DATA_BREACH,
        state="assessing",
        classification=Classification.CID,
        assignment_group_id=team,
        requester_id="someone-else",
        creator_id="someone-else",
    )


def test_the_engine_and_the_impact_report_agree_on_the_reveal_for_every_person() -> None:
    """For every demo person and every role set they can hold: the report lists the
    reveal exactly when the engine grants it on a ``cid`` breach of one of the person's
    teams; nobody reveals a breach of a team they are not in."""
    compiled = analyst()
    granted_to: set[str] = set()
    for login, (roles, groups) in people().items():
        clearance = clearances()[login]
        for held in role_sets(compiled, roles):
            listed = REVEAL in permissions(compiled, held, groups, clearance)
            actor = Actor(login, held, groups, clearance)
            with use_policy(compiled.policy), use_attributes(compiled.attributes):
                granted = any(
                    bool(can(actor, Action.CID_REVEAL, _cid_breach(team)))
                    for team in sorted(groups) or ["none"]
                )
                foreign = [
                    team
                    for team in ("dpo-ch", "dpo-eu")
                    if team not in groups and can(actor, Action.CID_REVEAL, _cid_breach(team))
                ]
            assert listed == granted, (login, sorted(held))
            assert not foreign, (login, foreign)
            if granted:
                granted_to.add(login)
    assert granted_to == EXPECTED_REVEALERS


def test_the_investigators_cid_counts_on_insider_cases_only_by_person() -> None:
    """AN-047 (ADR 0029 IR3): for every realm person with ``cid`` and every role set they
    can hold, the clearance per ticket type under the analyst version. E. Sutter keeps
    ``cid`` on ``insider_case`` and is held at ``confidential`` on every other type (the
    team's own incidents included); under C14, which names no insider team, nothing limits
    her (the accepted residual). The dpo-eu people are AN-046's: ``cid`` on their breaches
    only. Nobody else holds ``cid``."""
    cid = Classification.CID
    for login, level in clearances().items():
        if level is not cid:
            continue
        roles, groups = people()[login]
        for held in role_sets(analyst(), roles):
            if not held:
                continue
            actor = Actor(login, held, groups, level)
            with use_policy(analyst().policy), use_attributes(analyst().attributes):
                found = {t: type_clearance(actor, t) for t in TicketType}
            own = TicketType.INSIDER_CASE if login in INVESTIGATORS else TicketType.DATA_BREACH
            expected = {t: cid if t is own else Classification.CONFIDENTIAL for t in TicketType}
            assert found == expected, (login, sorted(held))
        if login in INVESTIGATORS:
            with use_policy(c14().policy), use_attributes(c14().attributes):
                actor = Actor(login, roles, groups, level)
                assert {type_clearance(actor, t) for t in TicketType} == {cid}
