"""AN-015: the approver floor over the demo people (``org.py``).

An ``approver``'s ``workByTicketType`` applies only as a member of a group in
``groupBoundApprovers`` (``PolicySet.work_scope``), in the engine and in the impact report
alike. For every demo person and every role set they can hold, under the rbac versions the
demo proposes (``config/rbac/next/``, the analyst version with the breach and the insider
rules since AN-026 merged ``next-insider/`` into it):

- the engine grants the per-type work on a breach of the person's team exactly when the
  impact report counts it;
- outside ``data_breach`` (and the ``breach_parent`` read of its parent incident) the floor
  changes no grant for anyone.
"""

from functools import cache
from pathlib import Path

import pytest

from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_db.seed.demo import org
from vibesoar_policy.active import use_policy
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_rbac
from vibesoar_policy.config.impact import permissions, role_sets
from vibesoar_policy.config.vocabulary import work_by_type_actions
from vibesoar_policy.engine import can
from vibesoar_policy.model import Actor, Resource, ResourceKind
from vibesoar_policy.policy_set import Scope

RBAC = Path(__file__).resolve().parents[4] / "config" / "rbac"
VERSIONS = ("next",)
TEAMS = {u.id: frozenset(g.id for g in org.GROUPS if u.id in g.members) for u in org.USERS}
PEOPLE = [u for u in org.USERS if u.roles]


@cache
def version(folder: str) -> CompiledRbac:
    return compile_rbac({p.stem: p.read_bytes() for p in sorted((RBAC / folder).glob("*.yaml"))})


def _breach(team: str) -> Resource:
    return Resource(
        kind=ResourceKind.TICKET,
        id="SEC-PDB-48399",
        ticket_type=TicketType.DATA_BREACH,
        state="assessing",
        classification=Classification.CONFIDENTIAL,
        assignment_group_id=team,
        requester_id="someone-else",
        creator_id="someone-else",
    )


@pytest.mark.parametrize("folder", VERSIONS)
def test_the_engine_and_the_impact_report_agree_for_every_demo_person(folder: str) -> None:
    compiled = version(folder)
    checked = 0
    for user in PEOPLE:
        teams = TEAMS[user.id]
        for roles in role_sets(compiled, user.roles):
            counted = permissions(compiled, roles, teams)
            actor = Actor(user.id, roles, teams, Classification.CONFIDENTIAL)
            for team in sorted(teams) or ["none"]:
                resource = _breach(team)
                for action in work_by_type_actions(TicketType.DATA_BREACH):
                    with use_policy(compiled.policy):
                        granted = bool(can(actor, action, resource))
                    listed = any(
                        a == action.value and t in {TicketType.DATA_BREACH, None} and s is not None
                        for a, t, s, _ in counted
                    )
                    if granted:
                        assert listed, (folder, user.id, sorted(roles), action, team)
                    if not listed:
                        assert not granted, (folder, user.id, sorted(roles), action, team)
                    checked += 1
    assert checked > 0


@pytest.mark.parametrize("folder", VERSIONS)
def test_only_dpos_gain_breach_work_among_the_approvers(folder: str) -> None:
    compiled = version(folder)
    for user in PEOPLE:
        if Role.APPROVER not in user.roles:
            continue
        found = permissions(compiled, frozenset({Role.APPROVER}), TEAMS[user.id])
        works = any(t is TicketType.DATA_BREACH and s is Scope.WORK for _, t, s, _ in found)
        assert works == bool(TEAMS[user.id] & {"dpo-ch", "dpo-eu"}), user.id


@pytest.mark.parametrize("folder", VERSIONS)
def test_the_floor_changes_no_grant_outside_data_breach(folder: str) -> None:
    """The same person in every team (where the floor never applies) holds the same grants
    outside ``data_breach`` and the ``breach_parent`` read."""
    compiled = version(folder)
    every = frozenset(compiled.attributes.teams)

    def outside(
        found: frozenset[tuple[str, TicketType | None, Scope | None, str | None]],
    ) -> set[tuple[str, TicketType | None, Scope | None, str | None]]:
        """``insider_case`` work is left out too: it has a team floor of its own (the topic
        ``insider``, AN-026), which test_analyst_rules.py checks against the engine for
        every person."""
        return {
            p
            for p in found
            if p[1] not in {TicketType.DATA_BREACH, TicketType.INSIDER_CASE}
            and p[2] is not Scope.BREACH_PARENT
        }

    for user in PEOPLE:
        for roles in role_sets(compiled, user.roles):
            mine = outside(permissions(compiled, roles, TEAMS[user.id]))
            unfloored = outside(permissions(compiled, roles, every))
            assert {p for p in mine if p[3] is None} == {p for p in unfloored if p[3] is None}, (
                folder,
                user.id,
            )
