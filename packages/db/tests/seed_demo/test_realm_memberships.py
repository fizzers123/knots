"""C12 (ADR 0017): team membership comes from the IdP only.

The seed's ``group_members`` is a copy of the realm's groups for every seeded team: it
writes no membership the realm lacks and lacks none the realm has.
"""

import json
from pathlib import Path

from vibesoar_db.seed.demo import org

REALM = Path(__file__).parents[4] / "infra" / "keycloak" / "import" / "vibesoar-realm.json"


def _realm_members() -> dict[str, set[str]]:
    realm = json.loads(REALM.read_text(encoding="utf-8"))
    members: dict[str, set[str]] = {}
    for user in realm["users"]:
        for path in user["groups"]:
            members.setdefault(str(path).lstrip("/"), set()).add(str(user["username"]))
    return members


def test_the_seed_writes_no_membership_the_realm_lacks() -> None:
    realm = _realm_members()
    extra = {
        (group.id, member)
        for group in org.GROUPS
        for member in group.members
        if member not in realm.get(group.id, set())
    }
    assert extra == set()


def test_the_seed_lacks_no_membership_the_realm_has_for_a_seeded_team() -> None:
    realm = _realm_members()
    missing = {
        (group.id, member)
        for group in org.GROUPS
        for member in realm.get(group.id, set())
        if member not in group.members
    }
    assert missing == set()


def test_the_owner_team_of_rbac_changes_is_in_the_realm() -> None:
    """C1: ``ciso-office`` (``VIBESOAR_CONFIG_OWNER_GROUP``) with the approver sbrunner, an
    IdP group without a queue (no seeded team)."""
    assert _realm_members()["ciso-office"] == {"sbrunner"}
    assert "ciso-office" not in {g.id for g in org.GROUPS}


DPO_TEAMS = {"dpo-ch": {"nmarti", "abrunold"}, "dpo-eu": {"lschmit", "pwagner"}}
"""ADR 0028 PD7, PD9 (AN-015): each controller's DPO and a deputy for four-eyes."""


def test_the_dpo_teams_are_in_the_realm_and_the_seed() -> None:
    realm = _realm_members()
    seeded = {g.id: set(g.members) for g in org.GROUPS}
    for team, people in DPO_TEAMS.items():
        assert realm[team] == people
        assert seeded[team] == people


def test_the_dpos_are_approvers_in_no_other_team() -> None:
    """The group-bound guard shows on its own: a DPO is in their DPO team only, holds
    ``approver`` only, and no other team of the realm or the seed names them. AN-046:
    ``dpo-eu`` holds ``cid`` (the 48226 breach is client-identifying), ``dpo-ch`` does not."""
    realm = json.loads(REALM.read_text(encoding="utf-8"))
    users = {str(u["username"]): u for u in realm["users"]}
    for team, people in DPO_TEAMS.items():
        for login in people:
            assert users[login]["groups"] == [f"/{team}"], login
            assert users[login]["realmRoles"] == ["approver"], login
            expected = ["cid"] if team == "dpo-eu" else ["confidential"]
            assert users[login]["attributes"]["clearance"] == expected, login
    dpos = set().union(*DPO_TEAMS.values())
    for group in org.GROUPS:
        if group.id not in DPO_TEAMS:
            assert not dpos & set(group.members), group.id
    for path, members in _realm_members().items():
        if path not in DPO_TEAMS:
            assert not dpos & members, path


def test_every_login_and_display_name_is_unique() -> None:
    """Fictional people, each once: no login or display name of the realm or the seed's
    directory repeats (AN-015: the DPOs are new names)."""
    realm = json.loads(REALM.read_text(encoding="utf-8"))
    logins = [str(u["username"]) for u in realm["users"]]
    names = [f"{u['firstName']} {u['lastName']}" for u in realm["users"]]
    assert len(logins) == len(set(logins))
    assert len(names) == len(set(names))
    seed_names = [u.display_name for u in org.USERS]
    assert len(seed_names) == len(set(seed_names))
    assert len({u.id for u in org.USERS}) == len(org.USERS)


def test_the_cid_cleared_investigator_is_in_the_owning_team_only() -> None:
    """AN-047 (ADR 0029 IR3): E. Sutter is ``analyst_l2`` with ``cid`` in ``insider-risk``
    and no other team of the realm or the seed, so her ``cid`` counts on the insider cases
    only (``vibesoar_policy.classification.ceiling_clearance``). Nobody else of the team
    holds ``cid``: P. Frei stays ``confidential``."""
    realm = json.loads(REALM.read_text(encoding="utf-8"))
    users = {str(u["username"]): u for u in realm["users"]}
    esutter = users["esutter"]
    assert esutter["groups"] == ["/insider-risk"]
    assert esutter["realmRoles"] == ["analyst_l2"]
    assert esutter["attributes"]["clearance"] == ["cid"]
    assert users["pfrei"]["attributes"]["clearance"] == ["confidential"]
    assert _realm_members()["insider-risk"] == {"pfrei", "esutter"}
    seeded = {g.id: set(g.members) for g in org.GROUPS}
    assert seeded["insider-risk"] == {"pfrei", "esutter"}
    assert [g.id for g in org.GROUPS if "esutter" in g.members] == ["insider-risk"]
    names = [u.display_name for u in org.USERS]
    assert names.count("E. Sutter") == 1
