"""CF-001 (ADR 0017, C12): a validated token's groups and clearance into ``users``.

Like the roles (RR-3): the most recent token wins, unchanged facts are confirmed at most
hourly, and only a change writes ``directory.groups_synced`` (one audit record, ids and
levels only). A sync without facts leaves them untouched.
"""

from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from vibesoar_api.auth.directory import (
    GROUPS_SYNCED,
    DbRoleDirectory,
    DirectoryFacts,
    InMemoryRoleDirectory,
    RoleSync,
    SyncSource,
)
from vibesoar_contracts.config import DirectoryGroupsSynced
from vibesoar_contracts.enums import Classification, Role
from vibesoar_db.models import User

from .roles_db import RolesWorld

CONFIDENTIAL = Classification.CONFIDENTIAL


def _sync(
    at: datetime,
    groups: set[str] | None,
    clearance: Classification = CONFIDENTIAL,
    user_id: str = "sbrunner",
) -> RoleSync:
    facts = None if groups is None else DirectoryFacts(frozenset(groups), clearance)
    return RoleSync(
        user_id,
        "S. Brunner",
        frozenset({Role.APPROVER}),
        at,
        SyncSource.SIGN_IN,
        "s-1",
        facts=facts,
    )


def _user(world: RolesWorld, user_id: str = "sbrunner") -> User | None:
    with Session(world.engine) as s:
        return s.get(User, user_id)


def _payloads(world: RolesWorld) -> list[DirectoryGroupsSynced]:
    """The groups-synced payloads without ``policyVersion``: they are written in their own
    transaction during the sign-in, and carry it once CF-021 binds every request
    (``kernel.events``)."""
    out: list[DirectoryGroupsSynced] = []
    for record in world.audit(GROUPS_SYNCED):
        assert record.actor_id == "vibesoar"
        details = record.details
        assert isinstance(details, dict)
        payload = details["payload"]
        assert isinstance(payload, dict)
        fields = {k: v for k, v in payload.items() if k != "policyVersion"}
        out.append(DirectoryGroupsSynced.model_validate(fields))
    return out


def _directory(world: RolesWorld) -> DbRoleDirectory:
    directory = world.harness.runtime.directory
    assert isinstance(directory, DbRoleDirectory)
    return directory


async def test_a_new_person_gets_groups_and_clearance_with_one_record(world: RolesWorld) -> None:
    now = world.harness.clock.now
    assert await _directory(world).sync(_sync(now, {"ciso-office"}))
    user = _user(world)
    assert user is not None
    assert (user.group_ids, user.clearance, user.groups_synced_at) == (
        ["ciso-office"],
        CONFIDENTIAL,
        now,
    )
    (event,) = _payloads(world)
    assert (event.groups_added, event.groups_removed, event.clearance_before) == (
        ["ciso-office"],
        [],
        None,
    )


async def test_only_a_change_is_recorded_and_the_newest_token_wins(world: RolesWorld) -> None:
    directory = _directory(world)
    now = world.harness.clock.now
    assert await directory.sync(_sync(now, {"ciso-office"}))
    same_facts_and_roles_again = _sync(now + timedelta(minutes=1), {"ciso-office"})
    assert not await directory.sync(same_facts_and_roles_again)
    later = now + timedelta(minutes=5)
    newer_token_drops_group_and_lowers_clearance = _sync(later, set(), Classification.INTERNAL)
    assert await directory.sync(newer_token_drops_group_and_lowers_clearance)
    older_token_with_the_group = _sync(now + timedelta(minutes=2), {"ciso-office"})
    assert not await directory.sync(older_token_with_the_group)
    user = _user(world)
    assert user is not None
    assert (user.group_ids, user.clearance, user.groups_synced_at) == (
        [],
        Classification.INTERNAL,
        later,
    )
    first, second = _payloads(world)
    assert first.groups_added == ["ciso-office"]
    assert (second.groups_removed, second.clearance_before, second.clearance) == (
        ["ciso-office"],
        CONFIDENTIAL,
        Classification.INTERNAL,
    )


async def test_a_sync_without_facts_leaves_them_untouched(world: RolesWorld) -> None:
    directory = _directory(world)
    now = world.harness.clock.now
    assert await directory.sync(_sync(now, {"ciso-office"}))
    assert not await directory.sync(_sync(now + timedelta(hours=2), None))
    user = _user(world)
    assert user is not None
    assert (user.group_ids, user.groups_synced_at) == (["ciso-office"], now)
    assert len(_payloads(world)) == 1


async def test_a_sign_in_writes_groups_and_clearance_once(world: RolesWorld) -> None:
    """The sign-in passes the token's facts (C12): groups and clearance are written with
    one ``directory.groups_synced`` record; the same token again writes no second one."""
    await world.login()
    user = _user(world, "rkeller")
    assert user is not None
    assert user.groups_synced_at is not None
    assert user.clearance is not None
    assert len(world.audit(GROUPS_SYNCED)) == 1
    await world.login()
    assert len(world.audit(GROUPS_SYNCED)) == 1


async def test_the_in_memory_directory_records_the_same_changes() -> None:
    directory = InMemoryRoleDirectory()
    now = datetime.fromisoformat("2026-11-02T08:00:00+00:00")
    assert await directory.sync(_sync(now, {"ciso-office"}))
    assert not await directory.sync(_sync(now + timedelta(minutes=1), {"ciso-office"}))
    assert await directory.sync(
        _sync(now + timedelta(minutes=2), {"ciso-office", "bad group"}, Classification.CID)
    )
    assert not await directory.sync(_sync(now, set()))
    events = [DirectoryGroupsSynced.model_validate(e) for e in directory.group_events]
    assert [(e.groups_added, e.clearance) for e in events] == [
        (["ciso-office"], CONFIDENTIAL),
        ([], Classification.CID),
    ]
