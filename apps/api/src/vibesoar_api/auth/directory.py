"""Realm roles of every validated ID token into ``users.roles`` (review RR-3).

Background authority (LV-040 R5: an automation's enabler, routed approvers, a flow's
promoter) reads ``users.roles``, not a session. So whenever KNOTS validates an ID token
(sign-in, step-up, eligibility refresh) it writes the person's known realm roles there,
in system scope, with ``users.roles_synced_at`` set to the time of the token. Only a
change of the roles writes ``directory.roles_synced`` (KNOTS as the actor; added and
removed roles, the source and the session id), so it yields one audit record and no
activity entry.

- **Most recent token wins.** A sync never overwrites roles that a newer token wrote
  (``roles_synced_at`` is monotonic), so a slow refresh of an old session cannot bring a
  removed role back.
- **A person KNOTS does not know yet** gets a directory row (id, name, roles).
- **Never a precondition of the session.** A database failure is logged
  (``auth.roles_sync_unavailable``) and the next validated token tries again; the
  request's own roles come from the session, never from this table.

**Groups and clearance (CF-001, ADR 0017 C12).** A token that brings its directory facts
(``RoleSync.facts``: the IdP groups and the clearance claim) also writes
``users.group_ids`` and ``users.clearance``, with ``users.groups_synced_at`` the time of
the token, under the same rules (most recent token wins, unchanged facts are confirmed
at most hourly). Only a change writes ``directory.groups_synced`` (KNOTS as the actor;
the groups, those added and removed, the clearance and the one before, the source and
the session id): one audit record and no activity entry. The impact report and the
point-in-time reconstruction read these facts; a request's own teams and clearance come
from its session, never from this table. A sync without facts leaves them untouched.

What stays open: a person who never signs in again keeps the roles KNOTS last saw. The
IdP is not polled (no admin API client); ``vibesoar_policy.roles.standing_roles`` bounds
how long such a role still carries background authority.
"""

import re
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Protocol

import structlog
from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.auth.activations import SYSTEM_ACTOR
from vibesoar_api.kernel.db import get_engine
from vibesoar_contracts.config import AUDIT_GROUPS_SYNCED, DirectoryGroupsSynced
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.ids import SLUG_PATTERN
from vibesoar_db.models import OutboxEvent
from vibesoar_db.models import User as UserRow
from vibesoar_db.rls import apply_system_scope

log = structlog.get_logger("vibesoar.auth")

ROLES_SYNCED = "directory.roles_synced"
CONFIRM_EVERY = timedelta(hours=1)
"""Unchanged roles refresh ``roles_synced_at`` at most this often (one write per person
per hour instead of one per refresh)."""


GROUPS_SYNCED = AUDIT_GROUPS_SYNCED
_GROUP_ID = re.compile(SLUG_PATTERN)


class SyncSource(StrEnum):
    SIGN_IN = "sign_in"
    STEP_UP = "step_up"
    REFRESH = "refresh"


@dataclass(frozen=True)
class DirectoryFacts:
    """The IdP groups and the clearance claim of one validated ID token."""

    group_ids: frozenset[str]
    clearance: Classification


@dataclass(frozen=True)
class RoleSync:
    """The roles of one validated ID token, and its directory facts when given."""

    user_id: str
    display_name: str
    roles: frozenset[Role]
    validated_at: datetime
    source: SyncSource
    session_id: str
    facts: DirectoryFacts | None = None
    """``None``: the caller passes no groups or clearance, which stay untouched."""


def sync_payload(sync: RoleSync, added: list[str], removed: list[str]) -> dict[str, JsonValue]:
    """Ids, roles and the source only."""
    roles: list[JsonValue] = [r.value for r in sorted(sync.roles)]
    plus: list[JsonValue] = list(added)
    minus: list[JsonValue] = list(removed)
    return {
        "userId": sync.user_id,
        "roles": roles,
        "rolesAdded": plus,
        "rolesRemoved": minus,
        "source": sync.source.value,
        "sessionId": sync.session_id,
        "at": sync.validated_at.isoformat(),
    }


def groups_payload(
    sync: RoleSync, facts: DirectoryFacts, old_groups: set[str], old: Classification | None
) -> dict[str, JsonValue]:
    """Ids, group ids and classification levels only (``DirectoryGroupsSynced``)."""
    groups = _known_groups(facts.group_ids)
    event = DirectoryGroupsSynced(
        user_id=sync.user_id,
        group_ids=groups,
        groups_added=sorted(set(groups) - old_groups),
        groups_removed=sorted(old_groups - set(groups)),
        clearance=facts.clearance,
        clearance_before=old,
        source=sync.source.value,
        session_id=sync.session_id,
        at=sync.validated_at,
    )
    payload: dict[str, JsonValue] = event.model_dump(mode="json")
    return payload


def _known_groups(group_ids: frozenset[str]) -> list[str]:
    """Group ids KNOTS can name (the claim parser already drops the others)."""
    return sorted(g for g in group_ids if _GROUP_ID.fullmatch(g))


class RoleDirectory(Protocol):
    async def sync(self, sync: RoleSync) -> bool:
        """Write the roles (and the facts); ``True`` when anything changed (and an event
        was written)."""
        ...


@dataclass
class InMemoryRoleDirectory:
    """Tests and a database-less demo of the auth module."""

    roles: dict[str, tuple[frozenset[Role], datetime]] = field(default_factory=dict)
    events: list[dict[str, JsonValue]] = field(default_factory=list)
    facts: dict[str, tuple[DirectoryFacts, datetime]] = field(default_factory=dict)
    group_events: list[dict[str, JsonValue]] = field(default_factory=list)

    async def sync(self, sync: RoleSync) -> bool:
        groups = self._sync_facts(sync)
        known = self.roles.get(sync.user_id)
        if known is not None and known[1] > sync.validated_at:
            return groups
        self.roles[sync.user_id] = (sync.roles, sync.validated_at)
        old = known[0] if known is not None else frozenset()
        if old == sync.roles:
            return groups
        added = sorted(r.value for r in sync.roles - old)
        removed = sorted(r.value for r in old - sync.roles)
        self.events.append(sync_payload(sync, added, removed))
        return True

    def _sync_facts(self, sync: RoleSync) -> bool:
        if sync.facts is None:
            return False
        known = self.facts.get(sync.user_id)
        if known is not None and known[1] > sync.validated_at:
            return False
        self.facts[sync.user_id] = (sync.facts, sync.validated_at)
        old_groups = set(_known_groups(known[0].group_ids)) if known is not None else set()
        old_clearance = known[0].clearance if known is not None else None
        if old_groups == set(_known_groups(sync.facts.group_ids)) and (
            old_clearance is sync.facts.clearance
        ):
            return False
        self.group_events.append(groups_payload(sync, sync.facts, old_groups, old_clearance))
        return True


type TransactionFactory = Callable[[], AbstractAsyncContextManager[AsyncSession]]


@asynccontextmanager
async def default_transaction() -> AsyncIterator[AsyncSession]:
    async with AsyncSession(get_engine(), expire_on_commit=False) as session, session.begin():
        yield session


@dataclass
class DbRoleDirectory:
    transaction: TransactionFactory = default_transaction

    async def sync(self, sync: RoleSync) -> bool:
        roles = await self._sync_roles(sync)
        groups = await self._sync_facts(sync) if sync.facts is not None else False
        return roles or groups

    async def _sync_roles(self, sync: RoleSync) -> bool:
        """Writes the token's roles. After an insert lost to a parallel sync, the row is
        re-read under lock: that sync may hold a newer token."""
        new = sorted(r.value for r in sync.roles)
        async with self.transaction() as db:
            await apply_system_scope(db)
            current = await db.execute(
                select(UserRow.roles, UserRow.roles_synced_at).where(UserRow.id == sync.user_id)
            )
            row = current.one_or_none()
            if row is not None and not _needs_write(row[0], row[1], new, sync.validated_at):
                return False
            if row is None:
                inserted = await db.execute(
                    insert(UserRow)
                    .values(
                        id=sync.user_id,
                        display_name=sync.display_name,
                        roles=new,
                        roles_synced_at=sync.validated_at,
                    )
                    .on_conflict_do_nothing(index_elements=[UserRow.id])
                    .returning(UserRow.id)
                )
                if inserted.scalar_one_or_none() is not None:
                    self._emit(db, sync, new, [])
                    return True
            locked = await db.execute(
                select(UserRow).where(UserRow.id == sync.user_id).with_for_update()
            )
            user = locked.scalar_one_or_none()
            if user is None or not _needs_write(
                user.roles, user.roles_synced_at, new, sync.validated_at
            ):
                return False
            old = set(user.roles)
            user.roles, user.roles_synced_at = new, sync.validated_at
            if old == set(new):
                return False
            self._emit(db, sync, sorted(set(new) - old), sorted(old - set(new)))
            return True

    async def _sync_facts(self, sync: RoleSync) -> bool:
        async with self.transaction() as db:
            await apply_system_scope(db)
            return await self._write_facts(db, sync)

    async def _write_facts(self, db: AsyncSession, sync: RoleSync) -> bool:
        """Writes the token's groups and clearance. Nothing when the user row is missing
        (a parallel insert lost: the next validated token writes them) or a newer token
        wrote already."""
        facts = sync.facts
        if facts is None:
            return False
        groups = _known_groups(facts.group_ids)
        locked = await db.execute(
            select(UserRow).where(UserRow.id == sync.user_id).with_for_update()
        )
        user = locked.scalar_one_or_none()
        if user is None:
            return False
        old_groups, old_clearance = set(user.group_ids), user.clearance
        same = old_groups == set(groups) and old_clearance is facts.clearance
        written_by_newer_token = (
            user.groups_synced_at is not None and user.groups_synced_at > sync.validated_at
        )
        if written_by_newer_token:
            return False
        if (
            same
            and user.groups_synced_at is not None
            and (sync.validated_at - user.groups_synced_at < CONFIRM_EVERY)
        ):
            return False
        user.group_ids, user.clearance = groups, facts.clearance
        user.groups_synced_at = sync.validated_at
        if same:
            return False
        db.add(
            OutboxEvent(
                event_type=GROUPS_SYNCED,
                aggregate_type="user",
                aggregate_id=sync.user_id,
                actor_id=SYSTEM_ACTOR,
                payload=groups_payload(sync, facts, old_groups, old_clearance),
            )
        )
        return True

    @staticmethod
    def _emit(db: AsyncSession, sync: RoleSync, added: list[str], removed: list[str]) -> None:
        db.add(
            OutboxEvent(
                event_type=ROLES_SYNCED,
                aggregate_type="user",
                aggregate_id=sync.user_id,
                actor_id=SYSTEM_ACTOR,
                payload=sync_payload(sync, added, removed),
            )
        )


def _needs_write(
    roles: list[str], synced_at: datetime | None, new: list[str], validated_at: datetime
) -> bool:
    written_by_newer_token = synced_at is not None and synced_at > validated_at
    if written_by_newer_token:
        return False

    if set(roles) != set(new):
        return True
    return synced_at is None or validated_at - synced_at >= CONFIRM_EVERY


async def sync_roles(directory: RoleDirectory, sync: RoleSync) -> None:
    """Best effort: the session never depends on it (see the module docstring)."""
    try:
        await directory.sync(sync)
    except (SQLAlchemyError, OSError):
        log.warning("auth.roles_sync_unavailable", session_id=sync.session_id)
