"""A person's directory facts at a past time, from the audit trail (C13).

KNOTS writes one audit record per change of a person's IdP facts, from validated ID
tokens only (C12, ``vibesoar_api.auth.directory``):

- ``directory.roles_synced``: the eligible realm roles, with those added and removed;
- ``directory.groups_synced``: the IdP groups and the clearance, with the ones before.

The facts at ``at`` are read from the hash-chained ``audit_log`` (never from the table
they describe, G10), ordered by the time of the token (``payload.at``):

1. the last record at or before ``at`` (``recorded``);
2. else the state the first later record changed (``before_next_record``: its roles minus
   those added plus those removed; its groups likewise, and ``clearanceBefore``);
3. else, when no change was ever recorded, the directory cache in ``users``, which then
   has not changed since KNOTS first knew the person (``directory_cache``), but only if
   that row existed at ``at`` (``users.created_at``);
4. else nothing (``unknown``): no roles, deny by default.

Role names KNOTS does not know are dropped; a record that does not parse is skipped.
"""

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.auth.directory import GROUPS_SYNCED, ROLES_SYNCED
from vibesoar_contracts.config import AsOfDirectoryFacts, AsOfFactSource, DirectoryGroupsSynced
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.ids import SLUG_PATTERN
from vibesoar_db import models as db

MAX_RECORDS = 5000
"""Directory records read per person and kind (one per change of the IdP facts)."""

_KNOWN = {r.value: r for r in Role}
_GROUP_ID = re.compile(SLUG_PATTERN)


class RolesSynced(BaseModel):
    """The payload of ``directory.roles_synced`` (``auth.directory.sync_payload``)."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    user_id: str = Field(alias="userId", max_length=64)
    roles: list[str] = Field(max_length=100)
    roles_added: list[str] = Field(default_factory=list, alias="rolesAdded", max_length=100)
    roles_removed: list[str] = Field(default_factory=list, alias="rolesRemoved", max_length=100)
    at: AwareDatetime


@dataclass(frozen=True)
class _Dated[T]:
    at: datetime
    recorded_at: datetime
    payload: T


def _roles(values: Sequence[str]) -> list[Role]:
    found = {_KNOWN[v] for v in values if v in _KNOWN}
    return sorted(found, key=lambda r: r.value)


async def _payloads(
    session: AsyncSession, action: str, user_id: str
) -> list[tuple[datetime, object]]:
    rows = await session.execute(
        select(db.AuditRecord.at, db.AuditRecord.details)
        .where(db.AuditRecord.action == action, db.AuditRecord.resource == f"user:{user_id}")
        .order_by(db.AuditRecord.seq)
        .limit(MAX_RECORDS)
    )
    return [(at, details.get("payload")) for at, details in rows]


async def _role_records(session: AsyncSession, user_id: str) -> list[_Dated[RolesSynced]]:
    found: list[_Dated[RolesSynced]] = []
    for recorded_at, payload in await _payloads(session, ROLES_SYNCED, user_id):
        try:
            parsed = RolesSynced.model_validate(payload)
        except ValidationError:
            continue
        if parsed.user_id == user_id:
            found.append(_Dated(parsed.at, recorded_at, parsed))
    return sorted(found, key=lambda d: (d.at, d.recorded_at))


async def _group_records(
    session: AsyncSession, user_id: str
) -> list[_Dated[DirectoryGroupsSynced]]:
    found: list[_Dated[DirectoryGroupsSynced]] = []
    for recorded_at, payload in await _payloads(session, GROUPS_SYNCED, user_id):
        try:
            parsed = DirectoryGroupsSynced.model_validate(payload)
        except ValidationError:
            continue
        if parsed.user_id == user_id:
            found.append(_Dated(parsed.at, recorded_at, parsed))
    return sorted(found, key=lambda d: (d.at, d.recorded_at))


def _split[T](records: list[_Dated[T]], at: datetime) -> tuple[_Dated[T] | None, _Dated[T] | None]:
    """The last record at or before ``at``, and the first one after it."""
    before = [r for r in records if r.at <= at]
    after = [r for r in records if r.at > at]
    return (before[-1] if before else None), (after[0] if after else None)


@dataclass(frozen=True)
class _Part[T]:
    value: T
    source: AsOfFactSource
    recorded_at: datetime | None


def _roles_at(
    records: list[_Dated[RolesSynced]], at: datetime, cache: db.User | None
) -> _Part[list[Role]]:
    last, following = _split(records, at)
    if last is not None:
        return _Part(_roles(last.payload.roles), AsOfFactSource.RECORDED, last.recorded_at)
    if following is not None:
        change = following.payload
        before = (set(change.roles) - set(change.roles_added)) | set(change.roles_removed)
        return _Part(
            _roles(sorted(before)), AsOfFactSource.BEFORE_NEXT_RECORD, following.recorded_at
        )
    if cache is not None:
        return _Part(_roles(cache.roles), AsOfFactSource.DIRECTORY_CACHE, None)
    return _Part([], AsOfFactSource.UNKNOWN, None)


def _groups_at(
    records: list[_Dated[DirectoryGroupsSynced]], at: datetime, cache: db.User | None
) -> _Part[tuple[list[str], Classification]]:
    last, following = _split(records, at)
    if last is not None:
        facts = last.payload
        return _Part(
            (sorted(facts.group_ids), facts.clearance), AsOfFactSource.RECORDED, last.recorded_at
        )
    if following is not None:
        change = following.payload
        groups = (set(change.group_ids) - set(change.groups_added)) | set(change.groups_removed)
        clearance = change.clearance_before or Classification.INTERNAL
        return _Part(
            (sorted(groups), clearance), AsOfFactSource.BEFORE_NEXT_RECORD, following.recorded_at
        )
    if cache is not None:
        groups_now = sorted({g for g in cache.group_ids or () if _GROUP_ID.fullmatch(g)})
        clearance_now = cache.clearance or Classification.INTERNAL
        return _Part((groups_now, clearance_now), AsOfFactSource.DIRECTORY_CACHE, None)
    return _Part(([], Classification.INTERNAL), AsOfFactSource.UNKNOWN, None)


async def facts_at(session: AsyncSession, user_id: str, at: datetime) -> AsOfDirectoryFacts:
    """The person's eligible roles, IdP groups and clearance as KNOTS recorded them at
    ``at``. ``unknown`` for both when KNOTS has neither a record nor a directory row."""
    found = await session.get(db.User, user_id)
    cache = found if found is not None and found.created_at <= at else None
    roles = _roles_at(await _role_records(session, user_id), at, cache)
    groups = _groups_at(await _group_records(session, user_id), at, cache)
    group_ids, clearance = groups.value
    return AsOfDirectoryFacts(
        user_id=user_id,
        eligible_roles=roles.value,
        roles_source=roles.source,
        roles_recorded_at=roles.recorded_at,
        group_ids=group_ids[:200],
        clearance=clearance,
        groups_source=groups.source,
        groups_recorded_at=groups.recorded_at,
    )
