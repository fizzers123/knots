"""Persistence of the identity module in the shared tables (no tables of its own).

- A group is the entity ``group:<groupId>``. Its owner is the ``business_owner_id`` of its
  provenance row; ``attributes.identityDirectory`` and ``attributes.cloudObjectId`` say
  where it lives.
- A membership is the entity ``group:<groupId>:member:<userId>`` (kind ``group``,
  ``attributes.objectType = "membership"``). Its provenance row names the request ticket
  that granted it, so every permission has an owner, a reason and approvals. While it is
  active the graph also has the edge ``user:<userId> member_of group:<groupId>``.
- Lifecycle data of a person (role template, leaver schedule) is
  ``attributes.identity`` of the entity ``user:<userId>``.

Attributes are validated with Pydantic when read, because the JSON crosses a boundary.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError
from pydantic.alias_generators import to_camel
from sqlalchemy import ColumnElement, delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import EdgeKind, EntityKind
from vibesoar_contracts.identity import (
    Directory,
    LeaverStatus,
    MembershipState,
    ReviewDecision,
)
from vibesoar_db.models import Edge, Entity, Provenance

MEMBERSHIP = "membership"
DIRECTORY_KEY = "identityDirectory"
CLOUD_ID_KEY = "cloudObjectId"
USER_KEY = "identity"


def user_entity_id(user_id: str) -> str:
    return f"user:{user_id}"


def group_entity_id(group_id: str) -> str:
    return f"group:{group_id}"


def membership_entity_id(user_id: str, group_id: str) -> str:
    """Group ids have no ``:``, so the id splits back unambiguously."""
    return f"group:{group_id}:member:{user_id}"


class Stored(BaseModel):
    model_config = ConfigDict(
        alias_generator=to_camel,
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="ignore",
        frozen=True,
    )


class Operation(StrEnum):
    ADD = "add"
    SUSPEND = "suspend"
    RESTORE = "restore"
    REMOVE = "remove"


class Pending(Stored):
    operation: Operation
    ticket_id: str
    run_ids: list[str]
    requested_by: str
    approved_by: str | None = None


class StoredRemoval(Stored):
    incident_ticket_id: str
    requested_by: str
    requested_at: AwareDatetime
    reason: str
    restored_at: AwareDatetime | None = None
    cancelled: bool = False
    approved_by: str | None = None


class StoredReview(Stored):
    ticket_id: str
    decision: ReviewDecision | None = None
    decided_by: str | None = None
    decided_at: AwareDatetime | None = None


class ScheduledRemoval(Stored):
    ticket_id: str
    effective_at: AwareDatetime | None = None


class StoredMembership(Stored):
    object_type: Literal["membership"] = "membership"
    classification: Literal["internal"] = "internal"
    user_id: str
    group_id: str
    group_name: str
    directory: Directory
    state: MembershipState
    request_ticket_id: str | None = None
    pending: Pending | None = None
    temporary_removal: StoredRemoval | None = None
    review: StoredReview | None = None
    scheduled_removal: ScheduledRemoval | None = None
    updated_at: AwareDatetime


class StoredLeaver(Stored):
    ticket_id: str
    effective_at: AwareDatetime
    status: LeaverStatus
    requested_by: str
    run_ids: list[str] = Field(default_factory=list)


class StoredUserIdentity(Stored):
    template_id: str | None = None
    pending_template_id: str | None = None
    """Set by a mover; becomes ``template_id`` when the mover is approved."""
    leaver: StoredLeaver | None = None


def dump(model: Stored) -> dict[str, object]:
    return dict(model.model_dump(mode="json", by_alias=True))


@dataclass(frozen=True)
class GroupInfo:
    id: str
    entity_id: str
    display_name: str
    directory: Directory
    cloud_object_id: str | None
    owner_id: str | None
    technical_owner_group_id: str | None


def _directory(entity: Entity) -> Directory:
    raw = entity.attributes.get(DIRECTORY_KEY)
    if raw == Directory.ENTRA_ID.value:
        return Directory.ENTRA_ID
    return Directory.ACTIVE_DIRECTORY


def _group_info(entity: Entity, provenance: Provenance | None) -> GroupInfo:
    cloud = entity.attributes.get(CLOUD_ID_KEY)
    return GroupInfo(
        id=entity.id.removeprefix("group:"),
        entity_id=entity.id,
        display_name=entity.display_name,
        directory=_directory(entity),
        cloud_object_id=cloud if isinstance(cloud, str) else None,
        owner_id=None if provenance is None else provenance.business_owner_id,
        technical_owner_group_id=None
        if provenance is None
        else provenance.technical_owner_group_id,
    )


async def load_groups(session: AsyncSession, group_ids: list[str]) -> dict[str, GroupInfo]:
    ids = [group_entity_id(g) for g in group_ids]
    rows = await session.execute(
        select(Entity, Provenance)
        .outerjoin(Provenance, Provenance.object_id == Entity.id)
        .where(Entity.id.in_(ids), Entity.kind == EntityKind.GROUP)
    )
    found: dict[str, GroupInfo] = {}
    for entity, provenance in rows:
        if entity.attributes.get("objectType") == MEMBERSHIP:
            continue
        info = _group_info(entity, provenance)
        found[info.id] = info
    return found


async def load_group(session: AsyncSession, group_id: str) -> GroupInfo | None:
    return (await load_groups(session, [group_id])).get(group_id)


async def register_group(
    session: AsyncSession,
    *,
    group_id: str,
    display_name: str,
    directory: Directory,
    owner_id: str | None,
    technical_owner_group_id: str | None = None,
    cloud_object_id: str | None = None,
    request_ticket_id: str | None = None,
    reason: str = "",
) -> GroupInfo:
    """Seed or directory-import helper: the group entity and its owner (provenance).

    Used by seed scenarios and tests, not by HTTP routes: group ownership is platform
    configuration and changes through the platform four-eyes process.
    """
    attributes: dict[str, object] = {DIRECTORY_KEY: directory.value, "classification": "internal"}
    if cloud_object_id is not None:
        attributes[CLOUD_ID_KEY] = cloud_object_id
    entity_id = group_entity_id(group_id)
    await session.execute(
        insert(Entity)
        .values(
            id=entity_id,
            kind=EntityKind.GROUP,
            display_name=display_name,
            attributes=attributes,
            sources=[directory.value],
        )
        .on_conflict_do_update(
            index_elements=[Entity.id],
            set_={
                "display_name": display_name,
                "attributes": Entity.attributes.op("||")(attributes),
            },
        )
    )
    await set_provenance(
        session,
        object_id=entity_id,
        request_ticket_id=request_ticket_id,
        owner_id=owner_id,
        technical_owner_group_id=technical_owner_group_id,
        reason=reason,
        next_review_at=None,
    )
    await session.flush()
    group = await load_group(session, group_id)
    assert group is not None  # noqa: S101 - just written
    return group


async def load_user(
    session: AsyncSession, user_id: str, *, for_update: bool = False
) -> Entity | None:
    stmt = select(Entity).where(
        Entity.id == user_entity_id(user_id), Entity.kind == EntityKind.USER
    )
    if for_update:
        stmt = stmt.with_for_update()
    return await session.scalar(stmt.execution_options(populate_existing=True))


async def ensure_user(session: AsyncSession, user_id: str, display_name: str) -> Entity:
    await session.execute(
        insert(Entity)
        .values(
            id=user_entity_id(user_id),
            kind=EntityKind.USER,
            display_name=display_name,
            attributes={"classification": "internal"},
            sources=[],
        )
        .on_conflict_do_nothing(index_elements=[Entity.id])
    )
    user = await load_user(session, user_id, for_update=True)
    assert user is not None  # noqa: S101 - just written
    return user


def user_identity(user: Entity) -> StoredUserIdentity:
    raw = user.attributes.get(USER_KEY)
    if not isinstance(raw, dict):
        return StoredUserIdentity()
    try:
        return StoredUserIdentity.model_validate(raw)
    except ValidationError:
        return StoredUserIdentity()


def save_user_identity(user: Entity, data: StoredUserIdentity) -> None:
    user.attributes = {**user.attributes, USER_KEY: dump(data)}


@dataclass
class MembershipRecord:
    row: Entity
    data: StoredMembership

    def save(self, data: StoredMembership) -> None:
        self.data = data
        self.row.attributes = {**self.row.attributes, **dump(data)}


def _parse(row: Entity) -> MembershipRecord | None:
    try:
        return MembershipRecord(row=row, data=StoredMembership.model_validate(row.attributes))
    except ValidationError:
        return None


def is_membership() -> ColumnElement[bool]:
    object_type: ColumnElement[str] = Entity.attributes["objectType"].astext
    return (Entity.kind == EntityKind.GROUP) & (object_type == MEMBERSHIP)


def attr(name: str) -> ColumnElement[str]:
    value: ColumnElement[str] = Entity.attributes[name].astext
    return value


def nested(outer: str, inner: str) -> ColumnElement[str]:
    value: ColumnElement[str] = Entity.attributes[outer][inner].astext
    return value


async def find_memberships(
    session: AsyncSession, *filters: ColumnElement[bool], for_update: bool = False
) -> list[MembershipRecord]:
    stmt = select(Entity).where(is_membership(), *filters).order_by(Entity.id)
    if for_update:
        stmt = stmt.with_for_update()
    rows = await session.scalars(stmt.execution_options(populate_existing=True))
    return [r for r in (_parse(row) for row in rows) if r is not None]


async def load_membership(
    session: AsyncSession, user_id: str, group_id: str, *, for_update: bool = False
) -> MembershipRecord | None:
    found = await find_memberships(
        session, Entity.id == membership_entity_id(user_id, group_id), for_update=for_update
    )
    return found[0] if found else None


async def create_membership(session: AsyncSession, data: StoredMembership) -> MembershipRecord:
    """Insert or overwrite the membership node (a removed membership can be re-requested)."""
    entity_id = membership_entity_id(data.user_id, data.group_id)
    values = dump(data)
    await session.execute(
        insert(Entity)
        .values(
            id=entity_id,
            kind=EntityKind.GROUP,
            display_name=f"{data.user_id} in {data.group_name}"[:300],
            attributes=values,
            sources=[data.directory.value],
        )
        .on_conflict_do_update(index_elements=[Entity.id], set_={"attributes": values})
    )
    record = await load_membership(session, data.user_id, data.group_id, for_update=True)
    assert record is not None  # noqa: S101 - just written
    return record


async def set_provenance(
    session: AsyncSession,
    *,
    object_id: str,
    request_ticket_id: str | None,
    owner_id: str | None,
    technical_owner_group_id: str | None,
    reason: str,
    next_review_at: datetime | None,
) -> None:
    values: dict[str, object] = {
        "request_ticket_id": request_ticket_id,
        "business_owner_id": owner_id,
        "technical_owner_group_id": technical_owner_group_id,
        "reason": reason[:2000],
        "next_review_at": next_review_at,
    }
    await session.execute(
        insert(Provenance)
        .values(object_id=object_id, **values)
        .on_conflict_do_update(index_elements=[Provenance.object_id], set_=values)
    )


async def set_next_review(session: AsyncSession, object_id: str, at: datetime) -> None:
    row = await session.scalar(select(Provenance).where(Provenance.object_id == object_id))
    if row is not None:
        row.next_review_at = at


async def link(session: AsyncSession, data: StoredMembership, *, member: bool) -> None:
    """Keep the ``member_of`` edge in step with the membership state."""
    from_id = user_entity_id(data.user_id)
    to_id = group_entity_id(data.group_id)
    if member:
        await session.execute(
            insert(Edge)
            .values(
                from_id=from_id,
                to_id=to_id,
                kind=EdgeKind.MEMBER_OF,
                sources=[data.directory.value],
            )
            .on_conflict_do_nothing(index_elements=["from_id", "to_id", "kind"])
        )
    else:
        await session.execute(
            delete(Edge).where(
                Edge.from_id == from_id, Edge.to_id == to_id, Edge.kind == EdgeKind.MEMBER_OF
            )
        )


async def seed_membership(
    session: AsyncSession,
    *,
    user_id: str,
    group: GroupInfo,
    request_ticket_id: str,
    reason: str,
    now: datetime,
    next_review_at: datetime | None = None,
) -> MembershipRecord:
    """Seed or directory-import helper: an existing, active membership with provenance."""
    record = await create_membership(
        session,
        StoredMembership(
            user_id=user_id,
            group_id=group.id,
            group_name=group.display_name,
            directory=group.directory,
            state=MembershipState.ACTIVE,
            request_ticket_id=request_ticket_id,
            updated_at=now,
        ),
    )
    await set_provenance(
        session,
        object_id=record.row.id,
        request_ticket_id=request_ticket_id,
        owner_id=group.owner_id,
        technical_owner_group_id=group.technical_owner_group_id,
        reason=reason,
        next_review_at=next_review_at,
    )
    await link(session, record.data, member=True)
    await session.flush()
    return record
