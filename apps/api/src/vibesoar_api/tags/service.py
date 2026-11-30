"""The tag catalog and tags on work items (LV-014, LIVE L12).

**Catalog.** Everyone with ``tag.read`` lists it. ``soc_lead`` creates and changes team
tags (``tag.manage``); a system tag (``testing``, ``migrated-history``) never changes and
no route creates one (``vibesoar_policy.may_manage_tag``, and migration 0014 lets
``app_rw`` insert and update team tags only). Each change emits one event
(``tag.created``, ``tag.updated``, aggregate ``tag``), which the audit writer turns into
one record. Catalog changes belong to no work item, so they have no activity entry.

**Tags on work items.** Order as in every ticket mutation: lock the ticket, read access
in the full view (404), then the masked refusal, then ``vibesoar_policy.ticket_tag_change``:

- the item's ``tags`` masked for the caller (``cidFields`` names them, no ``cid.reveal``)
  answers 403 ``masked_field`` (AN-096, NFR-07, through AN-085's
  ``tickets.mutations.refuse_masked``) before the catalog or the item's tags are read: one
  answer, one path and one audit record for every tag, present or absent, team, system,
  unknown or inactive, so no change tells whether a hidden tag is there;
- a system tag answers 403 ``system_tag`` for everyone, whatever their roles, and the
  database refuses it too outside system scope (migration 0014);
- an unknown tag, or adding an inactive one, answers 422 ``validation_failed`` with
  ``details.field = tagId``;
- every other refusal is the ``ticket.update`` refusal (403 ``forbidden``).

Adding a tag the item already has, or removing one it does not have, changes nothing and
emits nothing. A change inserts or deletes one ``ticket_tags`` row with ``RETURNING`` and
emits exactly one event (``ticket.tag_added``, ``ticket.tag_removed``), which becomes one
activity note ("R. Keller added the tag third-party") and one audit record. Payloads
carry tag IDs only: tags come from the catalog, never free text (NFR-07).
"""

from datetime import datetime
from typing import Final

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import events
from vibesoar_api.tickets.mutations import ensure_caller, refuse_masked
from vibesoar_api.tickets.service import LoadedTicket, require_view
from vibesoar_contracts.enums import ErrorCode
from vibesoar_contracts.tags import (
    MAX_TAGS_PER_TICKET,
    Tag,
    TagCreate,
    TagKind,
    TagQuery,
    TagUpdate,
)
from vibesoar_contracts.tickets import TicketMaskedField
from vibesoar_db.models import Tag as TagRow
from vibesoar_db.models import TicketTag
from vibesoar_policy import TicketView
from vibesoar_policy.model import Decision, Reason, TagFacts
from vibesoar_policy.tags import may_manage_tag, may_read_tags, ticket_tag_change

TAG_AGGREGATE: Final = "tag"
TAG_CREATED: Final = "tag.created"
TAG_UPDATED: Final = "tag.updated"
TAG_ADDED: Final = "ticket.tag_added"
TAG_REMOVED: Final = "ticket.tag_removed"

TAG_CHANGE_REFUSED: Final = "tag_change"
"""Verb of the audit-only ``denied`` record of a masked refusal: ``ticket.tag_change``."""
ADD_OPERATION: Final = "addTicketTag"
REMOVE_OPERATION: Final = "removeTicketTag"
MASKED_TAGS: Final = frozenset({TicketMaskedField.TAGS.value})

_INVALID_TAG = frozenset({Reason.TAG_UNKNOWN, Reason.TAG_INACTIVE})


def to_contract(row: TagRow) -> Tag:
    return Tag(
        id=row.id,
        label=row.label,
        description=row.description,
        kind=row.kind,
        color=row.color,
        active=row.active,
        created_by=row.created_by,
        created_at=row.created_at,
        updated_by=row.updated_by,
        updated_at=row.updated_at,
    )


def facts(row: TagRow) -> TagFacts:
    return TagFacts(id=row.id, kind=row.kind, active=row.active)


def refusal(decision: Decision) -> ApiError:
    """The API error of a refused tag decision."""
    if decision.reason is Reason.SYSTEM_TAG:
        return ApiError(
            403,
            ErrorCode.SYSTEM_TAG,
            "System tags are set by KNOTS only",
            {"reason": decision.reason.value},
        )
    if decision.reason in _INVALID_TAG:
        message = "Unknown tag" if decision.reason is Reason.TAG_UNKNOWN else "Inactive tag"
        return ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            message,
            {"field": "tagId", "reason": decision.reason.value},
        )
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": decision.reason.value})


def _no_rule() -> ApiError:
    return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": Reason.NO_RULE.value})


async def _row(session: AsyncSession, tag_id: str, *, for_update: bool = False) -> TagRow | None:
    stmt = select(TagRow).where(TagRow.id == tag_id).execution_options(populate_existing=True)
    if for_update:
        stmt = stmt.with_for_update()
    return await session.scalar(stmt)


async def list_tags(session: AsyncSession, principal: Principal, query: TagQuery) -> list[Tag]:
    """The catalog: system tags first, then team tags, each by ID. Inactive team tags only
    with ``includeInactive``."""
    if not may_read_tags(principal):
        raise _no_rule()
    stmt = select(TagRow)
    if query.kind is not None:
        stmt = stmt.where(TagRow.kind == query.kind)
    if not query.include_inactive:
        stmt = stmt.where(TagRow.active.is_(True))
    rows = await session.scalars(stmt)
    ordered = sorted(rows, key=lambda r: (r.kind is not TagKind.SYSTEM, r.id))
    return [to_contract(r) for r in ordered]


async def create_tag(
    session: AsyncSession, principal: Principal, body: TagCreate, now: datetime
) -> Tag:
    decision = may_manage_tag(principal, TagFacts(id=body.id, kind=TagKind.TEAM))
    if not decision:
        raise refusal(decision)
    await ensure_caller(session, principal)
    created = await session.scalar(
        insert(TagRow)
        .values(
            id=body.id,
            label=body.label,
            description=body.description,
            kind=TagKind.TEAM,
            color=body.color,
            active=True,
            created_by=principal.user_id,
            created_at=now,
            updated_by=principal.user_id,
            updated_at=now,
        )
        .on_conflict_do_nothing(index_elements=[TagRow.id])
        .returning(TagRow)
    )
    if created is None:
        raise ApiError(409, ErrorCode.CONFLICT, "A tag with this ID exists", {"field": "id"})
    emit(
        session,
        event_type=TAG_CREATED,
        aggregate_type=TAG_AGGREGATE,
        aggregate_id=body.id,
        actor_id=principal.user_id,
        payload={"tagId": body.id, "kind": TagKind.TEAM.value, "active": True},
    )
    await session.flush()
    return to_contract(created)


async def update_tag(
    session: AsyncSession, principal: Principal, tag_id: str, body: TagUpdate, now: datetime
) -> Tag:
    """Change label, description, colour or the active flag of a team tag. A request
    that changes nothing emits nothing. The row is locked only after the decision: row
    level security lets ``app_rw`` lock (update) team tags only."""
    row = await _row(session, tag_id)
    if row is None:
        if not may_read_tags(principal):
            raise _no_rule()
        raise ApiError(404, ErrorCode.NOT_FOUND, "Tag not found")
    decision = may_manage_tag(principal, facts(row))
    if not decision:
        raise refusal(decision)
    row = await _row(session, tag_id, for_update=True)
    if row is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Tag not found")
    changed: list[str] = []
    if body.label is not None and body.label != row.label:
        row.label = body.label
        changed.append("label")
    if body.description is not None and body.description != row.description:
        row.description = body.description
        changed.append("description")
    if body.color is not None and body.color is not row.color:
        row.color = body.color
        changed.append("color")
    if body.active is not None and body.active != row.active:
        row.active = body.active
        changed.append("active")
    if not changed:
        return to_contract(row)
    await ensure_caller(session, principal)
    row.updated_by = principal.user_id
    row.updated_at = now
    emit(
        session,
        event_type=TAG_UPDATED,
        aggregate_type=TAG_AGGREGATE,
        aggregate_id=row.id,
        actor_id=principal.user_id,
        payload={"tagId": row.id, "fields": list(changed), "active": row.active},
    )
    await session.flush()
    return to_contract(row)


async def _refuse_masked_tags(
    session: AsyncSession,
    principal: Principal,
    ticket: LoadedTicket,
    request: Request,
    *,
    adding: bool,
) -> None:
    """403 ``masked_field`` when the caller reads the item's ``tags`` masked (AN-096).

    It runs before the tag is looked up in the catalog or compared with the item's tags,
    so the answer, the statements run and the record left are the same for every tag. The
    refusal is committed as one audit-only ``denied`` record (``ticket.tag_change``: the
    operation and the refusal, never the tag; no activity entry), so a probe of a hidden
    tag is visible to the auditors (NFR-06); ``refuse_masked`` writes it for every masked
    refusal (AN-106). System tags follow the same refusal although the caller sees them:
    the stricter choice, since a ``system_tag`` answer would need the catalog read first
    and would make the answer depend on the tag sent."""
    await refuse_masked(
        session,
        principal,
        ticket,
        MASKED_TAGS,
        operation=ADD_OPERATION if adding else REMOVE_OPERATION,
        verb=TAG_CHANGE_REFUSED,
        request=request,
    )


async def _decide(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    tag_id: str,
    now: datetime,
    request: Request,
    *,
    adding: bool,
) -> tuple[LoadedTicket, TicketView]:
    """Lock and read the ticket in the full view (404), the masked refusal (403), then the
    policy decision (403/422). Returns the ticket, with the tags it has now, and the
    caller's view."""
    ticket, view = await require_view(session, principal, ticket_id, now, for_update=True)
    await _refuse_masked_tags(session, principal, ticket, request, adding=adding)
    row = await _row(session, tag_id)
    decision = ticket_tag_change(
        principal, ticket.resource, None if row is None else facts(row), adding=adding
    )
    if not decision:
        raise refusal(decision)
    return ticket, view


def _emit_change(
    session: AsyncSession, event_type: str, ticket_id: str, actor_id: str, tag_id: str
) -> None:
    verb = "added the tag" if event_type == TAG_ADDED else "removed the tag"
    payload: dict[str, JsonValue] = {"verb": verb, "object": tag_id, "tagId": tag_id}
    events.emit_ticket_event(session, event_type, ticket_id, actor_id, payload)


async def add_ticket_tag(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    tag_id: str,
    now: datetime,
    request: Request,
) -> TicketView:
    """Add a team tag. Returns the caller's view of the ticket."""
    ticket, view = await _decide(session, principal, ticket_id, tag_id, now, request, adding=True)
    current = ticket.model.tags
    if tag_id in current:
        return view
    if len(current) >= MAX_TAGS_PER_TICKET:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "This work item has the most tags allowed",
            {"reason": "too_many_tags", "limit": MAX_TAGS_PER_TICKET},
        )
    await ensure_caller(session, principal)
    added = await session.scalar(
        insert(TicketTag)
        .values(ticket_id=ticket.row.id, tag_id=tag_id, added_by=principal.user_id, added_at=now)
        .on_conflict_do_nothing()
        .returning(TicketTag.tag_id)
    )
    if added is not None:
        ticket.row.updated_at = now
        _emit_change(session, TAG_ADDED, ticket.row.id, principal.user_id, tag_id)
        await session.flush()
    return view


async def remove_ticket_tag(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    tag_id: str,
    now: datetime,
    request: Request,
) -> TicketView:
    """Remove a team tag (also an inactive one). Returns the caller's view before."""
    ticket, view = await _decide(session, principal, ticket_id, tag_id, now, request, adding=False)
    if tag_id not in ticket.model.tags:
        return view
    removed = await session.scalar(
        delete(TicketTag)
        .where(TicketTag.ticket_id == ticket.row.id, TicketTag.tag_id == tag_id)
        .returning(TicketTag.tag_id)
    )
    if removed is not None:
        ticket.row.updated_at = now
        _emit_change(session, TAG_REMOVED, ticket.row.id, principal.user_id, tag_id)
        await session.flush()
    return view
