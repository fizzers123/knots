"""Finding details: source, authority, reference, remediation owner, due date, evidence.

A finding's details live in ``finding_details`` (row level security like its ticket). The
due date is also the ticket's ``dueAt``. Reads need the full view of the ticket (the
requester view never shows them) and, on a ``cid`` ticket, the right to unmask. Recording
the details (once, ``createFindingDetails``) emits one ``finding.recorded`` event; an
update emits one ``finding.updated`` event, and an update that changes nothing emits
nothing.
"""

from datetime import datetime

from pydantic import JsonValue, ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import events
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_contracts.compliance import EvidenceLink
from vibesoar_contracts.enums import ErrorCode, TicketType
from vibesoar_contracts.ids import ticket_type_for_id
from vibesoar_contracts.ticket_details import (
    FindingDetails,
    FindingDetailsCreate,
    FindingDetailsUpdate,
)
from vibesoar_contracts.workflows import is_closed_state
from vibesoar_db.models import FindingDetailsRow
from vibesoar_db.models import User as UserRow
from vibesoar_policy import Action, TicketView, ticket_view

UPDATED = "finding.updated"
RECORDED = "finding.recorded"
FIELD_LABELS = {
    "reference": "reference",
    "remediationOwnerId": "remediation owner",
    "dueAt": "due date",
    "evidenceRefs": "evidence",
}


def _invalid(field: str, message: str) -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_FAILED, message, {"field": field})


async def load_finding(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    now: datetime,
    *,
    for_update: bool = False,
) -> LoadedTicket:
    """The finding, or 404 (no finding, hidden, requester view only, or masked only)."""
    if ticket_type_for_id(ticket_id) is not TicketType.FINDING:
        raise tickets.not_found()
    ticket = await tickets.require_readable(
        session, principal, ticket_id, now, for_update=for_update, unmasked=True
    )
    if ticket_view(principal, ticket.resource) is not TicketView.FULL:
        raise tickets.not_found()
    return ticket


def to_contract(row: FindingDetailsRow) -> FindingDetails:
    return FindingDetails(
        ticket_id=row.ticket_id,
        source=row.source,
        authority=row.authority,
        reference=row.reference,
        remediation_owner_id=row.remediation_owner_id,
        due_at=row.due_at,
        evidence_refs=[EvidenceLink.model_validate(e) for e in row.evidence_refs],
    )


async def _details(
    session: AsyncSession, ticket_id: str, *, for_update: bool = False
) -> FindingDetailsRow | None:
    stmt = (
        select(FindingDetailsRow)
        .where(FindingDetailsRow.ticket_id == ticket_id)
        .execution_options(populate_existing=True)
    )
    if for_update:
        stmt = stmt.with_for_update()
    return await session.scalar(stmt)


async def get(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> tuple[LoadedTicket, FindingDetails]:
    ticket = await load_finding(session, principal, ticket_id, now)
    row = await _details(session, ticket_id)
    if row is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "The finding has no details yet")
    return ticket, to_contract(row)


async def active_user(session: AsyncSession, user_id: str) -> bool:
    count = await session.scalar(
        select(func.count())
        .select_from(UserRow)
        .where(UserRow.id == user_id, UserRow.active.is_(True))
    )
    return bool(count)


def _closed(state: str) -> ApiError:
    return ApiError(
        409,
        ErrorCode.CONFLICT,
        "A verified or closed finding cannot be changed",
        {"reason": "finding_closed", "state": state},
    )


async def create(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    body: FindingDetailsCreate,
    now: datetime,
) -> FindingDetails:
    """Record the details of a finding. ``409 details_exist`` when they are recorded."""
    ticket = await load_finding(session, principal, ticket_id, now, for_update=True)
    authorize(principal, Action.TICKET_UPDATE, ticket.resource)
    if is_closed_state(ticket.row.type, ticket.row.state):
        raise _closed(ticket.row.state)
    if await _details(session, ticket_id, for_update=True) is not None:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "The finding's details are recorded; change them with an update",
            {"reason": "details_exist"},
        )
    if not await active_user(session, body.remediation_owner_id):
        raise _invalid("remediationOwnerId", "Unknown or inactive remediation owner")
    details = FindingDetails.model_validate({**body.model_dump(), "ticket_id": ticket_id})
    session.add(
        FindingDetailsRow(
            ticket_id=ticket_id,
            source=details.source,
            authority=details.authority,
            reference=details.reference,
            remediation_owner_id=details.remediation_owner_id,
            due_at=details.due_at,
            evidence_refs=[e.model_dump(mode="json", by_alias=True) for e in details.evidence_refs],
        )
    )
    ticket.row.due_at = details.due_at
    ticket.row.updated_at = now
    payload: dict[str, JsonValue] = {
        "verb": "recorded the finding:",
        "object": f"{details.source.value.replace('_', ' ')}, due {details.due_at.date()}",
        "source": details.source.value,
        "authority": details.authority,
        "dueAt": details.due_at.isoformat(),
        "remediationOwnerId": details.remediation_owner_id,
        "evidenceCount": len(details.evidence_refs),
    }
    events.emit_ticket_event(session, RECORDED, ticket_id, principal.user_id, payload)
    await session.flush()
    return details


async def update(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    body: FindingDetailsUpdate,
    now: datetime,
) -> FindingDetails:
    ticket = await load_finding(session, principal, ticket_id, now, for_update=True)
    authorize(principal, Action.TICKET_UPDATE, ticket.resource)
    if is_closed_state(ticket.row.type, ticket.row.state):
        raise _closed(ticket.row.state)
    row = await _details(session, ticket_id, for_update=True)
    if row is None:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "The finding has no details yet",
            {"reason": "details_missing"},
        )
    current = to_contract(row)
    changes: dict[str, object] = {}
    if body.reference is not None and body.reference != current.reference:
        changes["reference"] = body.reference
    if (
        body.remediation_owner_id is not None
        and body.remediation_owner_id != current.remediation_owner_id
    ):
        if not await active_user(session, body.remediation_owner_id):
            raise _invalid("remediationOwnerId", "Unknown or inactive remediation owner")
        changes["remediation_owner_id"] = body.remediation_owner_id
    if body.due_at is not None and body.due_at != current.due_at:
        changes["due_at"] = body.due_at
    if body.evidence_refs is not None and body.evidence_refs != current.evidence_refs:
        changes["evidence_refs"] = body.evidence_refs
    if not changes:
        return current
    try:
        updated = FindingDetails.model_validate({**current.model_dump(by_alias=False), **changes})
    except ValidationError as error:
        raise _invalid("body", "Invalid finding details") from error

    row.reference = updated.reference
    row.remediation_owner_id = updated.remediation_owner_id
    row.due_at = updated.due_at
    row.evidence_refs = [e.model_dump(mode="json", by_alias=True) for e in updated.evidence_refs]
    ticket.row.due_at = updated.due_at
    ticket.row.updated_at = now
    fields = [
        name
        for name, attr in (
            ("reference", "reference"),
            ("remediationOwnerId", "remediation_owner_id"),
            ("dueAt", "due_at"),
            ("evidenceRefs", "evidence_refs"),
        )
        if attr in changes
    ]
    payload: dict[str, JsonValue] = {
        "verb": "updated the finding:",
        "object": ", ".join(FIELD_LABELS[f] for f in fields),
        "fields": list(fields),
        "dueAt": updated.due_at.isoformat(),
        "remediationOwnerId": updated.remediation_owner_id,
        "evidenceCount": len(updated.evidence_refs),
    }
    events.emit_ticket_event(session, UPDATED, ticket_id, principal.user_id, payload)
    await session.flush()
    return updated
