"""KNOTS Simple Identity Governance in the API (SM-012, ADR 0016): requesting and reading
the decisions ``identity_sod`` (an access request's segregation of duties) and
``identity_jml`` (a joiner, mover or leaver proposal).

The API cannot import the worker, so this module does what
``vibesoar_worker.flows.decisions.request`` and ``defer`` do, with the same rules: the
context is plain JSON of at most 64 KiB, validated as a ``DecisionInput``; a pending
request for the same point and subject is reused; the worker task
``vibesoar.decisions.identity`` (queue ``decisions``, queueing lock
``decisions-<point>``) is inserted in the caller's transaction, so the job exists exactly
when the request does. The minute sweep of the worker is the backstop.

Reads (:func:`latest`) re-validate the stored record against the contract and never trust
it blindly. Both points fail closed: without a promoted flow the worker records
``unknown`` with risk ``high``.

Logs carry ids and statuses only, never contexts or records (NFR-07).
"""

import json
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from pydantic import JsonValue, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.identity.store import attr, find_memberships
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.queue import PERSON_WAITS_PRIORITY
from vibesoar_contracts.decisions import (
    MAX_CONTEXT_BYTES,
    AssessmentRecord,
    DecisionInput,
    DecisionRef,
    DecisionStatus,
    FallbackReason,
)
from vibesoar_contracts.enums import ErrorCode, TicketType
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.portal import EntitlementKind
from vibesoar_db import models as db
from vibesoar_db.queueing import defer_unless_queued

QUEUE: Final = "decisions"
TASK: Final = "vibesoar.decisions.identity"
SUBJECT_PREFIX: Final = "ticket:"
SIMPLE_NAME: Final = "KNOTS Simple Identity Governance"
VIA: Final = "knots-simple-identity"

LIFECYCLES: Final = {
    TicketType.JOINER: "joiner",
    TicketType.MOVER: "mover",
    TicketType.LEAVER: "leaver",
}

SOD_PENDING_WINDOW: Final = timedelta(minutes=2)
"""How long an approval step of an access request waits for its pending SoD assessment.
After that, or once the assessment fell back, the approver decides with the catalog
check's conflicts (the floor, ``vibesoar_api.portal.records``)."""
SOD_PENDING: Final = "sod_assessment_pending"


class DecisionRequestError(ValueError):
    """A context KNOTS cannot send (not plain JSON, too large, a wrong subject)."""


def subject_of(ticket_id: str) -> str:
    return f"{SUBJECT_PREFIX}{ticket_id}"


def ticket_of(subject: str) -> str | None:
    return subject.removeprefix(SUBJECT_PREFIX) if subject.startswith(SUBJECT_PREFIX) else None


async def defer(session: AsyncSession, point: DecisionPoint) -> None:
    """Queue the capability's task for ``point`` in the caller's transaction. A job that
    already waits for the point is enough (it takes every due request)."""
    await defer_unless_queued(
        session,
        queue=QUEUE,
        task_name=TASK,
        priority=PERSON_WAITS_PRIORITY,
        queueing_lock=f"decisions-{point.value}",
        args={"point": point.value},
    )


async def request(
    session: AsyncSession,
    point: DecisionPoint,
    ticket_id: str,
    context: Mapping[str, JsonValue],
    *,
    now: datetime,
    requested_by: str | None,
) -> uuid.UUID:
    """A pending decision about the work item ``ticket_id`` with ``context`` (built from
    KNOTS data), and its job. Call it inside the capability's transaction."""
    try:
        data = json.dumps(dict(context), allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError):
        msg = "the context is not plain JSON"
        raise DecisionRequestError(msg) from None
    if len(data.encode()) > MAX_CONTEXT_BYTES:
        msg = "the context is too large"
        raise DecisionRequestError(msg)
    decision_id = uuid.uuid4()
    try:
        item = DecisionInput.model_validate(
            {
                "id": str(decision_id),
                "point": point.value,
                "subject": subject_of(ticket_id),
                "context": json.loads(data),
                "requestedAt": now.isoformat(),
            }
        )
    except ValidationError:
        msg = "the subject is not a decision subject"
        raise DecisionRequestError(msg) from None
    stored: dict[str, object] = {"context": item.context}
    existing = await session.scalar(
        select(db.Decision)
        .where(
            db.Decision.point == point,
            db.Decision.subject == item.subject,
            db.Decision.testing.is_(False),
            db.Decision.status == DecisionStatus.PENDING,
        )
        .with_for_update()
    )
    if existing is not None:
        existing.input = stored
        decision_id = existing.id
    else:
        session.add(
            db.Decision(
                id=decision_id,
                point=point,
                subject=item.subject,
                status=DecisionStatus.PENDING,
                requested_at=now,
                requested_by=requested_by,
                input=stored,
                attempts=0,
                testing=False,
            )
        )
    await session.flush()
    await defer(session, point)
    return decision_id


@dataclass(frozen=True)
class Assessment:
    """One decision about a work item as the identity capability shows it."""

    decision_id: uuid.UUID
    ticket_id: str
    point: DecisionPoint
    status: DecisionStatus
    record: AssessmentRecord | None
    decided_by: DecisionRef | None
    fallback_reason: FallbackReason | None
    decided_at: datetime | None

    @property
    def pending(self) -> bool:
        return self.status is DecisionStatus.PENDING

    @property
    def by_flow(self) -> bool:
        return self.status is DecisionStatus.DECIDED and self.decided_by is not None


def assessment_of(row: db.Decision) -> Assessment | None:
    """The row re-validated; ``None`` if it is not about a work item."""
    ticket_id = ticket_of(row.subject)
    if ticket_id is None:
        return None
    record: AssessmentRecord | None = None
    if row.record is not None:
        try:
            record = AssessmentRecord.model_validate(row.record)
        except ValidationError:
            record = None
        if record is not None and record.subject != row.subject:
            record = None
    ref = None
    if row.flow_id is not None and row.flow_version is not None and row.commit_sha is not None:
        ref = DecisionRef(flow_id=row.flow_id, version=row.flow_version, commit_sha=row.commit_sha)
    return Assessment(
        decision_id=row.id,
        ticket_id=ticket_id,
        point=row.point,
        status=row.status,
        record=record,
        decided_by=ref,
        fallback_reason=row.fallback_reason,
        decided_at=row.decided_at,
    )


async def latest(
    session: AsyncSession, point: DecisionPoint, ticket_ids: Sequence[str]
) -> dict[str, Assessment]:
    """The newest decision of ``point`` about each work item (pending or not)."""
    if not ticket_ids:
        return {}
    subjects = sorted({subject_of(t) for t in ticket_ids})
    rows = await session.scalars(
        select(db.Decision)
        .where(
            db.Decision.point == point,
            db.Decision.subject.in_(subjects),
            db.Decision.testing.is_(False),
        )
        .order_by(db.Decision.requested_at.desc(), db.Decision.id.desc())
    )
    found: dict[str, Assessment] = {}
    for row in rows:
        assessment = assessment_of(row)
        if assessment is not None and assessment.ticket_id not in found:
            found[assessment.ticket_id] = assessment
    return found


async def require_sod_assessed(session: AsyncSession, ticket_id: str, now: datetime) -> None:
    """Refuse an approval decision on an access request while its SoD assessment is
    ``pending`` and younger than :data:`SOD_PENDING_WINDOW` (409 ``sod_assessment_pending``):
    the approver would decide before KNOTS Simple Identity Governance has looked. A
    request without an assessment (not from the portal, or from before SM-012), one that
    fell back or failed, or one pending for longer, may be decided."""
    found = (await latest(session, DecisionPoint.IDENTITY_SOD, [ticket_id])).get(ticket_id)
    if found is None or not found.pending:
        return
    row = await session.get(db.Decision, found.decision_id)
    if row is not None and now - row.requested_at < SOD_PENDING_WINDOW:
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "The segregation of duties is still being assessed; try again in a minute",
            {"reason": SOD_PENDING},
        )


async def held_entitlements(
    session: AsyncSession, user_id: str, now: datetime
) -> list[dict[str, JsonValue]]:
    """Every entitlement ``user_id`` holds or awaits: directory groups (memberships in a
    held state) and the portal's application roles.

    The identity service and the portal are imported in the call: the portal imports this
    module (and the identity service) at load."""
    from vibesoar_api.identity.service import HELD
    from vibesoar_api.portal import catalog, records

    found: dict[str, str] = {}
    for record in await find_memberships(session, attr("userId") == user_id):
        if record.data.state in HELD:
            found[record.data.group_id] = EntitlementKind.DIRECTORY_GROUP.value
    for entry in catalog.ENTRIES:
        if entry.kind is not EntitlementKind.APPLICATION_ROLE:
            continue
        if await records.holding(session, entry.id, user_id, now) is not None:
            found[entry.id] = entry.kind.value
    return [{"entitlementId": key, "kind": kind} for key, kind in sorted(found.items())]


def jml_context(
    lifecycle: TicketType,
    held: list[dict[str, JsonValue]],
    *,
    template_id: str | None = None,
    template_groups: Sequence[str] = (),
    from_template_id: str | None = None,
    from_groups: Sequence[str] = (),
) -> dict[str, JsonValue]:
    """The ``identity_jml`` context (``vibesoar_worker.identity.decision_spec``)."""
    context: dict[str, JsonValue] = {"lifecycle": LIFECYCLES[lifecycle], "held": list(held)}
    if lifecycle is TicketType.JOINER:
        context["templateId"] = template_id
        context["templateGroupIds"] = list(template_groups)
    elif lifecycle is TicketType.MOVER:
        context["fromTemplateId"] = from_template_id
        context["fromTemplateGroupIds"] = list(from_groups)
        context["toTemplateId"] = template_id
        context["toTemplateGroupIds"] = list(template_groups)
    return context
