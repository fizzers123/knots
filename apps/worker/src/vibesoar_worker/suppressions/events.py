"""KNOTS' events and notifications of the suppressions sweep (ADR 0025 S4, S5).

Every change is one outbox event, aggregate ``suppression``, actor ``NULL`` (KNOTS), with
``ticketId`` = the ticket the note belongs on (the creating ticket, or the incident that
triggered a review): one audit record and one system note each. Payloads hold ids, counts,
states, dates and reason codes, never a reason text or an entity's name; notifications the
creating ticket's id and their kind only (NFR-07).
"""

from collections.abc import Collection, Mapping
from typing import Final

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Capability, Role
from vibesoar_contracts.suppressions import SuppressionNotificationKind
from vibesoar_db import models as db

AGGREGATE: Final = "suppression"
VIA: Final = "suppressions"
MAX_RECIPIENTS: Final = 50
DETECTION_CAPABILITIES: Final = (Capability.DETECTION, Capability.UEBA)


def write(
    session: AsyncSession,
    event_type: str,
    row: db.Suppression,
    *,
    verb: str,
    obj: str,
    payload: Mapping[str, JsonValue] | None = None,
    ticket_id: str | None = None,
) -> None:
    session.add(
        db.OutboxEvent(
            event_type=event_type,
            aggregate_type=AGGREGATE,
            aggregate_id=row.id,
            actor_id=None,
            payload={
                "ticketId": ticket_id or row.ticket_id,
                "suppressionId": row.id,
                "revision": row.revision,
                "state": row.state.value,
                **(payload or {}),
                "verb": verb,
                "object": obj,
                "via": VIA,
            },
        )
    )


async def people(
    session: AsyncSession, roles: Collection[Role], exclude: Collection[str]
) -> list[str]:
    """Active people with one of ``roles`` in a detection or UEBA team, at most 50."""
    rows = await session.scalars(
        select(db.User.id)
        .join(db.GroupMember, db.GroupMember.user_id == db.User.id)
        .join(db.AssignmentGroup, db.AssignmentGroup.id == db.GroupMember.group_id)
        .where(
            db.User.active,
            db.User.roles.overlap([r.value for r in roles]),
            db.AssignmentGroup.capability.in_(DETECTION_CAPABILITIES),
            db.User.id.not_in(list(exclude) or [""]),
        )
        .distinct()
        .order_by(db.User.id)
        .limit(MAX_RECIPIENTS)
    )
    return [str(r) for r in rows]


def notify(
    session: AsyncSession,
    kind: SuppressionNotificationKind,
    user_ids: Collection[str],
    ticket_id: str,
) -> None:
    for user_id in sorted(set(user_ids)):
        session.add(db.Notification(user_id=user_id, kind=kind.value, ticket_id=ticket_id))


async def notify_review(session: AsyncSession, row: db.Suppression) -> None:
    """``suppression_review`` for the SOC leads, never the creator (Q3)."""
    leads = await people(session, (Role.SOC_LEAD,), {row.created_by})
    notify(session, SuppressionNotificationKind.REVIEW, leads, row.ticket_id)
