"""One outbox event per step of a suppression, and the in-app notifications (ADR 0025 S5).

Every event is aggregate ``suppression`` with ``ticketId`` = the creating ticket, so the
activity consumer writes one system note there and the audit writer one record. Payloads
hold ids, counts, states, dates, the width and reason codes, never the reason text or an
entity's name. Notifications carry the creating ticket's id and the kind only (NFR-07).
"""

from collections.abc import Collection, Mapping
from typing import Final

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.events import emit
from vibesoar_contracts.enums import Capability, Role
from vibesoar_contracts.suppressions import SuppressionApprovalStep, SuppressionNotificationKind
from vibesoar_db import models as db

AGGREGATE: Final = "suppression"
VIA: Final = "suppressions"
MAX_RECIPIENTS: Final = 50
DETECTION_CAPABILITIES: Final = (Capability.DETECTION, Capability.UEBA)
STEP_ROLES: Final = {
    SuppressionApprovalStep.PEER: (Role.ANALYST_L2, Role.SOC_LEAD),
    SuppressionApprovalStep.SOC_LEAD: (Role.SOC_LEAD,),
}


def write(
    session: AsyncSession,
    event_type: str,
    row: db.Suppression,
    actor_id: str | None,
    *,
    verb: str,
    obj: str,
    payload: Mapping[str, JsonValue] | None = None,
    revision: int | None = None,
) -> None:
    """The one event of a step: one audit record and one note on the creating ticket."""
    body: dict[str, JsonValue] = {
        "ticketId": row.ticket_id,
        "suppressionId": row.id,
        "revision": revision if revision is not None else row.revision,
        "state": row.state.value,
        **(payload or {}),
        "verb": verb,
        "object": obj,
        "via": VIA,
    }
    emit(
        session,
        event_type=event_type,
        aggregate_type=AGGREGATE,
        aggregate_id=row.id,
        actor_id=actor_id,
        payload=body,
    )


async def detection_people(
    session: AsyncSession, roles: Collection[Role], exclude: Collection[str]
) -> list[str]:
    """Active people with one of ``roles`` in a team of capability ``detection`` or
    ``ueba``, without ``exclude`` (the creator, earlier approvers), at most 50."""
    wanted = [r.value for r in roles]
    rows = await session.scalars(
        select(db.User.id)
        .join(db.GroupMember, db.GroupMember.user_id == db.User.id)
        .join(db.AssignmentGroup, db.AssignmentGroup.id == db.GroupMember.group_id)
        .where(
            db.User.active,
            db.User.roles.overlap(wanted),
            db.AssignmentGroup.capability.in_(DETECTION_CAPABILITIES),
            db.User.id.not_in(list(exclude) or [""]),
        )
        .distinct()
        .order_by(db.User.id)
        .limit(MAX_RECIPIENTS)
    )
    return [str(r) for r in rows]


async def notify(
    session: AsyncSession,
    kind: SuppressionNotificationKind,
    user_ids: Collection[str],
    ticket_id: str,
    actor_id: str | None,
) -> None:
    for user_id in sorted(set(user_ids)):
        session.add(
            db.Notification(
                user_id=user_id, kind=kind.value, ticket_id=ticket_id, actor_id=actor_id
            )
        )


async def notify_approvers(
    session: AsyncSession,
    row: db.Suppression,
    step: SuppressionApprovalStep,
    exclude: Collection[str],
    actor_id: str | None,
) -> None:
    """``suppression_approval`` for whoever may fill ``step`` next."""
    people = await detection_people(session, STEP_ROLES[step], exclude)
    await notify(session, SuppressionNotificationKind.APPROVAL, people, row.ticket_id, actor_id)


async def notify_review(session: AsyncSession, row: db.Suppression, actor_id: str | None) -> None:
    """``suppression_review`` for the SOC leads (never the creator: they do not review)."""
    people = await detection_people(session, (Role.SOC_LEAD,), {row.created_by})
    await notify(session, SuppressionNotificationKind.REVIEW, people, row.ticket_id, actor_id)
