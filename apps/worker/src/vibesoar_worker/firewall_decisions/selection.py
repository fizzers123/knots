"""Request the recertification selection of every rule (``firewall_recertification``).

KNOTS builds one decision input per imported rule from its own data: the normalised
policy, whether a request ticket is recorded (orphaned), the business owner and whether
that person is still active, the usage (``hits90d``, ``lastHit``) and the next review.
A rule is asked again once its last request is older than :data:`FRESH`, or at once
after a rulebase import (``force``).
"""

from datetime import datetime, timedelta
from typing import Final

from pydantic import JsonValue
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import EntityKind
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.firewall_decisions.projection import RECORD_SEPARATOR
from vibesoar_worker.flows import decisions

POINT: Final = DecisionPoint.FIREWALL_RECERTIFICATION
FRESH: Final = timedelta(hours=24)
MAX_RULES: Final = 2000


def plain(value: object) -> JsonValue:
    """An attribute as plain JSON (anything else becomes ``null``)."""
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, list):
        return [plain(v) for v in value]
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    return None


def context_of(
    entity: db.Entity, provenance: db.Provenance | None, owner_active: bool | None, now: datetime
) -> dict[str, JsonValue]:
    attributes = entity.attributes
    review = provenance.next_review_at if provenance is not None else None
    owner = provenance.business_owner_id if provenance is not None else None
    return {
        "ruleId": entity.id,
        "policy": plain(attributes.get("policy")),
        "orphaned": provenance is None or provenance.request_ticket_id is None,
        "businessOwnerId": owner,
        "ownerActive": owner_active if owner is not None else None,
        "hits90d": plain(attributes.get("hits90d")),
        "lastHitAt": plain(attributes.get("lastHit")),
        "nextReviewAt": review.isoformat() if review is not None else None,
        "assessedAt": now.isoformat(),
    }


async def request_all(session: AsyncSession, now: datetime, *, force: bool) -> int:
    """Request the selection of every rule not asked within the day (unless ``force``). A
    rule id that is no decision subject is skipped, never a reason to stop."""
    last_asked = await session.execute(
        select(db.Decision.subject, func.max(db.Decision.requested_at))
        .where(db.Decision.point == POINT, db.Decision.testing.is_(False))
        .group_by(db.Decision.subject)
    )
    asked = {subject: at for subject, at in last_asked}
    rows = await session.execute(
        select(db.Entity, db.Provenance, db.User.active)
        .outerjoin(db.Provenance, db.Provenance.object_id == db.Entity.id)
        .outerjoin(db.User, db.User.id == db.Provenance.business_owner_id)
        .where(
            db.Entity.kind == EntityKind.FIREWALL_RULE,
            db.Entity.id.not_like(f"%{RECORD_SEPARATOR}%"),
        )
        .order_by(db.Entity.id)
        .limit(MAX_RULES)
    )
    count = 0
    for entity, provenance, active in rows:
        last = asked.get(entity.id)
        if not force and last is not None and last > now - FRESH:
            continue
        try:
            await decisions.request(
                session, POINT, entity.id, context_of(entity, provenance, active, now), now=now
            )
        except decisions.DecisionRequestError:
            continue
        count += 1
    return count


async def request_selections(
    sessions: async_sessionmaker[AsyncSession], now: datetime, *, force: bool = False
) -> int:
    """Request a selection for every rule not asked about within :data:`FRESH`
    (``force``: every rule). Returns how many were requested."""
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        return await request_all(session, now, force=force)
