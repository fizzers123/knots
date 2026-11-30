"""Store a score on the user entity: ``attributes.ueba`` and ``attributes.uebaHr``.

The worker does not depend on the API package, so this mirrors the graph's merge rules
for the two keys it owns: other attributes stay untouched, the source is added to
``sources`` once, and a change emits one ``entity.upserted`` outbox event whose payload
names the source but never a value (NFR-07). A score that only differs in
``computedAt`` is not written again, so hourly runs do not flood the audit trail.

The user must already be in the graph (identity resolution belongs to the graph); an
unknown user is skipped.
"""

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import EntityKind
from vibesoar_db import models as db
from vibesoar_worker.ueba.models import RESTRICTED_ATTRIBUTE, UEBA_ATTRIBUTE, ScoredUser

_VOLATILE = ("computedAt",)


@dataclass(frozen=True)
class StoreOutcome:
    entity_id: str | None
    """``None``: the user is not in the graph."""
    changed: bool


def _stable(value: object) -> object:
    if isinstance(value, dict):
        return {k: v for k, v in value.items() if k not in _VOLATILE}
    return value


async def resolve_user(session: AsyncSession, user_id: str) -> str | None:
    key = f"{EntityKind.USER.value}:{user_id.lower()}"
    via_alias = await session.scalar(
        select(db.EntityAlias.entity_id).where(db.EntityAlias.alias == key)
    )
    if via_alias is not None:
        return via_alias
    return await session.scalar(
        select(db.Entity.id).where(db.Entity.id == key, db.Entity.kind == EntityKind.USER)
    )


async def store_score(
    session: AsyncSession, scored: ScoredUser, *, actor_id: str | None = None
) -> StoreOutcome:
    """Write one score. Only flushes; the caller owns the transaction."""
    entity_id = await resolve_user(session, scored.user_id)
    if entity_id is None:
        return StoreOutcome(entity_id=None, changed=False)
    row = await session.scalar(
        select(db.Entity)
        .where(db.Entity.id == entity_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None or row.kind is not EntityKind.USER:
        return StoreOutcome(entity_id=None, changed=False)

    public = scored.public.model_dump(mode="json", by_alias=True)
    restricted = scored.restricted.model_dump(mode="json", by_alias=True)
    old = dict(row.attributes)
    if _stable(old.get(UEBA_ATTRIBUTE)) == _stable(public) and _stable(
        old.get(RESTRICTED_ATTRIBUTE)
    ) == _stable(restricted):
        return StoreOutcome(entity_id=entity_id, changed=False)

    source = scored.public.source
    row.attributes = {**old, UEBA_ATTRIBUTE: public, RESTRICTED_ATTRIBUTE: restricted}
    if source not in row.sources:
        row.sources = [*row.sources, source]
    row.updated_at = datetime.now(UTC)
    await session.flush()
    session.add(
        db.OutboxEvent(
            event_type="entity.upserted",
            aggregate_type="entity",
            aggregate_id=entity_id,
            actor_id=actor_id,
            payload={"source": source, "created": False, "aliasesAdded": 0},
        )
    )
    return StoreOutcome(entity_id=entity_id, changed=True)
