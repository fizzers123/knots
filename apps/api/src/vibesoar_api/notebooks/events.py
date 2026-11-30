"""The one outbox event of every step (BD-001: one audit record, no activity entry: no
work item is involved), and what the flow kinds' events hold that ``flow_versions`` has
no column for.

Every payload carries ids, versions, hashes, request names, reason codes and the
justification, never a document, a rendered path or a value.

``flow_versions`` (migration 0011) has no ``justification`` and no ``restore_previous``.
For the flow kinds the deploy's justification and the promotion's ``restorePrevious`` are
therefore read back from their own events: the outbox is append-only for ``app_rw``
(migration 0007), and events without a work item are readable only in system scope, so
the read runs in a savepoint whose system scope ends with it (as ``flows.reprocess``).
A missing event counts as no justification and as ``blocked`` (fail closed). Columns
would be better: see the README's contract change.
"""

from collections.abc import Mapping
from typing import Final

from pydantic import JsonValue, TypeAdapter
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.events import emit
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_DEPLOYED_TO_TEST,
    AUDIT_NOTEBOOK_PROMOTED_TO_PROD,
)
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope

_JSON: Final = TypeAdapter(dict[str, JsonValue])
AGGREGATE_VERSION: Final = "notebook_version"
AGGREGATE_NOTEBOOK: Final = "notebook"
AGGREGATE_REPOSITORY: Final = "notebook_repository"
AGGREGATE_SOURCE: Final = "notebook_source"
AGGREGATE_CAPABILITY: Final = "capability"


def version_aggregate(notebook_id: str, version: int) -> str:
    return f"{notebook_id}:{version}"


def emit_step(
    session: AsyncSession,
    actor_id: str | None,
    event_type: str,
    aggregate_type: str,
    aggregate_id: str,
    payload: Mapping[str, JsonValue],
    *,
    justification: str | None = None,
) -> None:
    """One event: one audit record and no activity entry."""
    body: dict[str, JsonValue] = dict(payload)
    if justification is not None:
        body["justification"] = justification
    emit(
        session,
        event_type=event_type,
        aggregate_type=aggregate_type,
        aggregate_id=aggregate_id,
        actor_id=actor_id,
        payload=body,
    )


async def _payloads(
    session: AsyncSession, event_type: str, notebook_id: str
) -> list[tuple[str, dict[str, JsonValue]]]:
    """``(aggregate id, payload)`` of the notebook's events of one type, oldest first. The
    system scope ends with the savepoint's rollback."""
    statement = (
        select(db.OutboxEvent.aggregate_id, db.OutboxEvent.payload)
        .where(
            db.OutboxEvent.event_type == event_type,
            db.OutboxEvent.aggregate_type == AGGREGATE_VERSION,
            db.OutboxEvent.aggregate_id.like(f"{notebook_id}:%"),
        )
        .order_by(db.OutboxEvent.id)
    )
    await session.flush()
    savepoint = await session.begin_nested()
    try:
        await apply_system_scope(session)
        rows = (await session.execute(statement)).all()
    finally:
        await savepoint.rollback()
    return [(str(aggregate), _JSON.validate_python(payload)) for aggregate, payload in rows]


def _number(aggregate_id: str) -> int | None:
    tail = aggregate_id.rsplit(":", 1)[-1]
    return int(tail) if tail.isdigit() else None


async def deploy_justifications(session: AsyncSession, notebook_id: str) -> dict[int, str]:
    """The justification of each version's latest deploy to TEST."""
    found: dict[int, str] = {}
    for aggregate, payload in await _payloads(
        session, AUDIT_NOTEBOOK_DEPLOYED_TO_TEST, notebook_id
    ):
        number, value = _number(aggregate), payload.get("justification")
        if number is not None and isinstance(value, str):
            found[number] = value
    return found


async def promotions(session: AsyncSession, notebook_id: str) -> dict[int, dict[str, JsonValue]]:
    """The payload of each version's latest promotion (its gate and ``restorePrevious``)."""
    found: dict[int, dict[str, JsonValue]] = {}
    for aggregate, payload in await _payloads(
        session, AUDIT_NOTEBOOK_PROMOTED_TO_PROD, notebook_id
    ):
        number = _number(aggregate)
        if number is not None:
            found[number] = payload
    return found


__all__ = [
    "AGGREGATE_CAPABILITY",
    "AGGREGATE_NOTEBOOK",
    "AGGREGATE_REPOSITORY",
    "AGGREGATE_SOURCE",
    "AGGREGATE_VERSION",
    "deploy_justifications",
    "emit_step",
    "promotions",
    "version_aggregate",
]
