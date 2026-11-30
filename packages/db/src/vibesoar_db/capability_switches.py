"""The capability switch every consumer reads (``capability_switches``, ND11, NB-080).

**A switch to Gold proves itself.** The shared ``app_rw`` login can insert rows into
``capability_switches`` and ``gold_equivalence_runs``, and the database's check of a switch
(``capability_switches_check``, migration 0027) only compares values the writer supplies:
a passing run of the same capability and version, ended within 24 hours, requested by
another person. A row alone is therefore no evidence that the API's gate
(``vibesoar_policy.notebooks.capability_switch_allowed``) and its four eyes passed. Every
reader, in the worker and in the API, takes the latest row and reads ``gold`` only when
that row has **its own** ``capability.switched`` event in the outbox: written by the API
in the same transaction, on ``capability:<capability>``, by the row's ``switched_by``,
naming the row (``switchId``), its mode, its Gold version and its equivalence run. The
outbox is the audit writer's input (append-only for ``app_rw``), so even a forged event
lands in the hash-chained trail under the name it claims, as LY-R8's backend activation
does.

A latest ``gold`` row without its event reads as ``legacy`` (fail closed: today's reads)
and is logged by the caller as ``capability.switch_unrecorded``. A ``legacy`` row needs no
event: the way back is safe by design (one person, no run, the runbook's rollback), so a
forged one costs freshness, never a control.

Reads only, in the caller's session; the outbox and ``capability_switches`` are read in
the caller's scope (system scope in the worker and in the firewall gateway, a platform
admin's session in the API)."""

import uuid
from typing import Final

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import AUDIT_CAPABILITY_SWITCHED, CapabilitySwitchMode
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope

AGGREGATE: Final = "capability"
"""The aggregate type of ``capability.switched`` (``vibesoar_api.notebooks.events``)."""

log = structlog.get_logger("vibesoar.db.capability_switches")


def _run_id(value: object) -> uuid.UUID | None:
    if not isinstance(value, str):
        return None
    try:
        return uuid.UUID(value)
    except ValueError:
        return None


async def latest_row(
    session: AsyncSession, capability: Capability
) -> db.CapabilitySwitchRow | None:
    """The capability's latest ``capability_switches`` row as stored, recorded or not."""
    return await session.scalar(
        select(db.CapabilitySwitchRow)
        .where(db.CapabilitySwitchRow.capability == capability)
        .order_by(db.CapabilitySwitchRow.switched_at.desc(), db.CapabilitySwitchRow.id.desc())
        .limit(1)
    )


async def recorded(session: AsyncSession, row: db.CapabilitySwitchRow) -> bool:
    """Whether ``row`` has its own ``capability.switched`` event (see the module).

    The event names no work item, so ``outbox`` shows it in system scope only: the one
    query runs in a savepoint scoped to the system reader and rolled back, so the scope
    ends with it (as the firewall gateway reads Gold, NB-042). It answers a yes or no,
    never a row, also in a person's session (the API's switch, the capability page)."""
    savepoint = await session.begin_nested()
    try:
        await apply_system_scope(session)
        payloads = list(
            await session.scalars(
                select(db.OutboxEvent.payload)
                .where(
                    db.OutboxEvent.event_type == AUDIT_CAPABILITY_SWITCHED,
                    db.OutboxEvent.aggregate_type == AGGREGATE,
                    db.OutboxEvent.aggregate_id == row.capability.value,
                    db.OutboxEvent.actor_id == row.switched_by,
                    db.OutboxEvent.payload["switchId"].astext == str(row.id),
                )
                .limit(2)
            )
        )
    finally:
        await savepoint.rollback()
    return any(
        payload.get("capability") == row.capability.value
        and payload.get("mode") == row.mode.value
        and payload.get("goldVersion") == row.gold_version
        and _run_id(payload.get("equivalenceRunId")) == row.equivalence_run_id
        for payload in payloads
    )


async def verified_switch(
    session: AsyncSession, capability: Capability
) -> db.CapabilitySwitchRow | None:
    """The latest row if it holds: a ``legacy`` row, or a ``gold`` row with its own event.
    ``None`` (``legacy``) without a row or for an unrecorded ``gold`` row."""
    row = await latest_row(session, capability)
    if row is None or row.mode is CapabilitySwitchMode.LEGACY:
        return row
    if await recorded(session, row):
        return row
    log.warning("capability.switch_unrecorded", capability=capability.value, switch_id=str(row.id))
    return None


async def switch_mode(session: AsyncSession, capability: Capability) -> CapabilitySwitchMode:
    """``gold`` only for a latest row that is recorded, else ``legacy``."""
    row = await verified_switch(session, capability)
    return CapabilitySwitchMode.LEGACY if row is None else row.mode


def switched_event(
    row: db.CapabilitySwitchRow, *, justification: str | None = None
) -> db.OutboxEvent:
    """The ``capability.switched`` event of ``row`` as the API writes it
    (``vibesoar_api.notebooks.switch``), for the tests and tools that write a switch
    without the API. ``row.id`` must be set."""
    payload: dict[str, object] = {
        "capability": row.capability.value,
        "mode": row.mode.value,
        "goldVersion": row.gold_version,
        "equivalenceRunId": None if row.equivalence_run_id is None else str(row.equivalence_run_id),
        "switchId": str(row.id),
    }
    if justification is not None:
        payload["justification"] = justification
    return db.OutboxEvent(
        event_type=AUDIT_CAPABILITY_SWITCHED,
        aggregate_type=AGGREGATE,
        aggregate_id=row.capability.value,
        actor_id=row.switched_by,
        payload=payload,
    )


async def add_recorded(session: AsyncSession, row: db.CapabilitySwitchRow) -> None:
    """Add ``row`` and its own event, as one switch through the API does."""
    session.add(row)
    await session.flush()
    session.add(switched_event(row, justification=row.justification))


__all__ = [
    "AGGREGATE",
    "add_recorded",
    "latest_row",
    "recorded",
    "switch_mode",
    "switched_event",
    "verified_switch",
]
