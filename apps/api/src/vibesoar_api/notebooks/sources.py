"""The emergency stop of a source and its resume (K18, ``vibesoar_policy.notebooks``).

A stop is a ``stop`` row of ``connector_activations`` with the **source** id: the row the
connector routes write too, so one stop stops every request of the source at once, its
intake, requests and Act notebooks as well as its connector definition (``content``), and
every section that needs it shows ``unavailable``. The row names the version it stopped:
the source's connector definition in PROD, else its intake or requests notebook in PROD.
Nothing reads git: a stop works while the content repository is down.

``platform_admin`` or ``soc_lead`` stop at once with a justification; another person
resumes, naming the stop again (the database repeats the rule). One audit record each,
with the justification, no activity entry (BD-001).
"""

import uuid
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import store as connector_store
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.notebooks import events
from vibesoar_api.notebooks.lifecycle import refuse
from vibesoar_api.notebooks.storage import conflict, connector_rows, not_found, storage_id
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.connector_content import (
    CONNECTOR_IN_PROD_STATUSES,
    ConnectorActivationKind,
    ConnectorStopState,
)
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import (
    AUDIT_SOURCE_RESUMED,
    AUDIT_SOURCE_STOPPED,
    REQUESTS_SUFFIX,
    NotebookRefusal,
    SourceResume,
    SourceStop,
    SourceStopStatus,
)
from vibesoar_db import models as db
from vibesoar_policy.notebooks import SourceStopFacts, source_resume_allowed, source_stop_allowed


async def _notebook_rows(
    session: AsyncSession, capability: Capability, source_id: str
) -> list[db.ConnectorVersion]:
    found: list[db.ConnectorVersion] = []
    for stem in (f"bronze-{source_id}", f"bronze-{source_id}{REQUESTS_SUFFIX}"):
        connector_id = storage_id(capability, stem)
        if connector_id is not None:
            found.extend(await connector_rows(session, connector_id, lock=True))
    return found


async def target(
    session: AsyncSession, capability: Capability, source_id: str
) -> db.ConnectorVersion:
    """The version a stop of ``source_id`` names. 404 for a source this capability does
    not hold, 409 ``not_in_prod`` when nothing of it runs in PROD."""
    legacy = await connector_store.prod_row(session, source_id, lock=True)
    notebooks = await _notebook_rows(session, capability, source_id)
    prod = next((r for r in notebooks if r.status in CONNECTOR_IN_PROD_STATUSES), None)
    home = False
    if legacy is not None:
        compiled = connector_store.compiled_unchecked(legacy)
        home = compiled is not None and capability in compiled.capabilities
    if not notebooks and not home:
        raise not_found("Source")
    if legacy is not None and (home or notebooks):
        return legacy
    if prod is None:
        raise conflict("No version of the source runs in PROD", NotebookRefusal.NOT_IN_PROD.value)
    return prod


def _status(
    capability: Capability, source_id: str, stop: db.ConnectorActivation | None
) -> SourceStopStatus:
    return SourceStopStatus(
        source_id=source_id,
        capability=capability,
        stopped=stop is not None,
        stop=None
        if stop is None
        else ConnectorStopState(
            stopped_by=stop.activated_by, stopped_at=stop.activated_at, activation_id=str(stop.id)
        ),
    )


def _aggregate(capability: Capability, source_id: str) -> str:
    return f"{capability.value}/{source_id}"


async def stop(
    session: AsyncSession,
    principal: Principal,
    capability: Capability,
    source_id: str,
    body: SourceStop,
    now: datetime,
) -> SourceStopStatus:
    current = await connector_store.open_stop(session, source_id)
    decision = source_stop_allowed(
        principal,
        SourceStopFacts(
            source_id=source_id,
            stop_activation_id=None if current is None else str(current.id),
            stopped_by=None if current is None else current.activated_by,
        ),
        justification=body.justification,
    )
    if decision.refusal is not None:
        raise refuse(decision.refusal, f"Stop refused: {decision.refusal.value}")
    version = await target(session, capability, source_id)
    await ensure_caller(session, principal)
    activation = db.ConnectorActivation(
        id=uuid.uuid4(),
        connector_id=source_id,
        version_id=version.id,
        kind=ConnectorActivationKind.STOP,
        activated_by=principal.user_id,
        activated_at=now,
        reason=body.justification,
    )
    session.add(activation)
    await session.flush()
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_SOURCE_STOPPED,
        events.AGGREGATE_SOURCE,
        _aggregate(capability, source_id),
        {
            "sourceId": source_id,
            "capability": capability.value,
            "activationId": str(activation.id),
            "stoppedVersion": version.version,
            "stoppedConnectorId": version.connector_id,
            "banner": True,
        },
        justification=body.justification,
    )
    await session.flush()
    return _status(capability, source_id, activation)


async def resume(
    session: AsyncSession,
    principal: Principal,
    capability: Capability,
    source_id: str,
    body: SourceResume,
    now: datetime,
) -> SourceStopStatus:
    """Resume a stopped source. The policy already refuses a source that is not stopped;
    the conflict after it only narrows the type."""
    current = await connector_store.open_stop(session, source_id)
    decision = source_resume_allowed(
        principal,
        SourceStopFacts(
            source_id=source_id,
            stop_activation_id=None if current is None else str(current.id),
            stopped_by=None if current is None else current.activated_by,
        ),
        stop_activation_id=body.stop_activation_id,
        justification=body.justification,
    )
    if decision.refusal is not None:
        raise refuse(decision.refusal, f"Resume refused: {decision.refusal.value}")
    if current is None:
        raise conflict("The source is not stopped", NotebookRefusal.NOT_STOPPED.value)
    version = await target(session, capability, source_id)
    await ensure_caller(session, principal)
    activation = db.ConnectorActivation(
        id=uuid.uuid4(),
        connector_id=source_id,
        version_id=version.id,
        kind=ConnectorActivationKind.RESUME,
        ends_activation_id=current.id,
        activated_by=principal.user_id,
        activated_at=now,
        reason=body.justification,
    )
    session.add(activation)
    await session.flush()
    events.emit_step(
        session,
        principal.user_id,
        AUDIT_SOURCE_RESUMED,
        events.AGGREGATE_SOURCE,
        _aggregate(capability, source_id),
        {
            "sourceId": source_id,
            "capability": capability.value,
            "activationId": str(activation.id),
            "stopActivationId": str(current.id),
            "stoppedBy": current.activated_by,
        },
        justification=body.justification,
    )
    await session.flush()
    return _status(capability, source_id, None)


__all__ = ["resume", "stop", "target"]
