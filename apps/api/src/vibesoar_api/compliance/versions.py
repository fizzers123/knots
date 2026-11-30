"""The ``compliance`` version each reporting obligation started under (FT-050).

An obligation starts when its work item is created: its clocks run from discovery from
then on, decided or not. The version in force at that moment is the last row of
``config_activations`` (append-only) of the domain at or before the work item's
``createdAt``; a work item created before the domain's first activation started under
what the data directory decided, which version 1 is byte for byte (the baseline, or the
installation's own values it adopted), so it counts as version 1.

``vibesoar_compliance.config.in_flight`` then gives each deadline the earlier of the two
versions' due times. While no version is loaded in this process (the data directory
still decides) there is nothing to look up.

The stored value of an earlier version is checked against its ``compiled_sha256`` before
it is used (CF-T7), and kept per version in this process (the content columns are
insert-only). A value that does not verify is a 409 ``hash_mismatch``, never ignored.
"""

import uuid
from collections.abc import Sequence
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config import store
from vibesoar_api.config.views import compiled_text
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_compliance import Catalog
from vibesoar_compliance.config.active import active_compliance
from vibesoar_compliance.config.compiled import CompiledCompliance, CompiledComplianceSnapshot
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_db import models as db

_VERIFIED: dict[tuple[uuid.UUID, str], CompiledCompliance] = {}
_MAX_CACHED = 64


async def _compiled(session: AsyncSession, version_id: uuid.UUID) -> CompiledCompliance:
    row = await session.get(db.ConfigVersion, version_id)
    if row is None or row.compiled_sha256 is None:
        raise store.conflict("The version in force has no compiled value", "not_compiled")
    key = (row.id, row.compiled_sha256)
    found = _VERIFIED.get(key)
    if found is not None:
        return found
    text = compiled_text(row)
    if text is None or not store.compiled_ok(row):
        raise store.conflict(
            "The compiled value of the version cannot be verified", "hash_mismatch"
        )
    try:
        compiled = CompiledCompliance.from_snapshot(
            CompiledComplianceSnapshot.model_validate_json(text)
        )
    except ValueError:
        raise store.conflict(
            "The compiled value of the version cannot be read", "not_compiled"
        ) from None
    if len(_VERIFIED) >= _MAX_CACHED:
        _VERIFIED.clear()
    _VERIFIED[key] = compiled
    return compiled


def _in_force(activations: Sequence[tuple[datetime, uuid.UUID]], at: datetime) -> uuid.UUID:
    """The version activated last at or before ``at``; the first one before any."""
    found = activations[0][1]
    for activated_at, version_id in activations:
        if activated_at > at:
            break
        found = version_id
    return found


async def started_catalogs(
    session: AsyncSession, tickets: Sequence[LoadedTicket]
) -> dict[str, Catalog]:
    """Per work item, the catalog of the version its obligations started under. Empty
    while no ``compliance`` version is loaded: the data directory decides alone."""
    if active_compliance() is None or not tickets:
        return {}
    rows = await session.execute(
        select(db.ConfigActivation.activated_at, db.ConfigActivation.version_id)
        .where(db.ConfigActivation.domain == ConfigDomainId.COMPLIANCE)
        .order_by(db.ConfigActivation.activated_at, db.ConfigActivation.id)
    )
    activations = [(at, version_id) for at, version_id in rows]
    if not activations:
        return {}
    found: dict[str, Catalog] = {}
    for ticket in tickets:
        version_id = _in_force(activations, ticket.model.created_at)
        found[ticket.model.id] = (await _compiled(session, version_id)).catalog()
    return found
