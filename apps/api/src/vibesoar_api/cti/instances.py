"""``getCtiInstances``: the ``taxii-cti`` instances for the connector page (AN-036).

Read only, from the ``connectors`` version in force: each instance's collections with
their direction (``read``, ``publish``), whether its reports become advisories, whether
the instance and its publish writer (``taxii-cti-publish``) are switched on, and whether
an emergency stop of ``taxii-cti`` is in force. The answer holds the fields of
:class:`CtiInstanceStatus` only: never a secret reference, an endpoint URL or a tenant
(NFR-08).

Access: ``connector.read`` on a connector, exactly as the connector read routes
(``platform_admin``, ``soc_lead``, ``auditor``); deny by default for every other role
(NFR-04).

**The last read's counts** (``lastRun``, AN-050): per read collection, the row the worker
writes with each read's ``cti.ingested`` (``cti_reads``, migration 0060): read, accepted,
context, refused per reason code, and for a read that failed part-way its code
(``failed``). ``null`` until a read is recorded, and always for a publish-only collection.
The table is system scope only; it is read in a savepoint scoped to the system reader and
rolled back, after the permission check, as the firewall gateway reads ``scheduled_reads``.
Counts and codes only, never an object's content.

**How an instance names its collections** is read by :func:`collections_of` alone, so a
change of the attribute names (for example AN-038's instances for any API root) touches
that one function.
"""

import re
from collections.abc import Mapping
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.connector_content import rules, store
from vibesoar_api.cti.sighting import CONNECTOR_ID, PUBLISH_CONNECTOR_ID
from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.cti import CtiCollection, CtiDirection, CtiInstanceStatus, CtiRunCounts
from vibesoar_contracts.ids import SLUG_PATTERN
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy.config.connectors.active import active_connectors
from vibesoar_policy.model import Action, ResourceKind

READ_ATTRIBUTE: Final = "readCollections"
PUBLISH_ATTRIBUTE: Final = "publishCollections"
ADVISORY_ATTRIBUTE: Final = "advisoryCollections"
INSTANCE_ATTRIBUTE: Final = "instanceId"
MAX_COLLECTIONS: Final = 50

_COLLECTION: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$")
_SLUG: Final = re.compile(SLUG_PATTERN)


def _ids(raw: str | None) -> tuple[str, ...]:
    """A comma separated attribute, trimmed, unique, well-formed ids only."""
    if raw is None:
        return ()
    found = (part.strip() for part in raw.split(","))
    return tuple(dict.fromkeys(p for p in found if p and _COLLECTION.fullmatch(p)))


def collections_of(attributes: Mapping[str, str]) -> list[CtiCollection]:
    """The collections an instance's attributes name, read collections first, each with
    its directions. An advisory collection counts only when it is also read (CT5)."""
    reads = _ids(attributes.get(READ_ATTRIBUTE))
    publishes = _ids(attributes.get(PUBLISH_ATTRIBUTE))
    advisories = set(_ids(attributes.get(ADVISORY_ATTRIBUTE)))
    ordered = list(dict.fromkeys((*reads, *publishes)))[:MAX_COLLECTIONS]
    found: list[CtiCollection] = []
    for collection_id in ordered:
        directions = [
            *([CtiDirection.READ] if collection_id in reads else []),
            *([CtiDirection.PUBLISH] if collection_id in publishes else []),
        ]
        found.append(
            CtiCollection(
                collection_id=collection_id,
                directions=directions,
                advisories=collection_id in advisories and collection_id in reads,
            )
        )
    return found


def _run_counts(row: db.CtiRead) -> CtiRunCounts | None:
    """A stored read as the page shows it; ``None`` for a row the contract refuses (never
    shown half)."""
    refused = {str(k): v for k, v in row.refused.items() if isinstance(v, int)}
    try:
        return CtiRunCounts(
            finished_at=row.finished_at,
            read=row.read,
            accepted=row.accepted,
            context=row.context,
            refused=refused,
            failed=row.failed,
        )
    except ValueError:
        return None


async def last_reads(session: AsyncSession, instance_id: str) -> dict[str, CtiRunCounts]:
    """The latest recorded read of each collection of ``instance_id``, by collection id,
    read in a system-scope savepoint that is rolled back."""
    savepoint = await session.begin_nested()
    try:
        await apply_system_scope(session)
        rows = await session.scalars(
            select(db.CtiRead).where(db.CtiRead.instance_id == instance_id)
        )
        found = {row.collection_id: _run_counts(row) for row in rows}
    finally:
        await savepoint.rollback()
    return {k: v for k, v in found.items() if v is not None}


def with_last_reads(
    collections: list[CtiCollection], reads: Mapping[str, CtiRunCounts]
) -> list[CtiCollection]:
    """``collections`` with the last read of each read collection."""
    return [
        c.model_copy(update={"last_run": reads.get(c.collection_id)})
        if CtiDirection.READ in c.directions
        else c
        for c in collections
    ]


async def list_instances(session: AsyncSession, principal: Principal) -> list[CtiInstanceStatus]:
    """The instances of the version in force; none without one (no version, no instance,
    or an instance without a well-formed ``instanceId``)."""
    rules.require(principal, Action.CONNECTOR_READ, ResourceKind.CONNECTOR)
    compiled = active_connectors()
    reader = None if compiled is None else compiled.instance(CONNECTOR_ID)
    if compiled is None or reader is None:
        return []
    instance_id = reader.attributes.get(INSTANCE_ATTRIBUTE, "")
    if not _SLUG.fullmatch(instance_id):
        return []
    writer = compiled.instance(PUBLISH_CONNECTOR_ID)
    stopped = await store.open_stop(session, CONNECTOR_ID) is not None
    publishes = bool(_ids(reader.attributes.get(PUBLISH_ATTRIBUTE)))
    return [
        CtiInstanceStatus(
            instance_id=instance_id,
            enabled=reader.enabled and not stopped,
            stopped=stopped,
            publish_writer=(
                publishes
                and writer is not None
                and writer.enabled
                and writer.attributes.get(INSTANCE_ATTRIBUTE) == instance_id
            ),
            collections=with_last_reads(
                collections_of(reader.attributes), await last_reads(session, instance_id)
            ),
        )
    ]
