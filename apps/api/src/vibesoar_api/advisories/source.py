"""Where a CTI advisory came from (AN-033, ADR 0030 CT5): read only, under the caller's
row level security.

The worker step ``vibesoar_worker.cti_advisories`` creates an advisory from a STIX
``report`` of an advisory collection with one ``ticket.created`` event, and notes each
later version with ``threat_advisory.cti_updated`` or ``threat_advisory.cti_revoked``. Each
of those events carries the source's ids (``cti``: instance, collection, the served id,
the version as Silver keys it, the producer's identity id). The outbox is append-only for
``app_rw`` (migration 0007), so these events are the advisory's durable source record.

:func:`source_of` reads them for an advisory the caller already may read (the outbox is
readable by ticket, migration 0010), takes the newest version KNOTS recorded, and reads the
producer's name from ``silver.cti_reports`` with the caller's clearance: a reader who may
not see that Silver row, or whose clearance is below the record's own classification (the
TLP's, CT4; the row itself carries the dataset's), gets the ids without the name. Only
events KNOTS wrote count (``actor_id`` empty, ``via: taxii-cti``), and only on a ticket
whose ``source`` is ``taxii-cti`` and that KNOTS created. Anything else, or a payload that
does not validate, is no source: ``None``.
"""

from datetime import datetime
from typing import Final

from pydantic import AwareDatetime, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.cti import CTI_CONNECTOR, AdvisorySource, StixId, TaxiiCollectionId
from vibesoar_contracts.enums import Capability, Classification
from vibesoar_contracts.ids import Slug
from vibesoar_contracts.notebooks import DatasetInput
from vibesoar_contracts.silver import CtiReportRecord
from vibesoar_db.models import OutboxEvent, Ticket
from vibesoar_policy.classification import rank

DATASET: Final = "silver.cti_reports"
SYSTEM_ACTOR_ID: Final = "vibesoar"
EVENT_TYPES: Final = (
    "ticket.created",
    "threat_advisory.cti_updated",
    "threat_advisory.cti_revoked",
)


class _SourceIds(ContractModel):
    """The ``cti`` part of the step's event payloads (validated at this boundary)."""

    instance_id: Slug
    collection_id: TaxiiCollectionId
    stix_id: StixId
    original_ids: list[StixId] = Field(default_factory=list, max_length=20)
    version: str = Field(min_length=1, max_length=64)
    key_id: StixId
    producer_id: StixId | None = None


class _Version(ContractModel):
    at: AwareDatetime


def _parse(payload: dict[str, object]) -> tuple[_SourceIds, datetime] | None:
    if payload.get("via") != CTI_CONNECTOR:
        return None
    try:
        ids = _SourceIds.model_validate(payload.get("cti"))
        at = _Version.model_validate({"at": ids.version}).at
    except ValidationError:
        return None
    return ids, at


async def _producer_name(
    session: AsyncSession, ids: _SourceIds, clearance: Classification
) -> str | None:
    """The report's producer, or ``None`` when the row's own TLP classification (CT4) is
    above the caller's clearance."""
    from vibesoar_layers.datasets import DatasetReader, DatasetRefusedError

    reader = DatasetReader(
        Capability.DETECTION, [DatasetInput(dataset=DATASET, source=CTI_CONNECTOR)]
    )
    try:
        stored = await reader.get(
            session,
            DATASET,
            CtiReportRecord,
            {"instanceId": ids.instance_id, "stixId": ids.stix_id, "version": ids.version},
            source=CTI_CONNECTOR,
        )
    except DatasetRefusedError:
        return None
    if stored is None or rank(stored.record.classification) > rank(clearance):
        return None
    return stored.record.producer_name


async def source_of(
    session: AsyncSession, ticket: Ticket, clearance: Classification
) -> AdvisorySource | None:
    """The CTI source of an advisory the caller (cleared for ``clearance``) may read, or
    ``None``. Only the first creation event names the source's ids; a note before the
    creation is no source, and the newest event gives the version."""
    if ticket.source != CTI_CONNECTOR or ticket.created_by != SYSTEM_ACTOR_ID:
        return None
    rows = await session.execute(
        select(OutboxEvent.event_type, OutboxEvent.payload)
        .where(
            OutboxEvent.aggregate_type == "ticket",
            OutboxEvent.aggregate_id == ticket.id,
            OutboxEvent.event_type.in_(EVENT_TYPES),
            OutboxEvent.actor_id.is_(None),
        )
        .order_by(OutboxEvent.id)
    )
    created: _SourceIds | None = None
    newest: tuple[_SourceIds, datetime] | None = None
    for event_type, payload in rows:
        parsed = _parse(payload)
        if parsed is None:
            continue
        if event_type == EVENT_TYPES[0]:
            if created is not None:
                continue
            created = parsed[0]
        elif created is None:
            continue
        if newest is None or parsed[1] >= newest[1]:
            newest = parsed
    if created is None or newest is None:
        return None
    ids, at = newest
    try:
        return AdvisorySource(
            instance_id=created.instance_id,
            collection_id=created.collection_id,
            stix_id=ids.stix_id,
            version=at,
            producer_id=ids.producer_id,
            producer_name=await _producer_name(session, ids, clearance),
        )
    except ValidationError:
        return None


SOFTWARE_NOT_READ: Final = (
    "The CTI report's software is not read yet: no product was checked, only its CVE ids."
)


async def software_not_read(session: AsyncSession, ticket: Ticket) -> bool:
    """Whether the CTI report of the advisory referenced software that the step could not
    turn into criteria (``softwareNotReadCount`` of its creation): its check names no
    product, and the advisory must say so."""
    if ticket.source != CTI_CONNECTOR or ticket.created_by != SYSTEM_ACTOR_ID:
        return False
    payload = await session.scalar(
        select(OutboxEvent.payload)
        .where(
            OutboxEvent.aggregate_type == "ticket",
            OutboxEvent.aggregate_id == ticket.id,
            OutboxEvent.event_type == EVENT_TYPES[0],
            OutboxEvent.actor_id.is_(None),
        )
        .order_by(OutboxEvent.id)
        .limit(1)
    )
    if payload is None or payload.get("via") != CTI_CONNECTOR:
        return False
    count = payload.get("softwareNotReadCount")
    return isinstance(count, int) and not isinstance(count, bool) and count > 0
