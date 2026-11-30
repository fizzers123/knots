"""CTI reports into advisories (``SEC-ADV``), in one system-scope transaction (AN-033,
ADR 0030 CT5 and CT9).

Each run reads every Silver ``cti_reports`` row of ``taxii-cti`` (``plan.group``: one report
per instance and shared ids, every version) and, per report:

- **not yet an advisory:** its newest version creates one when it is eligible
  (``plan.eligible``) and not revoked. The ticket: ``SEC-ADV-<n>``, state ``open``, priority
  ``medium``, classification at least ``confidential`` (``plan.classification``), the first
  detection team ``soc-l2`` (as seeded advisories are), source ``taxii-cti``, created by
  KNOTS, the title and description of ``plan``. Its criteria go into
  ``advisory_applicability`` (status ``unknown``, nothing checked yet): the analyst's check
  reads them. One ``ticket.created`` event (one activity entry, one audit record) with
  ``via: taxii-cti`` and the source's ids (``cti``: instance, collection, served id, the
  producer's ids, version, producer id). No title, description or criterion values enter
  the outbox: ids and counts only;
- **an advisory already:** its newest version, against the last version KNOTS recorded
  (the creation's or a later note's), adds one system note: ``threat_advisory.cti_revoked``
  when the report became revoked ("a system note, and nothing else"), else
  ``threat_advisory.cti_updated`` with the changed fields (``plan.changed_fields``, names
  only). A version that differs only by ``modified`` adds nothing (``unchanged``). The
  advisory's state, title, description and criteria never change: a closed advisory is
  never reopened, and KNOTS never rewrites what the analyst works with.

**Once per STIX id.** The creation's outbox ``event_id`` is a UUIDv5 of the instance and
the report's key id (``creation_event_id``); a later version's note, of the instance, that
key and the version (``version_event_id``). The outbox's unique ``event_id`` holds each one
once, and ``app_rw`` can neither update nor delete outbox rows (migration 0007), so the
record of what was created cannot be undone by the application. The event is inserted
before its ticket with ``ON CONFLICT DO NOTHING``: a concurrent duplicate inserts nothing
and creates no ticket. Runs also hold the advisory lock ``vibesoar.cti.advisories``, so
they never overlap. A report KNOTS already knows is found by any of its ids (a platform's
rewrite, CT2).
"""

import json
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final

import structlog
from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import CTI_CONNECTOR
from vibesoar_contracts.enums import Capability, Priority, TicketType
from vibesoar_contracts.ids import TICKET_PREFIX
from vibesoar_contracts.notebooks import DatasetInput
from vibesoar_contracts.silver import CtiReportRecord
from vibesoar_contracts.ticket_details import ApplicabilityStatus
from vibesoar_contracts.tickets import SlaTarget
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db import models as db
from vibesoar_worker.cti_advisories import plan
from vibesoar_worker.detection import sla

log = structlog.get_logger("vibesoar.cti")

DATASET: Final = "silver.cti_reports"
ADVISORY: Final = TicketType.THREAT_ADVISORY
GROUP: Final = "soc-l2"
"""The first detection team (ADR 0030 CT5), as the seeded advisories."""
PRIORITY: Final = Priority.MEDIUM
SYSTEM_ACTOR_ID: Final = "vibesoar"
SYSTEM_ACTOR_NAME: Final = "KNOTS"
VIA_LABEL: Final = "CTI (TAXII 2.1)"
CREATED: Final = "ticket.created"
UPDATED: Final = "threat_advisory.cti_updated"
REVOKED: Final = "threat_advisory.cti_revoked"
EVENT_TYPES: Final = (CREATED, UPDATED, REVOKED)
LOCK_KEY: Final = "vibesoar.cti.advisories"
NAMESPACE: Final = uuid.UUID("6f1d3c2a-9b47-5e08-a1c4-3d7e2b9f0a65")
"""Of the outbox event ids this step derives (UUIDv5)."""
NOT_CHECKED: Final = "Criteria from the CTI report; not checked against the inventory yet."
NOT_CHECKED_CVE_ONLY: Final = (
    "Criteria from the CTI report, CVE only: its software is not read, so no product is "
    "checked. Not checked against the inventory yet."
)
REQUEST_PREFIX: Final = "request-"
INCIDENT_PREFIX: Final = "incident-"

CollectionsOf = Callable[[], Mapping[str, frozenset[str]]]
"""The advisory collections per instance id of the configuration in force."""


def creation_event_id(instance_id: str, key_id: str) -> uuid.UUID:
    return uuid.uuid5(NAMESPACE, f"cti-advisory:{instance_id}:{key_id}")


def version_event_id(instance_id: str, key_id: str, version_key: str) -> uuid.UUID:
    return uuid.uuid5(NAMESPACE, f"cti-advisory-version:{instance_id}:{key_id}:{version_key}")


@dataclass
class SyncReport:
    reports: int = 0
    created: int = 0
    updated: int = 0
    revoked: int = 0
    unchanged: int = 0
    not_advisory: int = 0
    revoked_not_created: int = 0
    no_team: int = 0
    conflicts: int = 0
    created_ids: list[str] = field(default_factory=list)


async def load(session: AsyncSession) -> list[plan.Version]:
    """Every Silver CTI report row (system scope), with its version as Silver keys it."""
    from vibesoar_layers.datasets import DatasetReader, PageCursor
    from vibesoar_layers.datasets.reader import MAX_PAGE

    reader = DatasetReader(
        Capability.DETECTION, [DatasetInput(dataset=DATASET, source=CTI_CONNECTOR)]
    )
    found: list[plan.Version] = []
    after: PageCursor | None = None
    while True:
        page = await reader.read_as(
            session, DATASET, CtiReportRecord, source=CTI_CONNECTOR, after=after, limit=MAX_PAGE
        )
        for stored in page.records:
            key = json.loads(stored.key)
            if isinstance(key, list) and key and isinstance(key[-1], str):
                found.append(plan.Version(stored.record, key[-1]))
        if page.next is None:
            return found
        after = page.next


@dataclass(frozen=True)
class Known:
    ticket_id: str
    key_id: str
    version_key: str
    """The last version KNOTS recorded on the advisory."""
    revoked: bool
    """Whether that version was revoked."""


def _cti(payload: Mapping[str, object]) -> Mapping[str, object] | None:
    found = payload.get("cti")
    return found if isinstance(found, dict) else None


async def _known(session: AsyncSession, report: plan.Report) -> Known | None:
    """The advisory of ``report`` and the last version recorded on it, or ``None``.

    When Silver no longer holds any version the advisory was made from, the version it was
    created from stands as the last one recorded."""
    wanted = [creation_event_id(report.instance_id, i) for i in sorted(report.ids)]
    row = (
        await session.execute(
            select(db.OutboxEvent.aggregate_id, db.OutboxEvent.payload)
            .where(db.OutboxEvent.event_id.in_(wanted), db.OutboxEvent.event_type == CREATED)
            .order_by(db.OutboxEvent.id)
            .limit(1)
        )
    ).first()
    if row is None:
        return None
    ticket_id, payload = row
    cti = _cti(payload)
    if (
        cti is None
        or not isinstance(cti.get("keyId"), str)
        or not isinstance(cti.get("version"), str)
    ):
        msg = "the creation event of a CTI advisory names its report"
        raise ValueError(msg)
    key_id, created_key = str(cti["keyId"]), str(cti["version"])
    by_event = {
        version_event_id(report.instance_id, key_id, v.version_key): v for v in report.versions
    }
    noted = await session.scalars(
        select(db.OutboxEvent.event_id).where(db.OutboxEvent.event_id.in_(list(by_event)))
    )
    recorded = [by_event[event_id] for event_id in noted]
    created = report.at(created_key)
    if created is not None:
        recorded.append(created)
    if not recorded:
        return Known(ticket_id, key_id, created_key, revoked=False)
    last = max(recorded, key=lambda v: (v.record.version, v.version_key))
    return Known(ticket_id, key_id, last.version_key, revoked=last.record.revoked)


def _source_ids(version: plan.Version, key_id: str) -> dict[str, JsonValue]:
    record = version.record
    return {
        "instanceId": record.instance_id,
        "collectionId": record.collection_id,
        "stixId": record.stix_id,
        "originalIds": list(record.original_ids),
        "version": version.version_key,
        "keyId": key_id,
        "producerId": record.producer_id,
    }


async def _ensure_actor(session: AsyncSession) -> None:
    await session.execute(
        insert(db.User)
        .values(id=SYSTEM_ACTOR_ID, display_name=SYSTEM_ACTOR_NAME, roles=[], active=False)
        .on_conflict_do_nothing()
    )


async def _policy(session: AsyncSession) -> tuple[str, list[SlaTarget]] | None:
    """The SLA of a new advisory: the loaded ``sla`` version's, else (before it) the first
    valid ``request-`` policy of the priority, then one of no family, never an incident's
    (as ``vibesoar_api.tickets.sla.select_policy`` chooses)."""
    decided, chosen = await sla.loaded_policy(session, ADVISORY, PRIORITY)
    if decided:
        return chosen
    rows = list(
        await session.scalars(
            select(db.SlaPolicy).where(db.SlaPolicy.priority == PRIORITY).order_by(db.SlaPolicy.id)
        )
    )
    ranked = sorted(
        (r for r in rows if not r.id.startswith(INCIDENT_PREFIX)),
        key=lambda r: (not r.id.startswith(REQUEST_PREFIX), r.id),
    )
    for row in ranked:
        targets = sla.parse_targets(row.targets)
        if targets:
            return row.id, targets
    return None


async def create_advisory(
    session: AsyncSession, report: plan.Report, now: datetime, out: SyncReport
) -> None:
    """Create the advisory ticket of ``report``. When a concurrent run created it first,
    nothing of this run is kept: it counts a conflict."""
    newest = report.newest
    record = newest.record
    if await session.get(db.AssignmentGroup, GROUP) is None:
        out.no_team += 1
        return
    await _ensure_actor(session)
    found = plan.criteria(record)
    classification = plan.classification(record)
    workflow = workflow_for(ADVISORY)
    policy = await _policy(session)
    number = await session.scalar(select(db.ticket_number_seq.next_value()))
    ticket_id = f"{TICKET_PREFIX[ADVISORY]}-{number}"
    payload: dict[str, JsonValue] = {
        "ticketId": ticket_id,
        "type": ADVISORY.value,
        "state": workflow.initial_state,
        "priority": PRIORITY.value,
        "classification": classification.value,
        "assignmentGroupId": GROUP,
        "assigneeId": None,
        "parentId": None,
        "slaPolicyId": None if policy is None else policy[0],
        "dueAt": None,
        "serviceIds": [],
        "verb": "created this ticket from the CTI report",
        "object": f"{record.stix_id} of {record.instance_id}",
        "via": CTI_CONNECTOR,
        "viaLabel": VIA_LABEL,
        "cti": _source_ids(newest, report.key_id),
        "criteriaCount": len(found.texts),
        "notParsedCount": found.not_parsed,
        "softwareNotReadCount": found.software_not_read,
    }
    inserted = await session.scalar(
        insert(db.OutboxEvent)
        .values(
            event_id=creation_event_id(report.instance_id, report.key_id),
            event_type=CREATED,
            aggregate_type="ticket",
            aggregate_id=ticket_id,
            actor_id=None,
            payload=payload,
            occurred_at=now,
        )
        .on_conflict_do_nothing(index_elements=["event_id"])
        .returning(db.OutboxEvent.id)
    )
    if inserted is None:
        out.conflicts += 1
        return
    session.add(
        db.Ticket(
            id=ticket_id,
            type=ADVISORY,
            title=plan.title(record),
            description_md=plan.description(record, found),
            state=workflow.initial_state,
            priority=PRIORITY,
            classification=classification,
            cid_fields=[],
            assignment_group_id=GROUP,
            assignee_id=None,
            requester_id=None,
            created_by=SYSTEM_ACTOR_ID,
            parent_id=None,
            sla_policy_id=None if policy is None else policy[0],
            created_at=now,
            source=CTI_CONNECTOR,
        )
    )
    await session.flush()
    if policy is not None:
        for clock in sla.plan(now, policy[1]):
            session.add(
                db.TicketSlaClock(ticket_id=ticket_id, name=clock.name, due_at=clock.due_at)
            )
    if found.texts:
        session.add(
            db.AdvisoryApplicabilityRow(
                ticket_id=ticket_id,
                status=ApplicabilityStatus.UNKNOWN,
                checked_at=now,
                criteria=list(found.texts),
                matched_service_ids=[],
                matched_host_ids=[],
                message=NOT_CHECKED if not found.software_not_read else NOT_CHECKED_CVE_ONLY,
            )
        )
    await session.flush()
    out.created += 1
    out.created_ids.append(ticket_id)


async def _note(
    session: AsyncSession, report: plan.Report, known: Known, now: datetime, out: SyncReport
) -> None:
    newest = report.newest
    if newest.version_key == known.version_key:
        return
    before = report.at(known.version_key)
    older_row_arrived_late = before is not None and newest.record.version < before.record.version
    if older_row_arrived_late:
        return
    fields = (
        sorted(newest.record.model_dump(by_alias=True).keys() - plan.NOT_CONTENT)
        if before is None
        else plan.changed_fields(before.record, newest.record)
    )
    if not fields:
        out.unchanged += 1
        return
    revoked = newest.record.revoked and not known.revoked
    payload: dict[str, JsonValue] = {
        "ticketId": known.ticket_id,
        "via": CTI_CONNECTOR,
        "viaLabel": VIA_LABEL,
        "cti": _source_ids(newest, known.key_id),
        "fields": list[JsonValue](fields),
    }
    if revoked:
        event_type = REVOKED
        payload["verb"] = "noted that the CTI report was revoked by its source"
    else:
        event_type = UPDATED
        payload["verb"] = "noted a new version of the CTI report; changed:"
        payload["object"] = ", ".join(fields)[:500]
    inserted = await session.scalar(
        insert(db.OutboxEvent)
        .values(
            event_id=version_event_id(report.instance_id, known.key_id, newest.version_key),
            event_type=event_type,
            aggregate_type="ticket",
            aggregate_id=known.ticket_id,
            actor_id=None,
            payload=payload,
            occurred_at=now,
        )
        .on_conflict_do_nothing(index_elements=["event_id"])
        .returning(db.OutboxEvent.id)
    )
    if inserted is None:
        out.conflicts += 1
        return
    ticket = await session.scalar(
        select(db.Ticket).where(db.Ticket.id == known.ticket_id).with_for_update()
    )
    if ticket is not None:
        ticket.updated_at = now
    if revoked:
        out.revoked += 1
    else:
        out.updated += 1


async def apply(
    session: AsyncSession,
    versions: Sequence[plan.Version],
    collections: Mapping[str, frozenset[str]],
    now: datetime,
) -> SyncReport:
    """One run over ``versions`` (system scope, one transaction, under the step's lock)."""
    await session.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": LOCK_KEY})
    out = SyncReport()
    for report in plan.group(versions):
        out.reports += 1
        known = await _known(session, report)
        if known is not None:
            await _note(session, report, known, now, out)
        elif not plan.eligible(report.newest.record, collections):
            out.not_advisory += 1
        elif report.newest.record.revoked:
            out.revoked_not_created += 1
        else:
            await create_advisory(session, report, now, out)
    log.info(
        "cti advisories synced",
        reports=out.reports,
        created=out.created,
        updated=out.updated,
        revoked=out.revoked,
        unchanged=out.unchanged,
        not_advisory=out.not_advisory,
        revoked_not_created=out.revoked_not_created,
        no_team=out.no_team,
        conflicts=out.conflicts,
    )
    return out


async def advisory_count(session: AsyncSession) -> int:
    """CTI advisories in the database (for tests and the run's report)."""
    found = await session.scalar(
        select(func.count())
        .select_from(db.Ticket)
        .where(db.Ticket.type == ADVISORY, db.Ticket.source == CTI_CONNECTOR)
    )
    return int(found or 0)
