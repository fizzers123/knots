"""Sightings back to the CTI platform: preview and request (ADR 0030 CT6, AN-034).

``previewSighting`` builds the exact STIX objects a sighting of one indicator on one
incident would send and answers them with their hash; nothing is stored or sent.
``requestSighting`` builds them again, refuses when the hash differs from the one the
requester confirmed (``preview_changed``), and stores an action run of
``cti.publish_objects`` waiting for one approval (risk ``medium``: one approver of the
``actionRuns.medium`` step who is not the requester, Q7). The approval is decided with
``decideApproval``; the last approval queues the worker's run
(``vibesoar_worker.cti_publish``), which checks everything again before it sends.

The run's idempotency key is ``cti-sighting:<the sighting's UUID>``: a second request of
the same sighting returns the same run, and no client key can take it (it holds ``:``).
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Final
from uuid import UUID, uuid4

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.actions_api import runtime as actions_runtime
from vibesoar_api.actions_api.service import run_contract
from vibesoar_api.authz import action_run_resource, authorize
from vibesoar_api.cti.incident import incident_facts
from vibesoar_api.cti.sighting import (
    ACTION_ID,
    CONNECTOR_ID,
    KEY_PREFIX,
    PUBLISH_CONNECTOR_ID,
    WRAPPER_ID,
    CtiInstance,
    Evidence,
    Refusal,
    build_objects,
    envelope_sha256,
    instance_from_attributes,
    leaks,
    run_key,
    shape_problem,
    sighting_id,
    sighting_tlp,
)
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_api.tickets.service import LoadedTicket, require_readable
from vibesoar_connector_sdk.kinds.cti import PUBLISH_OBJECTS, collection_entity
from vibesoar_contracts.actions import ActionRun
from vibesoar_contracts.cti import (
    TLP_RANK,
    SightingPreview,
    SightingPreviewRequest,
    SightingRefusal,
    SightingRequest,
    Tlp,
    outgoing_marking_refs,
)
from vibesoar_contracts.enums import (
    ActionRunStatus,
    ApprovalSubjectType,
    ErrorCode,
    TicketType,
)
from vibesoar_db.models import ActionRun as RunRow
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import OutboxEvent
from vibesoar_policy import Action
from vibesoar_policy.config.connectors.active import active_connectors
from vibesoar_policy.config.detection.active import active_detection
from vibesoar_policy.config.detection.compiled import NO_CTI
from vibesoar_policy.four_eyes import requirement_for_action

PUBLISH_SPEC: Final = PUBLISH_OBJECTS.spec(WRAPPER_ID)
"""``cti.publish_objects`` at its floor (risk ``medium``, blast radius one collection), as
the worker's publish step ``cti-sightings`` offers it."""
NOT_AN_INCIDENT: Final = "not_an_incident"
VIA: Final = "vibesoar"
TITLE: Final = "Report a sighting to the CTI platform"
"""The activity note's object: what the run does, never a value."""
MIN_DISCLOSURE_APPROVALS: Final = 1
"""The fewest approvals of a disclosure: it always has four eyes, whatever its risk."""

actions_runtime.add_module_actions(KEY_PREFIX, [PUBLISH_SPEC])


def _conflict(reason: str, message: str) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason})


def _unavailable() -> ApiError:
    return ApiError(
        503,
        ErrorCode.CONNECTOR_UNAVAILABLE,
        "The CTI platform is not available",
        {"reason": SightingRefusal.CTI_UNAVAILABLE.value},
    )


def configured_instance() -> CtiInstance | None:
    """The ``taxii-cti`` instance and its writer ``taxii-cti-publish`` of the
    ``connectors`` version in force, when they name exactly one publish collection and the
    bank's identity; otherwise ``None``. Either one switched off is ``enabled: False``."""
    compiled = active_connectors()
    reader = None if compiled is None else compiled.instance(CONNECTOR_ID)
    writer = None if compiled is None else compiled.instance(PUBLISH_CONNECTOR_ID)
    if reader is None or writer is None:
        return None
    return instance_from_attributes(
        reader.attributes, writer.attributes, enabled=reader.enabled and writer.enabled
    )


def outgoing_tlp() -> Tlp:
    """``tlp.outgoing`` of ``cti.yaml`` in the ``detection`` version in force (AMBER
    without one)."""
    loaded = active_detection()
    return (loaded.cti_settings if loaded is not None else NO_CTI).outgoing_tlp


@dataclass(frozen=True)
class Prepared:
    ticket: LoadedTicket
    instance: CtiInstance
    indicator_id: str
    sighting_id: str
    tlp: Tlp
    evidence: Evidence
    objects: list[dict[str, JsonValue]]
    sha256: str

    def params(self) -> dict[str, JsonValue]:
        objects: list[JsonValue] = list(self.objects)
        return {"collectionId": self.instance.publish_collection, "objects": objects}

    def preview(self) -> SightingPreview:
        return SightingPreview(
            ticket_id=self.ticket.model.id,
            instance_id=self.instance.instance_id,
            collection_id=self.instance.publish_collection,
            indicator_id=self.indicator_id,
            sighting_id=self.sighting_id,
            tlp=self.tlp,
            marking_refs=list(outgoing_marking_refs(self.tlp)),
            count=self.evidence.count,
            first_seen=self.evidence.first_seen,
            last_seen=self.evidence.last_seen,
            envelope={"objects": list(self.objects)},
            envelope_sha256=self.sha256,
        )


def _draft(ticket: LoadedTicket, principal: Principal, params: dict[str, JsonValue]) -> ActionRun:
    return ActionRun(
        id=str(uuid4()),
        action_id=ACTION_ID,
        ticket_id=ticket.model.id,
        params=params,
        dry_run=False,
        targets=[],
        status=ActionRunStatus.WAITING_FOR_APPROVAL,
        requested_by=principal.user_id,
        idempotency_key=f"{KEY_PREFIX}draft",
        created_at=ticket.model.created_at,
    )


async def prepare(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    instance_id: str,
    indicator_id: str,
    now: datetime,
) -> Prepared:
    """Everything a preview or a request needs, or the refusal (deny by default). Only who
    may request the run may see what it would send."""
    ticket = await require_readable(session, principal, ticket_id, now, unmasked=True)
    if ticket.model.type is not TicketType.INCIDENT:
        raise _conflict(NOT_AN_INCIDENT, "Sightings are reported from incidents only")
    instance = configured_instance()
    if instance is None or instance.instance_id != instance_id:
        raise _conflict(
            SightingRefusal.NO_PUBLISH_COLLECTION.value,
            "This CTI instance has no collection to publish sightings to",
        )
    authorize(
        principal,
        Action.ACTION_RUN_REQUEST,
        action_run_resource(_draft(ticket, principal, {}), PUBLISH_SPEC.definition(), ticket.model),
    )
    if not instance.enabled:
        raise _unavailable()
    facts = await incident_facts(
        session, ticket.model.id, title=ticket.row.title, description_md=ticket.row.description_md
    )
    entries = facts.indicator(instance.instance_id, indicator_id)
    if not entries:
        if facts.from_other_instance(instance.instance_id, indicator_id):
            raise _conflict(
                SightingRefusal.INDICATOR_NOT_FROM_INSTANCE.value,
                "The indicator was not received from this CTI instance",
            )
        raise _conflict(
            SightingRefusal.INDICATOR_NOT_ON_INCIDENT.value,
            "No entity of this incident matches the indicator",
        )
    active = [e for e in entries if e.active_at(now)]
    if not active:
        raise _conflict(
            SightingRefusal.INDICATOR_NOT_ACTIVE.value, "The indicator is revoked or expired"
        )
    levels = [e.tlp for e in entries if e.tlp is not None]
    strictest = max(levels, key=TLP_RANK.__getitem__) if levels else None
    tlp = sighting_tlp(outgoing_tlp(), strictest)
    if tlp is None:
        raise _conflict(
            SightingRefusal.TLP_NEVER_LEAVES.value, "This indicator's TLP never leaves the bank"
        )
    evidence = facts.evidence([e.entity_id for e in active])
    objects = build_objects(
        instance,
        ticket_id=ticket.model.id,
        ticket_created=ticket.model.created_at,
        indicator_id=indicator_id,
        tlp=tlp,
        evidence=evidence,
    )
    problem = shape_problem(objects, instance)
    if problem is not None:
        raise _conflict(problem, "The sighting cannot be built")
    if leaks(objects, facts.internal()):
        raise _conflict(
            Refusal.LEAKS, "The sighting would carry a value of an internal entity of the incident"
        )
    return Prepared(
        ticket=ticket,
        instance=instance,
        indicator_id=indicator_id,
        sighting_id=sighting_id(instance.instance_id, ticket.model.id, indicator_id),
        tlp=tlp,
        evidence=evidence,
        objects=objects,
        sha256=envelope_sha256(objects),
    )


async def preview(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    body: SightingPreviewRequest,
    now: datetime,
) -> SightingPreview:
    prepared = await prepare(
        session, principal, ticket_id, body.instance_id, body.indicator_id, now
    )
    return prepared.preview()


def _emit(session: AsyncSession, row: RunRow, actor_id: str, approvals: int, sighting: str) -> None:
    """One ``action_run.requested`` event: one activity note and one audit record. Ids
    and counts only, never the objects."""
    payload: dict[str, JsonValue] = {
        "ticketId": row.ticket_id,
        "actionId": row.action_id,
        "status": row.status.value,
        "dryRun": False,
        "targets": list(row.targets),
        "verb": "requested approval for",
        "object": TITLE,
        "via": VIA,
        "viaLabel": "KNOTS",
        "approvalsNeeded": approvals,
        "approvalReasons": [f"risk class {PUBLISH_SPEC.risk_class.value}"],
        "sightingId": sighting,
    }
    session.add(
        OutboxEvent(
            event_type="action_run.requested",
            aggregate_type="action_run",
            aggregate_id=str(row.id),
            actor_id=actor_id,
            payload=dict(payload),
        )
    )


async def request(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    body: SightingRequest,
    now: datetime,
) -> ActionRun:
    """Store the run of the confirmed preview, waiting for its approval. A disclosure
    always has four eyes. The same sighting requested again is the same run: nothing new
    is stored."""
    prepared = await prepare(
        session, principal, ticket_id, body.instance_id, body.indicator_id, now
    )
    if body.envelope_sha256 != prepared.sha256:
        raise _conflict(
            SightingRefusal.PREVIEW_CHANGED.value,
            "The sighting changed since the preview; preview it again",
        )
    ticket = prepared.ticket
    params = prepared.params()
    targets = [collection_entity(prepared.instance.publish_collection)]
    requirement = requirement_for_action(
        PUBLISH_SPEC.risk_class,
        len(targets),
        PUBLISH_SPEC.blast_radius_limit,
        destructive=PUBLISH_SPEC.supports_dry_run,
    )
    approvals = max(requirement.approvals_needed, MIN_DISCLOSURE_APPROVALS)
    key = run_key(prepared.sighting_id)
    draft = _draft(ticket, principal, params).model_copy(
        update={"targets": targets, "idempotency_key": key, "created_at": now}
    )
    authorize(
        principal,
        Action.ACTION_RUN_REQUEST,
        action_run_resource(draft, PUBLISH_SPEC.definition(), ticket.model),
    )
    await ensure_caller(session, principal)
    row = await session.scalar(
        insert(RunRow)
        .values(
            id=UUID(draft.id),
            action_id=ACTION_ID,
            ticket_id=ticket.model.id,
            params=params,
            dry_run=False,
            targets=targets,
            status=ActionRunStatus.WAITING_FOR_APPROVAL,
            requested_by=principal.user_id,
            idempotency_key=key,
            created_at=now,
        )
        .on_conflict_do_nothing(index_elements=["idempotency_key"])
        .returning(RunRow)
    )
    if row is None:
        existing = await session.scalar(select(RunRow).where(RunRow.idempotency_key == key))
        if existing is None or existing.ticket_id != ticket.model.id or existing.params != params:
            raise _conflict(
                "idempotency_key_reused",
                "This sighting was already requested with other evidence",
            )
        return run_contract(existing)
    for step in range(1, approvals + 1):
        session.add(
            ApprovalRow(
                subject_type=ApprovalSubjectType.ACTION_RUN,
                subject_id=str(row.id),
                step=step,
                requested_by=principal.user_id,
                approver_group_id=ticket.model.assignment_group_id,
            )
        )
    _emit(session, row, principal.user_id, approvals, prepared.sighting_id)
    await session.flush()
    return run_contract(row)


__all__ = [
    "PUBLISH_SPEC",
    "Prepared",
    "configured_instance",
    "outgoing_tlp",
    "prepare",
    "preview",
    "request",
]
