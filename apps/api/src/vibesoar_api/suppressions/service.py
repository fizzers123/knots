"""The suppression records: create and expire (FT-030 steps 2a and 2b, ADR 0025 S2, S3, S5).

:func:`create` is ``createSuppression``; :func:`expire_due` is the API's copy of the
worker sweep's expiry (``vibesoar_worker.suppressions``), kept for the tests of step 2a.
Each writes **exactly one outbox event**, aggregate ``suppression`` with ``ticketId`` =
the creating ticket, so each makes one audit record and one system note on the creating
ticket (the activity consumer's keys ``verb`` and ``object``). Payloads hold ids, counts, states,
dates, the width and the scope's
SHA-256, never the reason text or an entity's name (ADR 0025 S5).

- :func:`create` (``suppression.requested``): the caller's request, checked against every
  guardrail of ``vibesoar_policy.suppressions.check_request`` with the guardrails in force
  (the loaded ``detection`` version; without one, ``guardrails_unavailable``). A refusal is
  422 ``validation_failed`` with every reason code. The record starts ``requested`` and
  hides nothing until its approvals (Q2). Since step 2b the request also stores the 30-day
  preview and its hash (what the approvers see and bind to), the approval steps the
  guardrails in force require, and the roles the creator requested it in; the people who
  may fill the peer step get ``suppression_approval``. The creating ticket must be readable
  and updatable by the caller (``ticket.update``), an incident, threat hunt or problem of a
  ``detection`` or ``ueba`` team, never ``cid`` (SG6, SG12).
- :func:`expire_due` (``suppression.expired``): every active or suspended suppression whose
  ``expiresAt`` has passed becomes ``expired``, KNOTS as the actor, with the number of
  signals it hid. Matching already ends at ``expiresAt`` exactly (it compares the clock);
  this records it. Runs in system scope (the sweep of step 2b calls it every minute).
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from pydantic import JsonValue
from sqlalchemy import func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config_runtime.core.context import current_snapshot
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.suppressions import events, preview
from vibesoar_api.suppressions.records import scope_json, scope_sha256, to_contract
from vibesoar_api.suppressions.settings import SuppressionApiSettings
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.enums import (
    Capability,
    Classification,
    EntityKind,
    ErrorCode,
    TicketType,
)
from vibesoar_contracts.inventory import HOST_SERVICE_INSTANCE_ATTRIBUTE, ServiceCriticality
from vibesoar_contracts.suppressions import (
    Suppression,
    SuppressionApprovalStep,
    SuppressionCreate,
    SuppressionMatchOutcome,
    SuppressionOutcome,
    SuppressionPreview,
    SuppressionPreviewRequest,
    SuppressionRefusalReason,
    SuppressionScope,
    SuppressionState,
)
from vibesoar_contracts.workflows import is_closed_state
from vibesoar_db import models as db
from vibesoar_db.models import suppression_number_seq
from vibesoar_policy import Action, can
from vibesoar_policy.config.detection.active import guardrails_in_force
from vibesoar_policy.config.detection.compiled import SuppressionGuardrails
from vibesoar_policy.suppressions import (
    CreatingTicket,
    Requester,
    RequestFacts,
    approval_steps,
    check_request,
    scope_refusals,
)

AGGREGATE: Final = "suppression"
REQUESTED: Final = "suppression.requested"
EXPIRED: Final = "suppression.expired"
ENDING_STATES: Final = (SuppressionState.ACTIVE, SuppressionState.SUSPENDED)


@dataclass(frozen=True)
class GuardrailsInForce:
    """The guardrails a request is decided with, and their version (``detection:<n>``)."""

    guardrails: SuppressionGuardrails | None
    version: int | None

    @property
    def label(self) -> str | None:
        return None if self.version is None else f"detection:{self.version}"


def in_force() -> GuardrailsInForce:
    """The loaded ``detection`` version of this request (the configuration runtime's
    snapshot); none loaded: no guardrails, nothing can be created (fail visible, S1)."""
    snapshot = current_snapshot()
    version = None
    if snapshot is not None:
        version = next(
            (o.version for o in snapshot.others if o.domain is ConfigDomainId.DETECTION), None
        )
    guardrails = guardrails_in_force()
    return GuardrailsInForce(guardrails, version if guardrails is not None else None)


def refused(reasons: Sequence[SuppressionRefusalReason]) -> ApiError:
    """422 with every reason code, never a value of the request."""
    codes: list[JsonValue] = [r.value for r in reasons]
    return ApiError(
        422,
        ErrorCode.VALIDATION_FAILED,
        "The suppression is outside the guardrails",
        {"reason": reasons[0].value, "reasons": codes},
    )


async def _capability(session: AsyncSession, group_id: str | None) -> Capability | None:
    if group_id is None:
        return None
    found = await session.scalar(
        select(db.AssignmentGroup.capability).where(db.AssignmentGroup.id == group_id)
    )
    return None if found is None else Capability(found)


IP_PREFIX = "ip:"
HOST_IP_ATTRIBUTE = "ipAddress"
"""The inventory's address of a host (``attributes.ipAddress``, the CMDB sync)."""
SUPPRESSION_CLASSIFICATION = Classification.CONFIDENTIAL
"""Never ``cid`` (SG6) and at least confidential (S2): what a suppression hides is detection
data."""


async def tier0_hosts(session: AsyncSession, entity_ids: Sequence[str]) -> frozenset[str]:
    """The scope's hosts that belong to a tier-0 service (SG7), from the synced inventory:
    a ``device:`` entity, and an ``ip:`` entity that is the address of such a device
    (FT-090, FT-R2: a scope naming a domain controller by its address is the controller)."""
    devices = [e for e in entity_ids if e.startswith("device:")]
    addresses = {e.removeprefix(IP_PREFIX): e for e in entity_ids if e.startswith(IP_PREFIX)}
    if not devices and not addresses:
        return frozenset()
    instance = db.Entity.attributes[HOST_SERVICE_INSTANCE_ATTRIBUTE].astext
    address = db.Entity.attributes[HOST_IP_ATTRIBUTE].astext
    rows = await session.execute(
        select(db.Entity.id, address)
        .join(db.ServiceInstance, db.ServiceInstance.id == instance)
        .join(db.Service, db.Service.id == db.ServiceInstance.service_id)
        .where(
            or_(db.Entity.id.in_(devices), address.in_(sorted(addresses))),
            db.Entity.kind == EntityKind.DEVICE,
            db.Service.criticality == ServiceCriticality.TIER0,
        )
    )
    found: set[str] = set()
    for entity_id, ip in rows:
        if str(entity_id) in devices:
            found.add(str(entity_id))
        if ip is not None and str(ip) in addresses:
            found.add(addresses[str(ip)])
    return frozenset(found)


async def service_tier(session: AsyncSession, service_id: str | None) -> ServiceCriticality | None:
    if service_id is None:
        return None
    found = await session.scalar(select(db.Service.criticality).where(db.Service.id == service_id))
    return None if found is None else ServiceCriticality(found)


async def counts(session: AsyncSession, source_id: str) -> tuple[int, int]:
    """Open suppressions in all and of one source, across every ticket: the limits are
    global, so they are counted by ``suppression_counts`` (``SECURITY DEFINER``), not under
    the caller's row level security."""
    row = (
        await session.execute(
            text("SELECT total, for_source FROM suppression_counts(:source)"),
            {"source": source_id},
        )
    ).one()
    return int(row[0]), int(row[1])


def _days(start: datetime, end: datetime) -> int:
    return max(1, -(-(end - start) // timedelta(days=1)))


async def creating_ticket(
    session: AsyncSession, principal: Principal, ticket: tickets.LoadedTicket
) -> CreatingTicket:
    row = ticket.row
    return CreatingTicket(
        id=row.id,
        type=TicketType(row.type),
        capability=await _capability(session, row.assignment_group_id),
        classification=Classification(row.classification),
        may_update=bool(can(principal, Action.TICKET_UPDATE, ticket.resource))
        and bool(can(principal, Action.SUPPRESSION_CREATE, ticket.resource)),
        closed=is_closed_state(row.type, row.state),
    )


PROSPECTIVE_TICKET_ID: Final = "new"
"""The id the preview gives the problem ticket the dialog would create (never stored)."""


async def prospective_ticket(session: AsyncSession, principal: Principal) -> CreatingTicket:
    """The new problem ticket "Suppress similar" creates in the caller's team: open, of a
    detection or UEBA team when the caller has one, and the caller works on it."""
    capability: Capability | None = None
    if principal.group_ids:
        found = await session.scalars(
            select(db.AssignmentGroup.capability).where(
                db.AssignmentGroup.id.in_(sorted(principal.group_ids)),
                db.AssignmentGroup.capability.in_((Capability.DETECTION, Capability.UEBA)),
            )
        )
        first = found.first()
        capability = None if first is None else Capability(first)
    return CreatingTicket(
        id=PROSPECTIVE_TICKET_ID,
        type=TicketType.PROBLEM,
        capability=capability,
        classification=Classification.INTERNAL,
        may_update=True,
        closed=False,
    )


async def request_facts(
    session: AsyncSession,
    requester: Requester,
    ticket: CreatingTicket,
    scope: SuppressionScope,
    outcome: SuppressionOutcome,
    expires_at: datetime,
    *,
    starts_at: datetime | None = None,
    counted_self: bool = False,
) -> RequestFacts:
    """The facts every guardrail of a request (or of its approval) reads. ``counted_self``:
    the suppression exists already (an approval, a renewal), so it is not counted twice
    against ``maxActive`` and ``maxActivePerSource``."""
    total, for_source = await counts(session, scope.source_id)
    if counted_self:
        total, for_source = max(0, total - 1), max(0, for_source - 1)
    return RequestFacts(
        requester=requester,
        ticket=ticket,
        scope=scope,
        outcome=outcome,
        expires_at=expires_at,
        tier0_entities=await tier0_hosts(session, scope.entities),
        service_tier=await service_tier(session, scope.service_id),
        active_total=total,
        active_for_source=for_source,
        starts_at=starts_at,
    )


def steps_for(
    facts: RequestFacts,
    guardrails: SuppressionGuardrails,
    preview_result: SuppressionPreview,
    now: datetime,
) -> tuple[SuppressionApprovalStep, ...]:
    start = facts.starts_at or now
    days = (facts.expires_at - start) if facts.expires_at is not None else timedelta(0)
    return approval_steps(
        facts.scope,
        days,
        guardrails,
        service_tier=facts.service_tier,
        preview_per_day=preview_result.max_per_day,
    )


def extent_of(scope: SuppressionScope) -> str:
    count = len(scope.entities)
    if count:
        return f"{count} {'entity' if count == 1 else 'entities'}"
    return "one service" if scope.service_id else "every entity"


async def preview_checks(
    session: AsyncSession,
    principal: Principal,
    body: SuppressionPreviewRequest,
    now: datetime,
    force: GuardrailsInForce,
    seen: SuppressionPreview,
) -> tuple[list[SuppressionApprovalStep], list[SuppressionRefusalReason]]:
    """What the dialog shows next to the counts: the steps a request would need and every
    refusal it would get now. Without an expiry, only the scope's own refusals (SG1, SG2,
    SG11). With an expiry but no creating ticket (step 2c: the dialog's "a new problem
    ticket"), as for a new open problem ticket of the caller's detection or UEBA team, which
    the request creates first; without such a team that is ``creating_ticket_invalid``."""
    if force.guardrails is None:
        return [], [SuppressionRefusalReason.GUARDRAILS_UNAVAILABLE]
    if body.expires_at is None:
        return [], scope_refusals(body.scope)
    if body.ticket_id is None:
        home = await prospective_ticket(session, principal)
    else:
        ticket = await tickets.require_readable(session, principal, body.ticket_id, now)
        home = await creating_ticket(session, principal, ticket)
    facts = await request_facts(
        session,
        Requester(principal.user_id, principal.roles),
        home,
        body.scope,
        body.outcome,
        body.expires_at,
    )
    reasons = list(check_request(facts, force.guardrails, now))
    return list(steps_for(facts, force.guardrails, seen, now)), reasons


async def create(
    session: AsyncSession,
    principal: Principal,
    body: SuppressionCreate,
    now: datetime,
    *,
    guardrails: GuardrailsInForce | None = None,
    max_rows: int | None = None,
) -> Suppression:
    """Record a request (``requested``) after every guardrail, with one event."""
    force = guardrails if guardrails is not None else in_force()
    if force.guardrails is None or force.label is None:
        raise refused([SuppressionRefusalReason.GUARDRAILS_UNAVAILABLE])
    ticket = await tickets.require_readable(session, principal, body.ticket_id, now)
    row = ticket.row
    requester = Requester(principal.user_id, principal.roles)
    facts = await request_facts(
        session,
        requester,
        await creating_ticket(session, principal, ticket),
        body.scope,
        body.outcome,
        body.expires_at,
    )
    reasons = check_request(facts, force.guardrails, now)
    if reasons:
        raise refused(reasons)
    rows = max_rows if max_rows is not None else SuppressionApiSettings().preview_max_rows
    seen = await preview.compute(
        session,
        principal,
        body.scope,
        body.outcome,
        now,
        max_rows=rows,
        guardrails=force.guardrails,
    )
    steps = steps_for(facts, force.guardrails, seen, now)
    seen = seen.model_copy(update={"approval_steps": list(steps)})
    await ensure_caller(session, principal)
    number = await session.scalar(select(suppression_number_seq.next_value()))
    scope = body.scope
    suppression = db.Suppression(
        id=f"SUP-{number}",
        state=SuppressionState.REQUESTED,
        ticket_id=row.id,
        created_by=principal.user_id,
        created_at=now,
        source_id=scope.source_id,
        kinds=[k.value for k in scope.kinds],
        severities=[s.value for s in scope.severities],
        detection_category=scope.detection.category,
        detection_title=scope.detection.title,
        detection_title_prefix=scope.detection.title_prefix,
        detection_rule_id=scope.detection.rule_id,
        entity_ids=list(scope.entities),
        service_id=scope.service_id,
        width=scope.width,
        outcome=body.outcome,
        reason=body.reason,
        expires_at=body.expires_at,
        classification=SUPPRESSION_CLASSIFICATION,
        guardrails_version=force.label,
    )
    session.add(suppression)
    await session.flush()
    digest = scope_sha256(scope)
    session.add(
        db.SuppressionRevision(
            suppression_id=suppression.id,
            revision=1,
            scope=scope_json(scope),
            scope_sha256=digest,
            outcome=body.outcome,
            expires_at=body.expires_at,
            preview=seen.model_dump(mode="json", by_alias=True),
            preview_sha256=seen.preview_sha256,
            guardrails_version=force.label,
            requested_by=principal.user_id,
            requested_at=now,
            approval_steps=[s.value for s in steps],
            requester_roles=sorted(r.value for r in principal.roles),
        )
    )
    days = _days(now, body.expires_at)
    emit(
        session,
        event_type=REQUESTED,
        aggregate_type=AGGREGATE,
        aggregate_id=suppression.id,
        actor_id=principal.user_id,
        payload={
            "ticketId": row.id,
            "suppressionId": suppression.id,
            "revision": 1,
            "state": SuppressionState.REQUESTED.value,
            "sourceId": scope.source_id,
            "width": scope.width.value,
            "outcome": body.outcome.value,
            "entityCount": len(scope.entities),
            "days": days,
            "expiresAt": body.expires_at.isoformat(),
            "scopeSha256": digest,
            "previewSha256": seen.preview_sha256,
            "previewMatched": seen.matched,
            "approvalSteps": [s.value for s in steps],
            "guardrailsVersion": force.label,
            "verb": "requested suppression",
            "object": f"{suppression.id} ({scope.source_id}, {extent_of(scope)}, {days} days)",
            "via": "suppressions",
        },
    )
    await events.notify_approvers(
        session, suppression, SuppressionApprovalStep.PEER, {principal.user_id}, principal.user_id
    )
    await session.flush()
    await session.refresh(suppression)
    return to_contract(suppression)


async def expire_due(session: AsyncSession, now: datetime) -> list[str]:
    """Every active or suspended suppression past its ``expiresAt`` becomes ``expired``;
    one ``suppression.expired`` event each, KNOTS as the actor. The caller holds system
    scope (the sweep)."""
    rows = list(
        await session.scalars(
            select(db.Suppression)
            .where(db.Suppression.state.in_(ENDING_STATES), db.Suppression.expires_at <= now)
            .order_by(db.Suppression.id)
            .with_for_update(skip_locked=True)
        )
    )
    expired: list[str] = []
    for row in rows:
        hidden = int(
            await session.scalar(
                select(func.count())
                .select_from(db.SuppressionMatch)
                .where(
                    db.SuppressionMatch.suppression_id == row.id,
                    db.SuppressionMatch.outcome == SuppressionMatchOutcome.SUPPRESSED,
                )
            )
            or 0
        )
        before = row.state
        row.state = SuppressionState.EXPIRED
        row.review_reason = None
        emit(
            session,
            event_type=EXPIRED,
            aggregate_type=AGGREGATE,
            aggregate_id=row.id,
            actor_id=None,
            payload={
                "ticketId": row.ticket_id,
                "suppressionId": row.id,
                "revision": row.revision,
                "stateBefore": before.value,
                "state": SuppressionState.EXPIRED.value,
                "expiresAt": row.expires_at.isoformat(),
                "suppressedCount": hidden,
                "verb": "expired suppression",
                "object": f"{row.id}; {hidden} signals suppressed",
                "via": "suppressions",
            },
        )
        expired.append(row.id)
    await session.flush()
    return expired
