"""Change requests: propose from a ticket, risk check, four-eyes approval, push, verify.

Flow of a ``firewall_change`` ticket (FW-CHG, request workflow)::

    propose ──► open ──(transition)──► waiting_for_approval ──decideTicket x2──► approved
                                                                                   │
                                verify (closed) ◄── implemented ◄── push ──────────┘

- **Propose** creates the ticket through the ticket rules (``tickets.mutations.create``):
  child of the source ticket (the incident), requester and creator the caller, assigned
  to the rule's technical owner group, never classified below the incident. The change
  record (see ``store``) links it to the rule and to the request that created the rule.
- **Assess** (KNOTS Simple Firewall Rule Management, SM-011): the proposal requests the
  change risk assessment (``assessment``) instead of computing it here. The worker's
  decision flow decides it within seconds; until then the record shows "Assessment
  pending" and the risk counts as high. The assessment informs the approvers and never
  approves anything.
- **Approve** is the ticket's own decision route. The four-eyes engine (VS-011) asks for
  the rule's business owner, then an approver of the owner group; neither the requester
  nor the creator may decide (NFR-05).
- **Push** runs the connector actions through the SDK runner with deterministic
  idempotency keys, records an ``action_runs`` row and moves the ticket to
  ``implemented``. It re-checks that the approvals are complete and independent, needs a
  recent step-up (NFR-03), a confirmation and a different person than the approvers.
  A dry run previews the steps and changes nothing (NFR-16).
- **Verify** reads the rule back from the firewall, probes the flows the change was meant
  to stop and keep, refreshes the rule in the graph and closes the ticket when it passed.
"""

from datetime import datetime
from typing import Final

import structlog
from fastapi import Request
from pydantic import JsonValue
from sqlalchemy import ColumnElement, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.audit import record_ticket_read
from vibesoar_api.auth.dependencies import require_step_up
from vibesoar_api.authz import authorize
from vibesoar_api.authz.serializers import may_reveal_cid
from vibesoar_api.firewall import assessment, common, store
from vibesoar_api.firewall.fortigate import (
    ALL_SERVICES,
    SERVICE_PORTS,
    AddressBook,
    ports_for,
    snapshot,
)
from vibesoar_api.firewall.gateway import (
    PUSH_OBJECT,
    UPDATE_POLICY,
    FirewallGateway,
    GatewayError,
)
from vibesoar_api.firewall.risk import Flow, usage
from vibesoar_api.firewall.rulebase import (
    Rule,
    nets_cover,
    networks,
    representative_host,
)
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import mutations
from vibesoar_api.tickets.service import (
    LoadedTicket,
    decided_approvals,
    load,
    masked_for,
    require_readable,
)
from vibesoar_contracts.decisions import Decision
from vibesoar_contracts.enums import ActionRunStatus, Classification, TicketType
from vibesoar_contracts.firewall import (
    AddressObject,
    FirewallChange,
    FirewallChangeCreate,
    FirewallChangeKind,
    FirewallChangeMaskedField,
    PushRecord,
    PushRequest,
    PushResult,
    PushStatus,
    PushStep,
    RuleSnapshot,
    Verification,
    VerificationCheck,
    VerificationStatus,
)
from vibesoar_contracts.tickets import TicketCreate
from vibesoar_db.models import ActionRun, Entity
from vibesoar_policy import CID_MASK, Action, Resource, ResourceKind, mask_fields
from vibesoar_policy.four_eyes import independently_approved, requirement_for_request
from vibesoar_policy.masking import masks_dates

log = structlog.get_logger("vibesoar.firewall")

STEP_UP_MAX_AGE_SECONDS: Final = 300
MAX_PROBES: Final = 5
APPROVED: Final = "approved"
IMPLEMENTED: Final = "implemented"
CLOSED: Final = "closed"
PREVIEW_STATES = frozenset({"waiting_for_approval", APPROVED})

type Step = tuple[str, dict[str, JsonValue]]


def _narrowed(
    field: str, current: list[AddressObject], wanted: list[AddressObject]
) -> list[AddressObject]:
    if not wanted:
        return current
    if not nets_cover(networks(current), networks(wanted)):
        raise common.invalid(
            field, "A narrowing may only keep addresses the rule already allows", "not_narrowing"
        )
    return wanted


VERBS: Final = {
    FirewallChangeKind.NARROW: "Narrow",
    FirewallChangeKind.DISABLE: "Disable",
    FirewallChangeKind.MODIFY: "Modify",
}


def _modified(current: RuleSnapshot, body: FirewallChangeCreate) -> RuleSnapshot:
    """Any other sources, destinations or services (FT-010): may widen the rule, which the
    risk check reports. Only services KNOTS knows the ports of, so that the proposal never
    means "every port" by accident (``ALL`` says so explicitly)."""
    unknown = [s for s in body.services if s != ALL_SERVICES and s not in SERVICE_PORTS]
    if unknown:
        raise common.invalid("services", "A service KNOTS does not know", "unknown_service")
    update: dict[str, object] = {}
    if body.source_addresses:
        update["source_addresses"] = list(body.source_addresses)
    if body.destination_addresses:
        update["destination_addresses"] = list(body.destination_addresses)
    if body.services:
        update["services"] = list(body.services)
        update["ports"] = ports_for(body.services)
    proposed = current.model_copy(update=update)
    if proposed == current:
        raise common.invalid("kind", "The proposal does not change the rule", "no_change")
    return proposed


def renamed_objects(current: RuleSnapshot, proposed: RuleSnapshot) -> list[str]:
    """Address objects the proposal names like one of the rule's own, with another network.

    The push sends address objects by name, and an object the rule already uses is never
    pushed again, so the firewall would keep the old network while the approvers and the
    risk check saw the new one (FT-090, FT-R5). A narrowed network takes a new name."""
    known = {a.name: a.network for a in (*current.source_addresses, *current.destination_addresses)}
    return sorted(
        {
            a.name
            for a in (*proposed.source_addresses, *proposed.destination_addresses)
            if a.name in known and known[a.name] != a.network
        }
    )


def _same_names(current: RuleSnapshot, body: FirewallChangeCreate) -> None:
    wanted = current.model_copy(
        update={
            "source_addresses": list(body.source_addresses),
            "destination_addresses": list(body.destination_addresses),
        }
    )
    renamed = renamed_objects(current, wanted)
    if renamed:
        field = (
            "sourceAddresses"
            if any(a.name in renamed for a in body.source_addresses)
            else "destinationAddresses"
        )
        raise common.invalid(
            field,
            f"Address object {renamed[0]} already means another network on this rule: "
            "give the new network a new name",
            "address_object_renamed",
        )


def proposed_rule(current: RuleSnapshot, body: FirewallChangeCreate) -> RuleSnapshot:
    """The rule as it would be after the change. 422 unless a narrowing really narrows,
    and 422 when an address object keeps a name of the rule with another network."""
    _same_names(current, body)
    if body.kind is FirewallChangeKind.DISABLE:
        if not current.enabled:
            raise common.invalid("kind", "The rule is already disabled", "no_change")
        return current.model_copy(update={"enabled": False})
    if body.kind is FirewallChangeKind.MODIFY:
        return _modified(current, body)
    sources = _narrowed("sourceAddresses", current.source_addresses, body.source_addresses)
    destinations = _narrowed(
        "destinationAddresses", current.destination_addresses, body.destination_addresses
    )
    services = list(body.services) or current.services
    ports = ports_for(services)
    if (
        body.services
        and current.ports is not None
        and (ports is None or not set(ports) <= set(current.ports))
    ):
        raise common.invalid(
            "services",
            "A narrowing may only keep services the rule already allows",
            "not_narrowing",
        )
    proposed = current.model_copy(
        update={
            "source_addresses": sources,
            "destination_addresses": destinations,
            "services": services,
            "ports": ports,
        }
    )
    if proposed == current:
        raise common.invalid("kind", "The proposal does not change the rule", "no_change")
    return proposed


def _addresses(objects: list[AddressObject]) -> str:
    return ", ".join(f"{a.name} ({a.network})" for a in objects) or "none"


def _description(
    body: FirewallChangeCreate,
    rule_id: str,
    current: RuleSnapshot,
    proposed: RuleSnapshot,
    request_ticket_id: str | None,
) -> str:
    origin = f"was created by {request_ticket_id}" if request_ticket_id else "has no request ticket"
    lines = [
        f"Proposed from {body.source_ticket_id}. Rule `{rule_id}` (#{current.policy_id} "
        f"{current.name}) {origin}.",
        "",
    ]
    if body.kind is FirewallChangeKind.DISABLE:
        lines.append("**Change:** disable the rule")
    else:
        if proposed.source_addresses != current.source_addresses:
            lines.append(
                f"**Sources:** {_addresses(current.source_addresses)} → "
                f"{_addresses(proposed.source_addresses)}"
            )
        if proposed.destination_addresses != current.destination_addresses:
            lines.append(
                f"**Destinations:** {_addresses(current.destination_addresses)} → "
                f"{_addresses(proposed.destination_addresses)}"
            )
        if proposed.services != current.services:
            lines.append(
                f"**Services:** {', '.join(current.services)} → {', '.join(proposed.services)}"
            )
    lines += [
        "",
        f"**Reason:** {body.reason_md}",
        "",
        f"**Risk check:** assessment pending ({assessment.SIMPLE_NAME}). Until it is "
        "assessed, the change counts as high risk.",
    ]
    return "\n".join(lines)


async def traffic_flows(gateway: FirewallGateway) -> list[Flow] | None:
    """The traffic log as flows, ``None`` when it is unavailable or incomplete."""
    try:
        traffic = await gateway.traffic()
    except GatewayError:
        return None
    if traffic.truncated:
        return None
    return [
        Flow(at=r.at, source=r.srcip, destination=r.dstip, port=r.dstport, policy_id=r.policyid)
        for r in traffic.rows
    ]


async def propose(
    session: AsyncSession,
    principal: Principal,
    gateway: FirewallGateway,
    body: FirewallChangeCreate,
    now: datetime,
    visible: ColumnElement[bool],
) -> str:
    """Create the FW-CHG ticket and its change record. Returns the ticket id.

    A rule too large to describe is never assessed, so it stays high (fail closed); the
    proposal itself is not blocked.
    """
    source = await require_readable(session, principal, body.source_ticket_id, now)
    authorize(principal, Action.TICKET_UPDATE, source.resource)
    stored = await store.load_rule(session, body.rule_id, visible)
    if stored is None:
        raise common.invalid("ruleId", "Unknown firewall rule")
    current = stored.snapshot
    proposed = proposed_rule(current, body)
    provenance = stored.provenance
    group = (
        provenance.technical_owner_group_id
        if provenance is not None and provenance.technical_owner_group_id
        else common.FIREWALL_GROUP
    )
    request_ticket_id = provenance.request_ticket_id if provenance is not None else None
    owner = provenance.business_owner_id if provenance is not None else None

    summary = usage(
        stored.rule, Rule.of(stored.rule_id, proposed), await traffic_flows(gateway), now, None
    )
    verb = VERBS[body.kind]
    ticket_id = await mutations.create(
        session,
        principal,
        TicketCreate(
            type=TicketType.FIREWALL_CHANGE,
            title=body.title or f"{verb} rule #{current.policy_id} {current.name}"[:300],
            description_md=_description(
                body,
                stored.rule_id,
                current,
                proposed,
                request_ticket_id,
            ),
            priority=body.priority or source.row.priority,
            classification=source.model.classification,
            assignment_group_id=group,
            parent_id=source.model.id,
        ),
        now,
        parent=source,
    )
    created = await load(session, ticket_id, now)
    classification = created.model.classification if created is not None else Classification.CID
    try:
        requested: Decision | None = await assessment.request(
            session,
            assessment.CHANGE_POINT,
            f"ticket:{ticket_id}",
            assessment.change_context(stored.rule_id, body.kind, current, proposed, summary),
            now=now,
            requested_by=principal.user_id,
        )
    except assessment.AssessmentRequestError:
        log.warning("firewall change not assessable", ticket_id=ticket_id)
        requested = None
    record = store.ChangeRecord(
        classification=classification,
        ticket_id=ticket_id,
        rule_id=stored.rule_id,
        kind=body.kind,
        reason_md=body.reason_md,
        source_ticket_id=source.model.id,
        request_ticket_id=request_ticket_id,
        requested_by=principal.user_id,
        business_owner_id=owner,
        current=current,
        proposed=proposed,
        risk=assessment.pending_risk(summary, now),
        assessment=requested,
        created_at=now,
    )
    store.add_record(
        session,
        rule_id=stored.rule_id,
        ticket_id=ticket_id,
        display_name=f"Rule #{current.policy_id} change {ticket_id}",
        attributes=record.model_dump(mode="json", by_alias=True),
        business_owner_id=owner,
        technical_owner_group_id=group,
        reason=body.reason_md,
    )
    await session.flush()
    if requested is not None:
        await assessment.queue(session, assessment.ASSESS_TASK, assessment.ASSESS_LOCK, {})
    return ticket_id


def to_model(
    principal: Principal, ticket: LoadedTicket, record: store.ChangeRecord
) -> FirewallChange:
    masked = ticket.model.classification is Classification.CID and not may_reveal_cid(
        principal, ticket.resource
    )
    linked = [record.source_ticket_id]
    if record.request_ticket_id is not None and record.request_ticket_id not in linked:
        linked.append(record.request_ticket_id)
    change = FirewallChange(
        ticket_id=record.ticket_id,
        state=ticket.model.state,
        rule_id=record.rule_id,
        kind=record.kind,
        reason_md=CID_MASK if masked else record.reason_md,
        source_ticket_id=record.source_ticket_id,
        request_ticket_id=record.request_ticket_id,
        linked_ticket_ids=linked,
        requested_by=record.requested_by,
        business_owner_id=record.business_owner_id,
        current=record.current,
        proposed=record.proposed,
        risk=record.risk,
        push=record.push,
        verification=record.verification,
        created_at=record.created_at,
        assessment=record.assessment,
        masked_fields=[FirewallChangeMaskedField.REASON_MD] if masked else [],
    )
    if not masks_dates(masked_for(principal, ticket)):
        return change
    return without_times(principal, change)


PUSHED_AT: Final = "pushedAt"
VERIFIED_AT: Final = "verifiedAt"


def without_times(principal: Principal, change: FirewallChange) -> FirewallChange:
    """The change without the times that give its ticket's masked dates away (NFR-07,
    AN-107): the push moves the ticket to ``implemented`` and a passed verification closes
    it in the same instant, so their times are the masked ``updatedAt`` and ``closedAt``.
    Withheld with the ticket's own ``mask_fields`` and named in ``maskedFields``. The
    caller's own push or verification keeps its time: their own act. The assessment goes
    as a whole: its decision time is a system note's, and a decided ``Decision`` always
    carries it. The times are replaced before the change is validated again, so no error
    can carry one."""
    payload: dict[str, JsonValue] = change.model_dump(mode="json", by_alias=True)
    named = list(change.masked_fields)
    push = payload.get("push")
    if (
        isinstance(push, dict)
        and change.push is not None
        and change.push.pushed_by != principal.user_id
    ):
        payload["push"] = mask_fields(push, [PUSHED_AT], reveal=False)
        named.append(FirewallChangeMaskedField.PUSH_PUSHED_AT)
    verification = payload.get("verification")
    if (
        isinstance(verification, dict)
        and change.verification is not None
        and change.verification.verified_by != principal.user_id
    ):
        payload["verification"] = mask_fields(verification, [VERIFIED_AT], reveal=False)
        named.append(FirewallChangeMaskedField.VERIFICATION_VERIFIED_AT)
    if change.assessment is not None:
        payload["assessment"] = None
        named.append(FirewallChangeMaskedField.ASSESSMENT)
    payload["maskedFields"] = [str(name) for name in named]
    return FirewallChange.model_validate(payload)


async def _loaded(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    now: datetime,
    *,
    for_update: bool = False,
) -> tuple[LoadedTicket, Entity, store.ChangeRecord]:
    ticket = await common.require_ticket(
        session, principal, ticket_id, TicketType.FIREWALL_CHANGE, now, for_update=for_update
    )
    found = await store.change_record(session, ticket_id, for_update=for_update)
    if found is None:
        raise common.not_found("Firewall change")
    return ticket, found[0], found[1]


async def read(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime, request: Request
) -> FirewallChange:
    ticket, _, record = await _loaded(session, principal, ticket_id, now)
    if await record_ticket_read(
        session,
        principal,
        ticket.model.id,
        ticket.model.classification,
        request=request,
        commit=False,
    ):
        await session.commit()
    return to_model(principal, ticket, record)


async def reload(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> FirewallChange:
    """The change after a mutation by the caller (no read audit: they just wrote it)."""
    ticket = await load(session, ticket_id, now)
    found = await store.change_record(session, ticket_id)
    if ticket is None or found is None:
        raise common.not_found("Firewall change")
    return to_model(principal, ticket, found[1])


def _save(entity: Entity, record: store.ChangeRecord) -> None:
    entity.attributes = record.model_dump(mode="json", by_alias=True)


async def plan(gateway: FirewallGateway, record: store.ChangeRecord) -> list[Step]:
    """Connector actions that turn the current rule into the proposed one.

    A record proposed before FT-090's check may carry a renamed address object: it is
    refused, so nothing is pushed that was not approved.
    """
    current, proposed = record.current, record.proposed
    renamed_since_approval = renamed_objects(current, proposed)
    if renamed_since_approval:
        raise common.conflict(
            "address_object_conflict",
            f"Address object {renamed_since_approval[0]} exists on the rule with another network",
        )
    book = AddressBook(await gateway.addresses())
    steps: list[Step] = []
    known = {a.name for a in (*current.source_addresses, *current.destination_addresses)}
    for obj in (*proposed.source_addresses, *proposed.destination_addresses):
        if obj.name in known:
            continue
        existing = book.network(obj.name)
        if existing is not None and str(existing) != obj.network:
            raise common.conflict(
                "address_object_conflict",
                f"Address object {obj.name} exists on the firewall with another network",
            )
        if existing is None:
            known.add(obj.name)
            steps.append(
                (
                    PUSH_OBJECT,
                    {
                        "name": obj.name,
                        "type": "ipmask",
                        "value": obj.network,
                        "comment": f"{record.ticket_id}"[:255],
                    },
                )
            )
    update: dict[str, JsonValue] = {
        "policyId": proposed.policy_id,
        "comment": f"{record.ticket_id}: {record.kind.value} rule #{proposed.policy_id}"[:255],
    }
    if proposed.source_addresses != current.source_addresses:
        update["srcaddr"] = [a.name for a in proposed.source_addresses]
    if proposed.destination_addresses != current.destination_addresses:
        update["dstaddr"] = [a.name for a in proposed.destination_addresses]
    if proposed.services != current.services:
        update["service"] = list(proposed.services)
    if proposed.enabled != current.enabled:
        update["status"] = "enable" if proposed.enabled else "disable"
    steps.append((UPDATE_POLICY, update))
    return steps


def _key(ticket_id: str, index: int, action_id: str) -> str:
    """Stable per step: a retried push never acts twice on the firewall (NFR-12)."""
    return f"{ticket_id}:{index}:{action_id}"


async def _run(
    gateway: FirewallGateway, ticket_id: str, steps: list[Step], *, dry_run: bool
) -> tuple[list[PushStep], GatewayError | None]:
    done: list[PushStep] = []
    for index, (action_id, params) in enumerate(steps, start=1):
        try:
            result = await gateway.execute(
                action_id,
                params,
                dry_run=dry_run,
                idempotency_key=_key(ticket_id, index, action_id),
            )
        except GatewayError as error:
            return done, error
        done.append(PushStep(action_id=action_id, message=(result.message or "done")[:1000]))
    return done, None


def _action_resource(
    gateway: FirewallGateway, ticket: LoadedTicket, principal: Principal
) -> Resource:
    model = ticket.model
    return Resource(
        kind=ResourceKind.ACTION_RUN,
        ticket_id=model.id,
        ticket_type=model.type,
        state="pending",
        classification=model.classification,
        assignment_group_id=model.assignment_group_id,
        assignee_id=model.assignee_id,
        requester_id=principal.user_id,
        creator_id=principal.user_id,
        risk_class=gateway.risk_class(UPDATE_POLICY),
        destructive=True,
        target_count=1,
    )


async def push(
    session: AsyncSession,
    principal: Principal,
    gateway: FirewallGateway,
    ticket_id: str,
    body: PushRequest,
    now: datetime,
    request: Request,
) -> PushResult:
    ticket, entity, record = await _loaded(session, principal, ticket_id, now, for_update=True)
    authorize(principal, Action.TICKET_UPDATE, ticket.resource)
    authorize(principal, Action.ACTION_RUN_REQUEST, _action_resource(gateway, ticket, principal))
    state = ticket.model.state

    if body.dry_run:
        if state not in PREVIEW_STATES:
            raise common.conflict("invalid_state", f"No preview in state {state}", state=state)
        try:
            steps = await plan(gateway, record)
        except GatewayError as error:
            raise common.gateway_failure(error) from None
        preview, failure = await _run(gateway, ticket_id, steps, dry_run=True)
        if failure is not None:
            raise common.gateway_failure(failure)
        return PushResult(dry_run=True, steps=preview, change=to_model(principal, ticket, record))

    require_step_up(STEP_UP_MAX_AGE_SECONDS)(request, principal)
    if not body.confirm:
        raise common.invalid("confirm", "Confirm the push to the firewall", "confirmation_required")
    if state != APPROVED:
        raise common.conflict("not_approved", "Only an approved change can be pushed", state=state)
    approvals = (await decided_approvals(session, [ticket_id])).get(ticket_id, ())
    requirement = requirement_for_request(TicketType.FIREWALL_CHANGE)
    if requirement is None or not independently_approved(requirement, approvals, ticket.resource):
        raise common.forbidden("not_approved", "The change lacks independent approvals")
    approvers = [a.approver_id for a in approvals if a.approved]
    if principal.user_id in approvers:
        raise common.forbidden("approver_cannot_implement", "Who approved a change may not push it")
    try:
        steps = await plan(gateway, record)
    except GatewayError as error:
        raise common.gateway_failure(error) from None

    done, failure = await _run(gateway, ticket_id, steps, dry_run=False)
    await mutations.ensure_caller(session, principal)
    attempts = int(
        await session.scalar(
            select(func.count()).select_from(ActionRun).where(ActionRun.ticket_id == ticket_id)
        )
        or 0
    )
    status = ActionRunStatus.FAILED if failure is not None else ActionRunStatus.SUCCEEDED
    params: dict[str, object] = {
        "steps": [{"actionId": a, "params": p} for a, p in steps],
    }
    result: dict[str, object] = {
        "steps": [s.model_dump(mode="json", by_alias=True) for s in done],
        "error": None if failure is None else failure.message,
    }
    run = ActionRun(
        action_id=UPDATE_POLICY,
        ticket_id=ticket_id,
        params=params,
        dry_run=False,
        targets=[record.rule_id],
        status=status,
        requested_by=principal.user_id,
        approved_by=approvers[-1],
        idempotency_key=f"{ticket_id}:push:{attempts + 1}",
        result=result,
        created_at=now,
        finished_at=now,
    )
    session.add(run)
    await session.flush()
    record = record.model_copy(
        update={
            "push": PushRecord(
                action_run_id=str(run.id),
                status=PushStatus.FAILED if failure is not None else PushStatus.SUCCEEDED,
                pushed_by=principal.user_id,
                pushed_at=now,
                steps=done,
                error=None if failure is None else failure.message,
            )
        }
    )
    _save(entity, record)
    payload: dict[str, JsonValue] = {
        "ruleId": record.rule_id,
        "entityRef": record.rule_id,
        "actionRunId": str(run.id),
        "actionIds": [a for a, _ in steps],
        "connectorId": gateway.connector_id,
    }
    if failure is None:
        met = await common.move(session, ticket.row, IMPLEMENTED, now)
        common.emit_ticket_event(
            session,
            common.CHANGE_PUSHED,
            ticket_id,
            principal.user_id,
            {
                **payload,
                "verb": "pushed",
                "object": f"the change of rule #{record.proposed.policy_id} to the firewall",
                "fromState": state,
                "toState": IMPLEMENTED,
                "slaMet": list(met),
            },
        )
    else:
        common.emit_ticket_event(
            session,
            common.CHANGE_PUSH_FAILED,
            ticket_id,
            principal.user_id,
            {
                **payload,
                "verb": "could not push",
                "object": f"the change of rule #{record.proposed.policy_id}",
                "retryable": failure.retryable,
                "audit": {"outcome": "failure"},
            },
        )
    await session.flush()
    return PushResult(
        dry_run=False, steps=done, change=await reload(session, principal, ticket_id, now)
    )


def _same(a: RuleSnapshot, b: RuleSnapshot) -> bool:
    def addresses(objects: list[AddressObject]) -> set[tuple[str, str]]:
        return {(o.name, o.network) for o in objects}

    return (
        addresses(a.source_addresses) == addresses(b.source_addresses)
        and addresses(a.destination_addresses) == addresses(b.destination_addresses)
        and set(a.services) == set(b.services)
        and a.enabled == b.enabled
        and a.action == b.action
    )


async def _probe(
    gateway: FirewallGateway, source: str, destination: str, port: int | None
) -> list[str]:
    return await gateway.matching(source, destination, port)


async def checks(
    gateway: FirewallGateway, record: store.ChangeRecord, actual: RuleSnapshot
) -> list[VerificationCheck]:
    proposed, current = record.proposed, record.current
    results = [
        VerificationCheck(
            name="rule_matches_proposal",
            passed=_same(actual, proposed),
            message="The rule on the firewall matches the approved proposal"
            if _same(actual, proposed)
            else "The rule on the firewall differs from the approved proposal",
        )
    ]
    destinations = networks(proposed.destination_addresses or current.destination_addresses)
    if not destinations:
        return results
    destination = str(representative_host(destinations[0]))
    port = min(proposed.ports) if proposed.ports else None

    denied = list(record.risk.usage.affected_sources[:MAX_PROBES])
    if not proposed.enabled and not denied:
        denied = [str(representative_host(n)) for n in networks(current.source_addresses)[:1]]
    for source in denied:
        matched = await _probe(gateway, source, destination, port)
        results.append(
            VerificationCheck(
                name="previous_source_denied",
                passed=record.rule_id not in matched,
                message=f"{source} to {destination} no longer matches the rule"
                if record.rule_id not in matched
                else f"{source} to {destination} still matches the rule",
            )
        )
    if proposed.enabled:
        for network in networks(proposed.source_addresses)[:MAX_PROBES]:
            source = str(representative_host(network))
            matched = await _probe(gateway, source, destination, port)
            results.append(
                VerificationCheck(
                    name="intended_source_allowed",
                    passed=record.rule_id in matched,
                    message=f"{source} to {destination} matches the rule"
                    if record.rule_id in matched
                    else f"{source} to {destination} does not match the rule",
                )
            )
    return results


async def verify(
    session: AsyncSession,
    principal: Principal,
    gateway: FirewallGateway,
    ticket_id: str,
    now: datetime,
) -> FirewallChange:
    ticket, entity, record = await _loaded(session, principal, ticket_id, now, for_update=True)
    authorize(principal, Action.TICKET_UPDATE, ticket.resource)
    state = ticket.model.state
    if state != IMPLEMENTED:
        raise common.conflict("invalid_state", "Only a pushed change can be verified", state=state)
    try:
        policy = await gateway.policy(record.rule_id)
        actual = snapshot(policy, AddressBook(await gateway.addresses()))
        results = await checks(gateway, record, actual)
    except GatewayError as error:
        raise common.gateway_failure(error) from None
    passed = all(c.passed for c in results)
    record = record.model_copy(
        update={
            "verification": Verification(
                status=VerificationStatus.PASSED if passed else VerificationStatus.FAILED,
                verified_by=principal.user_id,
                verified_at=now,
                checks=results,
            )
        }
    )
    _save(entity, record)
    rule = await session.scalar(select(Entity).where(Entity.id == record.rule_id).with_for_update())
    if rule is not None:
        attributes = dict(rule.attributes)
        attributes[store.POLICY_KEY] = actual.model_dump(mode="json", by_alias=True)
        attributes["service"] = ", ".join(actual.services)
        attributes["hitCount"] = policy.hit_count
        rule.attributes = attributes
        rule.updated_at = now
    payload: dict[str, JsonValue] = {
        "ruleId": record.rule_id,
        "entityRef": record.rule_id,
        "checks": len(results),
        "failedChecks": [c.name for c in results if not c.passed],
        "connectorId": gateway.connector_id,
    }
    if passed:
        met = await common.move(session, ticket.row, CLOSED, now)
        common.emit_ticket_event(
            session,
            common.CHANGE_VERIFIED,
            ticket_id,
            principal.user_id,
            {
                **payload,
                "verb": "verified",
                "object": f"rule #{actual.policy_id} on the firewall",
                "fromState": state,
                "toState": CLOSED,
                "slaMet": list(met),
            },
        )
    else:
        common.emit_ticket_event(
            session,
            common.CHANGE_VERIFICATION_FAILED,
            ticket_id,
            principal.user_id,
            {
                **payload,
                "verb": "found a mismatch verifying",
                "object": f"rule #{actual.policy_id} on the firewall",
                "audit": {"outcome": "failure"},
            },
        )
    await session.flush()
    return await reload(session, principal, ticket_id, now)
