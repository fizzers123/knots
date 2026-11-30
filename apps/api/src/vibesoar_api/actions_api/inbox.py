"""The approvals inbox (``listApprovalInbox``, UX-0): every subject whose next approval
step the caller may decide now, with the context to decide.

Who is listed is exactly who could decide:

- **request tickets**: the ``approvals`` queue rule. The ticket waits for a decision, the
  caller reads it (full or requester view, so a routed ``employee`` line manager sees
  their step) and ``can(ticket.decide)`` allows the next step (four-eyes: never a party,
  one step per person, the routed assignee or the step's role and scope);
- **action runs**: ``can(action_run.decide)`` on the first undecided step, for whoever
  ``decideApproval`` would let decide it (``service.may_see``; identity runs need the
  ticket in the full view, like ``identity.service.decide_run``);
- **access sessions**: ``check_approver`` with the JIT requirement on the first undecided
  step of a session waiting for approval, by a cleared ``access_session.decide`` role.

What an item shows is what the caller reads on the ticket: the title as ``serialize``
shows it (CID mask without need to know), nothing of a ticket they do not read, and no
entitlement, rule, person or conflicts of a ticket whose title or description is masked
for them. ``maskedFields`` (AN-083) names the title when ``serialize`` masked it, and
each part of that summary the API withheld although the ticket has it; a cleared reader
gets an empty list. Earlier approvers are named (approvers may know who decided before them).
Segregation-of-duties conflicts come in full, as ``getMyRequest`` shows them to routed
approvers. Read-only: nothing is written, no event is emitted; ``cid`` tickets shown are
read-audited like a list.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.access import service as access
from vibesoar_api.actions_api.runtime import run_spec
from vibesoar_api.actions_api.service import may_see, run_contract
from vibesoar_api.authz import action_run_resource
from vibesoar_api.entities.visibility import ClassificationVisibility
from vibesoar_api.identity.actions import KEY_PREFIX as IDENTITY_KEY_PREFIX
from vibesoar_api.identity.catalog import ACTIONS as IDENTITY_ACTIONS
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.portal import catalog, records
from vibesoar_api.suppressions import inbox as suppression_inbox
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.approval_steps import StepState, ticket_steps
from vibesoar_api.tickets.listing import reader_scope
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.actions import ActionDefinition
from vibesoar_contracts.approvals import DECIDED_STEP
from vibesoar_contracts.enums import (
    AccessSessionStatus,
    ApprovalDecision,
    ApprovalStepLabel,
    ApprovalStepStatus,
    ApprovalSubjectType,
    SortOrder,
    TicketSort,
)
from vibesoar_contracts.inbox import (
    ApprovalInboxAccess,
    ApprovalInboxAction,
    ApprovalInboxEntitlement,
    ApprovalInboxFirewallRule,
    ApprovalInboxItem,
    ApprovalInboxMaskedField,
    ApprovalInboxQuery,
    ApprovalInboxStep,
)
from vibesoar_contracts.tickets import TicketMaskedField
from vibesoar_db.models import AccessSession as SessionRow
from vibesoar_db.models import ActionRun as RunRow
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import Entity, User
from vibesoar_policy import (
    Action,
    ApprovalRecord,
    Context,
    TicketView,
    active_policy,
    can,
    mask_fields,
)
from vibesoar_policy.four_eyes import (
    ApprovalRequirement,
    access_session_rule,
    action_rule,
    check_approver,
    requirement_for,
    step_labels,
)
from vibesoar_policy.masking import masks_dates

MASKED_CONTEXT = frozenset({"title", "descriptionMd"})
"""A ticket with one of these masked for the caller gets no summary in the inbox."""
PENDING_SCAN = 1000
"""Undecided action-run and session steps examined per request."""


def _may(principal: Principal, action: Action) -> bool:
    """One of the caller's roles has a rule for ``action`` in the active policy."""
    rules = active_policy().rules
    return any(action in rules.get(role, {}) for role in principal.roles)


async def _names(session: AsyncSession, user_ids: Iterable[str | None]) -> dict[str, str]:
    ids = sorted({u for u in user_ids if u})
    if not ids:
        return {}
    rows = await session.execute(select(User.id, User.display_name).where(User.id.in_(ids)))
    return {user_id: name for user_id, name in rows}


DECIDED_AT = "decidedAt"


def _inbox_steps(
    states: Sequence[StepState], names: dict[str, str], *, dates_masked: bool = False
) -> list[ApprovalInboxStep]:
    """The steps; on a request ticket whose dates are masked for the caller, without when
    each was decided (AN-105): a decision sets the ticket's ``updatedAt`` and a rejection
    its ``closedAt``. Who decided stays: earlier approvers may be known (four-eyes)."""
    steps = [
        ApprovalInboxStep(
            step=s.step,
            label=s.label,
            status=s.status,
            decided_at=s.decided_at,
            approver_id=s.approver_id,
            approver_name=None if s.approver_id is None else names.get(s.approver_id),
        )
        for s in states
    ]
    if not dates_masked:
        return steps
    return [
        ApprovalInboxStep.model_validate(
            mask_fields(s.model_dump(mode="json", by_alias=True), [DECIDED_AT], reveal=False)
        )
        for s in steps
    ]


def _steps_withheld(steps: Sequence[ApprovalInboxStep], *, dates_masked: bool) -> bool:
    """``steps.decidedAt`` is named where a step was decided and its time withheld."""
    return dates_masked and any(s.status in DECIDED_STEP for s in steps)


@dataclass(frozen=True)
class _Title:
    """The title as the caller sees it, whether ``serialize`` masked it (from the ticket's
    ``maskedFields``, never from the value), and whether the ticket's text is masked for
    them, so the item carries no summary."""

    text: str | None
    masked: bool
    no_summary: bool

    @property
    def masked_fields(self) -> list[ApprovalInboxMaskedField]:
        return [ApprovalInboxMaskedField.TITLE] if self.masked else []


def _title(principal: Principal, ticket: tickets.LoadedTicket) -> _Title:
    """``text`` is ``None`` and there is no summary when the caller does not read the
    ticket at all."""
    view = ticket.view(principal)
    if view is None:
        return _Title(None, masked=False, no_summary=True)
    shown = tickets.serialize(principal, ticket, view)
    title = shown.get("title")
    named = shown.get("maskedFields")
    return _Title(
        title if isinstance(title, str) else None,
        masked=isinstance(named, list) and TicketMaskedField.TITLE in named,
        no_summary=bool(MASKED_CONTEXT & tickets.hidden_fields(principal, ticket, view)),
    )


def _withheld(
    shown: _Title,
    *,
    requested_for: str | None,
    details: records.AccessDetails | None,
    rule: records.FirewallRecord | None,
) -> list[ApprovalInboxMaskedField]:
    """The fields the item names as masked: the title, and each part of the summary that
    the ticket has and the item withholds (AN-083)."""
    named = shown.masked_fields
    if not shown.no_summary or shown.text is None:
        return named
    if requested_for is not None:
        named.append(ApprovalInboxMaskedField.REQUESTED_FOR_ID)
    if details is not None:
        named.append(ApprovalInboxMaskedField.ENTITLEMENT)
        if details.sod_conflicts:
            named.append(ApprovalInboxMaskedField.SOD_CONFLICTS)
    if rule is not None:
        named.append(ApprovalInboxMaskedField.FIREWALL_RULE)
    return named


def _may_decide_ticket(principal: Principal) -> tickets.ItemCheck:
    def check(ticket: tickets.LoadedTicket, _view: TicketView) -> bool:
        return bool(
            can(principal, Action.TICKET_DECIDE, ticket.resource, Context(ticket.approvals))
        )

    return check


async def _visible_names(
    session: AsyncSession, principal: Principal, entity_ids: Iterable[str]
) -> dict[str, str]:
    ids = sorted(set(entity_ids))
    if not ids:
        return {}
    rows = await session.execute(
        select(Entity.id, Entity.display_name).where(
            Entity.id.in_(ids), ClassificationVisibility().entities(principal)
        )
    )
    return {entity_id: name for entity_id, name in rows}


async def _ticket_items(
    session: AsyncSession, principal: Principal, now: datetime, limit: int
) -> tuple[list[ApprovalInboxItem], list[tickets.LoadedTicket]]:
    listing = tickets.Listing(
        filters=(tickets.awaiting_decision_sql(), *reader_scope(principal)),
        sort=TicketSort.CREATED_AT,
        order=SortOrder.ASC,
        check=_may_decide_ticket(principal),
    )
    found, _ = await tickets.scan_views(
        session,
        principal,
        listing,
        now,
        limit=limit,
        requester_view=True,
        max_batches=tickets.LIST_MAX_BATCHES,
    )
    loaded = [t for t, _ in found]
    rows = [t.row for t in loaded]
    steps = await ticket_steps(session, rows)
    ids = [r.id for r in rows]
    access_details = await records.access_details(session, ids)
    firewall = await records.firewall_details(session, ids)
    entitlements = await catalog.resolve(
        session, sorted({d.entitlement_id for d in access_details.values()})
    )
    names = await _names(
        session,
        [
            *(r.requester_id for r in rows),
            *(r.requested_for_id for r in rows),
            *(s.approver_id for t in steps.values() for s in t.steps),
        ],
    )
    objects = await _visible_names(
        session,
        principal,
        [i for f in firewall.values() for i in (f.source_id, f.destination_id)],
    )
    items: list[ApprovalInboxItem] = []
    for ticket in loaded:
        row = ticket.row
        described = steps.get(row.id)
        decision = can(principal, Action.TICKET_DECIDE, ticket.resource, Context(ticket.approvals))
        if described is None or decision.step is None or row.requester_id is None:
            continue
        shown = _title(principal, ticket)
        masked = shown.no_summary
        details = None if masked else access_details.get(row.id)
        rule = None if masked else firewall.get(row.id)
        entry = None if details is None else catalog.BY_ID.get(details.entitlement_id)
        resolved = None if details is None else entitlements.get(details.entitlement_id)
        entitlement = None
        if entry is not None:
            name = resolved.entitlement.name if resolved is not None else entry.name or entry.id
            entitlement = ApprovalInboxEntitlement(id=entry.id, name=name, kind=entry.kind)
        for_id = None if masked else row.requested_for_id
        dates_masked = masks_dates(tickets.masked_for(principal, ticket))
        shown_steps = _inbox_steps(described.steps, names, dates_masked=dates_masked)
        withheld = _withheld(
            shown,
            requested_for=row.requested_for_id,
            details=access_details.get(row.id),
            rule=firewall.get(row.id),
        )
        if _steps_withheld(shown_steps, dates_masked=dates_masked):
            withheld.append(ApprovalInboxMaskedField.STEPS_DECIDED_AT)
        items.append(
            ApprovalInboxItem(
                subject_type=ApprovalSubjectType.TICKET,
                subject_id=row.id,
                ticket_id=row.id,
                ticket_type=row.type,
                title=shown.text,
                requested_by=row.requester_id,
                requester_name=names.get(row.requester_id),
                requested_for_id=for_id,
                requested_for_name=None if for_id is None else names.get(for_id),
                requested_at=row.created_at,
                risk_class=None if entry is None else entry.risk_class,
                entitlement=entitlement,
                firewall_rule=None
                if rule is None
                else ApprovalInboxFirewallRule(
                    source_id=rule.source_id,
                    source_name=objects.get(rule.source_id),
                    destination_id=rule.destination_id,
                    destination_name=objects.get(rule.destination_id),
                    service=rule.service,
                    environment=rule.environment,
                    temporary_until=rule.temporary_until,
                ),
                step=decision.step,
                steps_total=len(described.steps),
                steps=shown_steps,
                rule=described.rule,
                sod_conflicts=[] if details is None else list(details.sod_conflicts),
                masked_fields=withheld,
            )
        )
    return items, loaded


@dataclass(frozen=True)
class _Subject:
    rows: list[ApprovalRow]

    @property
    def pending(self) -> ApprovalRow | None:
        return next((r for r in self.rows if r.decision is None), None)

    @property
    def records(self) -> tuple[ApprovalRecord, ...]:
        return tuple(
            ApprovalRecord(
                step=r.step,
                approver_id=r.approver_id,
                approved=r.decision is ApprovalDecision.APPROVE,
            )
            for r in self.rows
            if r.approver_id is not None and r.decision is not None
        )


async def _pending_subjects(
    session: AsyncSession, subject_type: ApprovalSubjectType
) -> dict[str, _Subject]:
    """Every step of the subjects that have an undecided step, oldest request first."""
    pending = (
        select(ApprovalRow.subject_id)
        .where(ApprovalRow.subject_type == subject_type, ApprovalRow.decision.is_(None))
        .order_by(ApprovalRow.created_at, ApprovalRow.subject_id)
        .limit(PENDING_SCAN)
    )
    ids = list(dict.fromkeys(await session.scalars(pending)))
    if not ids:
        return {}
    rows = await session.scalars(
        select(ApprovalRow)
        .where(ApprovalRow.subject_type == subject_type, ApprovalRow.subject_id.in_(ids))
        .order_by(ApprovalRow.subject_id, ApprovalRow.step)
    )
    subjects: dict[str, _Subject] = {i: _Subject([]) for i in ids}
    for row in rows:
        subjects[row.subject_id].rows.append(row)
    return subjects


def _states(subject: _Subject, labels: Sequence[ApprovalStepLabel]) -> tuple[StepState, ...]:
    result: list[StepState] = []
    rejected = any(r.decision is ApprovalDecision.REJECT for r in subject.rows)
    for index, row in enumerate(subject.rows):
        label = labels[index] if index < len(labels) else ApprovalStepLabel.APPROVER
        if row.decision is ApprovalDecision.APPROVE:
            status = ApprovalStepStatus.APPROVED
        elif row.decision is ApprovalDecision.REJECT:
            status = ApprovalStepStatus.REJECTED
        else:
            status = ApprovalStepStatus.SKIPPED if rejected else ApprovalStepStatus.PENDING
        decided = row.decision is not None
        result.append(
            StepState(
                step=row.step,
                label=label,
                status=status,
                decided_at=row.decided_at if decided else None,
                approver_id=row.approver_id if decided else None,
            )
        )
    return tuple(result)


def _definition(registry: ConnectorRegistry, run: RunRow) -> ActionDefinition | None:
    if run.idempotency_key.startswith(IDENTITY_KEY_PREFIX):
        identity_action = IDENTITY_ACTIONS.get(run.action_id)
        return None if identity_action is None else identity_action.definition()
    spec = run_spec(registry, run.idempotency_key, run.action_id)
    return None if spec is None else spec.definition()


@dataclass(frozen=True)
class _Draft:
    """An item before names are known."""

    item: dict[str, JsonValue | object]
    states: tuple[StepState, ...]
    ticket: tickets.LoadedTicket


async def _run_drafts(
    session: AsyncSession,
    principal: Principal,
    registry: ConnectorRegistry,
    now: datetime,
    cache: dict[str, tickets.LoadedTicket | None],
) -> list[_Draft]:
    if not _may(principal, Action.ACTION_RUN_DECIDE):
        return []
    subjects = await _pending_subjects(session, ApprovalSubjectType.ACTION_RUN)
    if not subjects:
        return []
    runs = {
        str(r.id): r
        for r in await session.scalars(
            select(RunRow).where(RunRow.id.in_([_uuid(i) for i in subjects]))
        )
    }
    drafts: list[_Draft] = []
    for subject_id, subject in subjects.items():
        run, pending = runs.get(subject_id), subject.pending
        if run is None or pending is None:
            continue
        ticket = await _ticket(session, run.ticket_id, now, cache)
        definition = _definition(registry, run)
        if ticket is None or definition is None:
            continue
        identity_run = run.idempotency_key.startswith(IDENTITY_KEY_PREFIX)
        if identity_run and not tickets.readable(principal, ticket):
            continue
        if not identity_run and not may_see(principal, ticket, ApprovalSubjectType.ACTION_RUN):
            continue
        contract = run_contract(run)
        resource = action_run_resource(contract, definition, ticket.model)
        decision = can(principal, Action.ACTION_RUN_DECIDE, resource, Context(subject.records))
        if not decision or decision.step != pending.step:
            continue
        requirement = requirement_for(resource) or ApprovalRequirement(steps=())
        drafts.append(
            _Draft(
                item={
                    "subject_type": ApprovalSubjectType.ACTION_RUN,
                    "subject_id": subject_id,
                    "approval_id": str(pending.id),
                    "requested_by": run.requested_by,
                    "requested_at": run.created_at,
                    "risk_class": definition.risk_class,
                    "action": ApprovalInboxAction(
                        action_id=definition.id,
                        title=definition.title,
                        target_count=len(contract.targets),
                    ),
                    "step": pending.step,
                    "rule": action_rule(definition.risk_class, requirement),
                },
                states=_states(subject, step_labels(requirement)),
                ticket=ticket,
            )
        )
    return drafts


async def _session_drafts(
    session: AsyncSession,
    principal: Principal,
    now: datetime,
    cache: dict[str, tickets.LoadedTicket | None],
) -> list[_Draft]:
    if not _may(principal, Action.ACCESS_SESSION_DECIDE):
        return []
    subjects = await _pending_subjects(session, ApprovalSubjectType.ACCESS_SESSION)
    if not subjects:
        return []
    rows = {
        str(r.id): r
        for r in await session.scalars(
            select(SessionRow).where(SessionRow.id.in_([_uuid(i) for i in subjects]))
        )
    }
    drafts: list[_Draft] = []
    for subject_id, subject in subjects.items():
        row, pending = rows.get(subject_id), subject.pending
        if row is None or pending is None:
            continue
        if (
            row.status is not AccessSessionStatus.WAITING_FOR_APPROVAL
            or row.ended_at is not None
            or access.revocation_pending(row)
        ):
            continue
        ticket = await _ticket(session, row.ticket_id, now, cache)
        if ticket is None or not access.may_decide(principal, ticket.model.classification):
            continue
        requirement = access.approval_requirement(row.role)
        resource = access.session_resource(
            ticket, requested_by=row.requested_by, status=row.status.value, session_id=subject_id
        )
        verdict = check_approver(principal, resource, subject.records, requirement)
        if not verdict or verdict.step != pending.step:
            continue
        drafts.append(
            _Draft(
                item={
                    "subject_type": ApprovalSubjectType.ACCESS_SESSION,
                    "subject_id": subject_id,
                    "approval_id": str(pending.id),
                    "requested_by": row.requested_by,
                    "requested_at": row.created_at,
                    "access": ApprovalInboxAccess(
                        target_entity_id=row.target_entity_id, role=row.role
                    ),
                    "step": pending.step,
                    "rule": access_session_rule(requirement),
                },
                states=_states(subject, step_labels(requirement)),
                ticket=ticket,
            )
        )
    return drafts


def _uuid(raw: str) -> UUID:
    try:
        return UUID(raw)
    except ValueError:
        return UUID(int=0)


async def _ticket(
    session: AsyncSession,
    ticket_id: str,
    now: datetime,
    cache: dict[str, tickets.LoadedTicket | None],
) -> tickets.LoadedTicket | None:
    if ticket_id not in cache:
        cache[ticket_id] = await tickets.load(session, ticket_id, now)
    return cache[ticket_id]


async def _draft_items(
    session: AsyncSession, principal: Principal, drafts: Sequence[_Draft]
) -> list[ApprovalInboxItem]:
    names = await _names(
        session,
        [
            *(str(d.item["requested_by"]) for d in drafts),
            *(s.approver_id for d in drafts for s in d.states),
        ],
    )
    items: list[ApprovalInboxItem] = []
    for draft in drafts:
        shown = _title(principal, draft.ticket)
        requested_by = str(draft.item["requested_by"])
        items.append(
            ApprovalInboxItem.model_validate(
                {
                    **draft.item,
                    "ticket_id": draft.ticket.model.id,
                    "ticket_type": draft.ticket.model.type,
                    "title": shown.text,
                    "masked_fields": shown.masked_fields,
                    "requester_name": names.get(requested_by),
                    "steps_total": len(draft.states),
                    "steps": _inbox_steps(draft.states, names),
                }
            )
        )
    return items


async def list_inbox(
    session: AsyncSession,
    principal: Principal,
    registry: ConnectorRegistry,
    query: ApprovalInboxQuery,
    now: datetime,
    request: Request,
) -> list[ApprovalInboxItem]:
    """What the caller may decide now, oldest request first, at most ``query.limit``. The
    steps of SOC suppressions the caller may fill now are among them (FT-030, ADR 0025
    S5)."""
    wanted = query.subject_type
    items: list[ApprovalInboxItem] = []
    shown: list[tickets.LoadedTicket] = []
    if wanted in (None, ApprovalSubjectType.TICKET) and _may(principal, Action.TICKET_DECIDE):
        found, loaded = await _ticket_items(session, principal, now, query.limit)
        items += found
        shown += loaded
    cache: dict[str, tickets.LoadedTicket | None] = {}
    drafts: list[_Draft] = []
    if wanted in (None, ApprovalSubjectType.ACTION_RUN):
        drafts += await _run_drafts(session, principal, registry, now, cache)
    if wanted in (None, ApprovalSubjectType.ACCESS_SESSION):
        drafts += await _session_drafts(session, principal, now, cache)
    items += await _draft_items(session, principal, drafts)
    shown += [d.ticket for d in drafts if d.ticket.view(principal) is not None]
    if wanted in (None, ApprovalSubjectType.SUPPRESSION):
        items += await suppression_inbox.inbox_items(
            session, principal, now, query.limit, shown=shown
        )
    items.sort(key=lambda i: (i.requested_at, i.subject_id))
    items = items[: query.limit]
    listed = {i.ticket_id for i in items}
    await tickets.audit_reads(
        session,
        principal,
        request,
        list({t.model.id: t for t in shown if t.model.id in listed}.values()),
    )
    return items
