"""Turn the scenario data into table rows, in foreign-key order. Pure, no database."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel
from sqlalchemy import func

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ApprovalSubjectType
from vibesoar_contracts.workflows import is_closed_state, workflow_for
from vibesoar_db.models import (
    ActivityEntry,
    AdvisoryApplicabilityRow,
    Approval,
    AssignmentGroup,
    AutomationRule,
    Base,
    BreachAssessmentRevision,
    BreachDraftRow,
    BreachNoticeRow,
    BreachRow,
    Edge,
    Entity,
    EntityAlias,
    ExceptionDetailsRow,
    FindingDetailsRow,
    GroupMember,
    InsiderCaseRecord,
    InsiderReveal,
    OutboxEvent,
    Provenance,
    ReportingObligation,
    ReportSubmission,
    Service,
    ServiceInstance,
    ShiftHandover,
    Signal,
    SlaPolicy,
    StepProvider,
    Tag,
    Ticket,
    TicketService,
    TicketSlaClock,
    TicketTag,
    TicketWatcher,
    User,
)
from vibesoar_db.seed.demo import (
    breaches,
    cases,
    graph,
    insider,
    intel,
    inventory,
    live,
    operations,
    org,
    remediation,
    reporting,
    tags,
    tickets,
)
from vibesoar_db.seed.demo.model import (
    SEEDED_AT,
    SYSTEM_ACTOR,
    Replay,
    SeedEntity,
    SeedTicket,
    alias_key,
    clocks,
    demo_uuid,
    replay,
)

type Row = dict[str, object]

SEED_VERSION = 3
"""1: VS-041. 2: KN-030, the bank in motion. 3: LV-020, history only (``live``); a re-seed
records one more ``seed.applied``."""

type Scope = Literal["history", "catalog"]
"""``history``: what ``vs-db seed demo`` writes (work items below ``live.LIVE_START``,
tagged ``migrated-history``). ``catalog``: every work item the catalogue defines, for the
data tests of the definitions the live demo and its operators follow."""

ENTITIES: tuple[SeedEntity, ...] = (
    *graph.ENTITIES,
    *inventory.HOST_ENTITIES,
    *cases.CASE_ENTITIES,
)
"""Every seeded entity: the SEC-INC-48213 graph, the CMDB hosts the work items name and
the indicators of the new cases."""


@dataclass(frozen=True)
class TableRows:
    """Rows for one table and what happens when a row already exists.

    ``update`` empty means ``ON CONFLICT DO NOTHING``: the row is only filled in when it
    is missing, so work done during a demo (states, comments, decisions) is kept.
    Otherwise the listed columns are reset to the seed's values (reference data).
    """

    model: type[Base]
    conflict: tuple[str, ...]
    rows: list[Row]
    update: tuple[str, ...] = field(default=())


def selected_tickets(scope: Scope = "history") -> tuple[SeedTicket, ...]:
    return live.HISTORY if scope == "history" else tickets.TICKETS


def selected_entities(scope: Scope = "history") -> tuple[SeedEntity, ...]:
    """The indicators of the live cases are left to live ingest (``ensure_entities``)."""
    if scope == "catalog":
        return ENTITIES
    case_ids = {e.id for e in cases.CASE_ENTITIES}
    return tuple(e for e in ENTITIES if e.id not in case_ids)


def updated_at(ticket: SeedTicket, result: Replay) -> datetime | None:
    """The work item's ``updatedAt`` as the product leaves it (AN-111): the latest event
    that moves it (:func:`~vibesoar_db.seed.demo.model.moves_ticket`) or its team tags,
    ``None`` when neither happened after its creation."""
    moved = [t for t in (result.updated_at, tags.tagged_at(ticket.id, ticket.created_at)) if t]
    return max(moved, default=None)


def _ordered_tickets(chosen: tuple[SeedTicket, ...]) -> list[SeedTicket]:
    """Parents before children."""
    done: set[str] = set()
    ordered: list[SeedTicket] = []
    pending = list(chosen)
    while pending:
        ready = [t for t in pending if t.parent is None or t.parent in done]
        if not ready:
            msg = "ticket parents form a cycle or name an unknown ticket"
            raise ValueError(msg)
        for ticket in ready:
            ordered.append(ticket)
            done.add(ticket.id)
            pending.remove(ticket)
    return ordered


def build(scope: Scope = "history") -> list[TableRows]:
    chosen = selected_tickets(scope)
    kept = {t.id for t in chosen}
    entities = selected_entities(scope)
    users = {u.id: u.display_name for u in org.USERS}
    group_names = {g.id: g.name for g in org.GROUPS}
    policies = {p.id: p for p in org.SLA_POLICIES}

    ticket_rows: list[Row] = []
    clock_rows: list[Row] = []
    approval_rows: list[Row] = []
    activity_rows: list[Row] = []
    for ticket in _ordered_tickets(chosen):
        result = replay(ticket, users, group_names)
        ticket_rows.append(
            {
                "id": ticket.id,
                "type": ticket.type,
                "title": ticket.title,
                "description_md": ticket.description_md,
                "state": result.state,
                "priority": ticket.priority,
                "classification": ticket.classification,
                "cid_fields": list(ticket.cid_fields),
                "assignment_group_id": result.group,
                "assignee_id": result.assignee,
                "requester_id": ticket.requester,
                "created_by": ticket.created_by,
                "parent_id": ticket.parent,
                "sla_policy_id": ticket.sla_policy_id,
                "discovered_at": ticket.discovered_at,
                "created_at": ticket.created_at,
                "updated_at": updated_at(ticket, result),
                "closed_at": (
                    result.state_since if is_closed_state(ticket.type, result.state) else None
                ),
                "due_at": ticket.due_at,
                "source": ticket.source,
                "requested_for_id": ticket.requested_for,
                "outcome_text": ticket.outcome_text,
                "report_outcome": ticket.report_outcome,
            }
        )
        initial = workflow_for(ticket.type).initial_state
        targets = () if ticket.sla_policy_id is None else policies[ticket.sla_policy_id].targets
        for clock in clocks(ticket.created_at, targets, result.states, initial):
            clock_rows.append(
                {
                    "ticket_id": ticket.id,
                    "name": clock.name,
                    "due_at": clock.due_at,
                    "met_at": clock.met_at,
                    "breached": clock.breached,
                }
            )
        approval_rows.extend(_approval_rows(ticket, result))
        for index, entry in enumerate(result.entries):
            activity_rows.append(
                {
                    "id": demo_uuid(ticket.id, "activity", str(index)),
                    "ticket_id": ticket.id,
                    "kind": entry.kind,
                    "actor_id": entry.actor,
                    "via": entry.via,
                    "text_md": entry.text_md,
                    "entity_ref": entry.entity_ref,
                    "event_ref": None,
                    "classification": ticket.classification,
                    "contains_cid": False,
                    "visibility": entry.visibility,
                    "version": 1,
                    "created_at": entry.at,
                }
            )

    breach_rows = breaches.rows(kept)
    insider_rows = insider.rows(kept)
    alias_rows: list[Row] = []
    for entity in entities:
        keys = {entity.id} | {alias_key(entity.kind, a) for a in entity.aliases}
        alias_rows.extend(
            {"alias": key, "entity_id": entity.id, "source": "seed"} for key in sorted(keys)
        )

    return [
        TableRows(
            User,
            ("id",),
            [
                {
                    "id": u.id,
                    "display_name": u.display_name,
                    "roles": [r.value for r in u.roles],
                    "active": u.active,
                    "manager_id": u.manager,
                    "created_at": SEEDED_AT,
                }
                for u in org.USERS
            ],
            update=("display_name", "roles", "active", "manager_id"),
        ),
        TableRows(
            AssignmentGroup,
            ("id",),
            [
                {"id": g.id, "name": g.name, "capability": g.capability, "topic": g.topic}
                for g in org.GROUPS
            ],
            update=("name", "capability", "topic"),
        ),
        TableRows(
            GroupMember,
            ("group_id", "user_id"),
            [{"group_id": g.id, "user_id": m} for g in org.GROUPS for m in g.members],
        ),
        TableRows(
            SlaPolicy,
            ("id",),
            [
                {
                    "id": p.id,
                    "name": p.name,
                    "priority": p.priority,
                    "targets": {"targets": [t.as_json() for t in p.targets]},
                }
                for p in org.SLA_POLICIES
            ],
            update=("name", "priority", "targets"),
        ),
        TableRows(
            StepProvider,
            ("capability", "step"),
            [
                {"capability": s.capability, "step": s.step, "provider": s.provider}
                for s in org.STEP_PROVIDERS
            ],
            update=("provider",),
        ),
        TableRows(Tag, ("id",), tags.tag_rows()),
        TableRows(
            Entity,
            ("id",),
            [
                {
                    "id": e.id,
                    "kind": e.kind,
                    "display_name": e.display_name,
                    "attributes": e.attributes,
                    "sources": list(e.sources),
                    "updated_at": SEEDED_AT,
                }
                for e in entities
            ],
        ),
        TableRows(EntityAlias, ("alias",), alias_rows),
        TableRows(
            Edge,
            ("from_id", "to_id", "kind"),
            [
                {"from_id": e.from_id, "to_id": e.to_id, "kind": e.kind, "sources": list(e.sources)}
                for e in graph.EDGES
            ],
        ),
        *_inventory_tables(),
        TableRows(Ticket, ("id",), ticket_rows),
        TableRows(
            TicketTag,
            ("ticket_id", "tag_id"),
            [
                *tags.ticket_tag_rows({t.id: t.created_at for t in chosen}),
                *(_migrated_history_rows(chosen) if scope == "history" else []),
            ],
        ),
        *_ticket_detail_tables(chosen, kept),
        TableRows(BreachRow, ("ticket_id",), breach_rows.breaches),
        TableRows(BreachAssessmentRevision, ("id",), breach_rows.revisions),
        TableRows(BreachDraftRow, ("id",), breach_rows.drafts),
        TableRows(BreachNoticeRow, ("id",), breach_rows.notices),
        TableRows(InsiderCaseRecord, ("ticket_id",), insider_rows.cases),
        TableRows(InsiderReveal, ("id",), insider_rows.reveals),
        TableRows(TicketSlaClock, ("ticket_id", "name"), clock_rows),
        TableRows(
            Approval,
            ("id",),
            [*approval_rows, *breach_rows.approvals, *insider_rows.approvals],
        ),
        TableRows(ActivityEntry, ("id",), activity_rows),
        TableRows(
            Provenance,
            ("object_id",),
            [
                {
                    "object_id": p.object_id,
                    "request_ticket_id": p.request_ticket_id,
                    "business_owner_id": p.business_owner_id,
                    "technical_owner_group_id": p.technical_owner_group_id,
                    "reason": p.reason,
                    "next_review_at": p.next_review_at,
                }
                for p in graph.PROVENANCE
                if p.request_ticket_id is None or p.request_ticket_id in kept
            ],
        ),
        TableRows(
            ReportingObligation,
            ("ticket_id", "regime_id"),
            [
                {
                    "ticket_id": o.ticket_id,
                    "regime_id": o.regime_id,
                    "assessment": o.assessment,
                    "classified_at": o.classified_at,
                }
                for o in (*reporting.OBLIGATIONS, *breaches.OBLIGATIONS)
                if o.ticket_id in kept
            ],
        ),
        TableRows(
            ReportSubmission,
            ("id",),
            [
                {
                    "id": _submission_id(s, SUBMISSIONS[:index]),
                    "ticket_id": s.ticket_id,
                    "regime_id": s.regime_id,
                    "rule_id": s.rule_id,
                    "submitted_at": s.submitted_at,
                    "submitted_by": s.submitted_by,
                    "authority_reference": s.authority_reference,
                }
                for index, s in enumerate(SUBMISSIONS)
                if s.ticket_id in kept
            ],
        ),
        *_operations_tables(scope, kept),
        TableRows(
            OutboxEvent,
            ("event_id",),
            [
                {
                    "event_id": demo_uuid("outbox", "seed.applied", str(SEED_VERSION)),
                    "event_type": "seed.applied",
                    "aggregate_type": "seed",
                    "aggregate_id": "demo",
                    "actor_id": SYSTEM_ACTOR,
                    "payload": {
                        "scenario": "demo",
                        "version": SEED_VERSION,
                        "tickets": len(ticket_rows),
                        "entities": len(entities),
                    },
                    "activity_processed_at": func.now(),
                }
            ],
        ),
    ]


SUBMISSIONS: tuple[reporting.SeedSubmission, ...] = (
    *reporting.SUBMISSIONS,
    *breaches.SUBMISSIONS,
)
"""Every seeded submission: the incidents' regimes and the breaches' (AN-015)."""


def highest_ticket_number() -> int:
    """The highest number the seed writes (below ``live.LIVE_START``)."""
    return max(t.number for t in live.HISTORY)


def _migrated_history_rows(chosen: tuple[SeedTicket, ...]) -> list[Row]:
    """The system tag ``migrated-history`` on every seeded work item: set by KNOTS in
    system scope (``added_by`` empty), at the time of the import."""
    return [
        {
            "ticket_id": t.id,
            "tag_id": live.MIGRATED_HISTORY,
            "added_by": None,
            "added_at": func.now(),
        }
        for t in chosen
    ]


def _submission_id(
    submission: reporting.SeedSubmission, earlier: tuple[reporting.SeedSubmission, ...]
) -> UUID:
    """One id per submission. A rule submitted again (a second DORA intermediate report)
    adds its reference, so the first submission of every rule keeps its VS-041 id."""
    parts = [submission.ticket_id, "submission", submission.regime_id, submission.rule_id]
    key = (submission.ticket_id, submission.regime_id, submission.rule_id)
    if any((e.ticket_id, e.regime_id, e.rule_id) == key for e in earlier):
        parts.append(submission.authority_reference)
    return demo_uuid(*parts)


def _approval_rows(ticket: SeedTicket, result: Replay) -> list[Row]:
    """Decided steps, plus a pending row for every undecided step of a routed request
    that waits for approval (``assigned_to``, as the staff portal routes them)."""
    if (result.approvals or ticket.step_assignees) and ticket.requester is None:
        msg = f"{ticket.id}: a ticket with approvals needs a requester"
        raise ValueError(msg)
    requester = ticket.requester
    routed = ticket.step_assignees

    def assigned(step: int) -> str | None:
        return routed[step - 1] if step <= len(routed) else None

    rows: list[Row] = [
        {
            "id": demo_uuid(ticket.id, "approval", str(approval.step)),
            "subject_type": ApprovalSubjectType.TICKET,
            "subject_id": ticket.id,
            "step": approval.step,
            "requested_by": requester,
            "approver_group_id": approval.approver_group,
            "approver_id": approval.approver,
            "assigned_to": assigned(approval.step),
            "decision": approval.decision,
            "note": approval.note,
            "created_at": approval.requested_at,
            "decided_at": approval.decided_at,
        }
        for approval in result.approvals
    ]
    if result.state == "waiting_for_approval":
        decided = {a.step for a in result.approvals}
        rows.extend(
            {
                "id": demo_uuid(ticket.id, "approval", str(step)),
                "subject_type": ApprovalSubjectType.TICKET,
                "subject_id": ticket.id,
                "step": step,
                "requested_by": requester,
                "approver_group_id": None,
                "approver_id": None,
                "assigned_to": assignee,
                "decision": None,
                "note": "",
                "created_at": result.waiting_since,
                "decided_at": None,
            }
            for step, assignee in enumerate(routed, start=1)
            if step not in decided
        )
    return rows


def _json(model: BaseModel) -> dict[str, JsonValue]:
    """A contract model as stored JSON (camelCase, JSON types)."""
    dumped: dict[str, JsonValue] = model.model_dump(mode="json")
    return dumped


def _inventory_tables() -> list[TableRows]:
    """Services and instances as the first CMDB sync writes them (see ``inventory``)."""
    return [
        TableRows(
            Service,
            ("id",),
            [
                {
                    "id": s.id,
                    "name": s.name,
                    "description": s.description,
                    "criticality": s.criticality,
                    "data_classification": s.classification,
                    "owner_id": s.owner,
                    "business_unit": s.business_unit,
                    "source": inventory.CMDB,
                    "synced_at": func.now(),
                }
                for s in inventory.SERVICES
            ],
        ),
        TableRows(
            ServiceInstance,
            ("id",),
            [
                {
                    "id": s.instance_id(environment),
                    "service_id": s.id,
                    "environment": environment,
                    "name": f"{s.name} {environment.value}",
                    "synced_at": func.now(),
                }
                for s in inventory.SERVICES
                for environment in s.environments
            ],
        ),
    ]


def _ticket_detail_tables(chosen: tuple[SeedTicket, ...], kept: set[str]) -> list[TableRows]:
    watcher_rows: list[Row] = []
    service_rows: list[Row] = []
    for ticket in chosen:
        watcher_rows.extend(
            {"ticket_id": ticket.id, "user_id": user, "created_at": ticket.created_at}
            for user in ticket.watchers
        )
        service_rows.extend(
            {"ticket_id": ticket.id, "service_id": service} for service in ticket.service_ids
        )
    return [
        TableRows(TicketWatcher, ("ticket_id", "user_id"), watcher_rows),
        TableRows(TicketService, ("ticket_id", "service_id"), service_rows),
        TableRows(
            FindingDetailsRow,
            ("ticket_id",),
            [
                {
                    "ticket_id": f.ticket_id,
                    "source": f.source,
                    "authority": f.authority,
                    "reference": f.reference,
                    "remediation_owner_id": f.remediation_owner_id,
                    "due_at": f.due_at,
                    "evidence_refs": [_json(e) for e in f.evidence_refs],
                }
                for f in remediation.FINDING_DETAILS
                if f.ticket_id in kept
            ],
        ),
        TableRows(
            ExceptionDetailsRow,
            ("ticket_id",),
            [
                {
                    "ticket_id": e.ticket_id,
                    "risk_owner_id": e.risk_owner_id,
                    "risk_statement": e.risk_statement,
                    "compensating_controls": [_json(c) for c in e.compensating_controls],
                    "requested_at": e.requested_at,
                    "approved_at": e.approved_at,
                    "expires_at": e.expires_at,
                    "reminder_at": e.reminder_at,
                    "covered_ticket_ids": [c for c in e.covered_ticket_ids if c in kept],
                }
                for e in remediation.EXCEPTION_DETAILS
                if e.ticket_id in kept
            ],
        ),
        TableRows(
            AdvisoryApplicabilityRow,
            ("ticket_id",),
            [
                {
                    "ticket_id": a.ticket_id,
                    "status": a.status,
                    "checked_at": a.checked_at,
                    "criteria": list(a.criteria),
                    "matched_service_ids": list(a.matched_service_ids),
                    "matched_host_ids": list(a.matched_host_ids),
                    "message": a.message,
                }
                for a in intel.APPLICABILITY
                if a.ticket_id in kept
            ],
        ),
    ]


def _operations_tables(scope: Scope, kept: set[str]) -> list[TableRows]:
    handovers = live.history_handovers() if scope == "history" else operations.HANDOVERS
    return [
        TableRows(
            Signal,
            ("id",),
            [
                {
                    "id": demo_uuid("signal", s.source_id, s.external_id),
                    "source_id": s.source_id,
                    "external_id": s.external_id,
                    "kind": s.kind,
                    "severity": s.severity,
                    "title": s.title,
                    "observed_at": s.observed_at,
                    "received_at": s.received_at,
                    "entity_refs": list(s.entity_refs),
                    "ticket_id": s.ticket_id,
                    "disposition": s.disposition,
                    "classification": s.classification,
                }
                for s in operations.SIGNALS
                if s.ticket_id is None or s.ticket_id in kept
            ],
        ),
        TableRows(
            AutomationRule,
            ("id",),
            [
                {
                    "id": a.id,
                    "name": a.name,
                    "description": a.description,
                    "trigger": _json(a.trigger),
                    "conditions": [_json(c) for c in a.conditions],
                    "playbook_id": a.playbook_id,
                    "input_bindings": dict(a.input_bindings),
                    "enabled": a.enabled_by is not None,
                    "requires_approval": a.requires_approval,
                    "max_risk_class": a.max_risk_class,
                    "enable_requested_by": a.requested_by,
                    "enable_requested_at": a.requested_at,
                    "enabled_by": a.enabled_by,
                    "enabled_at": a.enabled_at,
                    "created_at": a.created_at,
                    "updated_at": a.updated_at,
                }
                for a in operations.AUTOMATIONS
            ],
        ),
        TableRows(
            ShiftHandover,
            ("id",),
            [
                {
                    "id": demo_uuid("handover", h.team, h.shift_start.isoformat()),
                    "team_id": h.team,
                    "shift_start": h.shift_start,
                    "shift_end": h.shift_end,
                    "author_id": h.author,
                    "notes_md": h.notes_md,
                    "open_items": [_json(i) for i in h.items],
                    "acknowledged_by": h.acknowledged_by,
                    "acknowledged_at": h.acknowledged_at,
                    "created_at": h.shift_end,
                }
                for h in handovers
            ],
        ),
    ]
