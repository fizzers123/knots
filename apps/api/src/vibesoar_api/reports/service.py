"""Security report triage: convert a report into an incident, or close it with a reason.

Both run in one transaction and follow the ``security_report`` workflow of the contract
(``triage -> converted``, ``new | triage -> closed``). The report keeps the requester-facing
result in ``tickets.report_outcome`` (the reason, for i18n) and ``tickets.outcome_text``
(the plain-language reply). Events: one ``ticket.transitioned`` on the report, plus
``ticket.created`` on a new incident or ``security_report.joined`` on an incident it joins,
so every ticket that changes gets exactly one activity entry and one audit record.
"""

from dataclasses import dataclass
from datetime import datetime

from pydantic import JsonValue
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import events, mutations, sla
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_contracts.enums import ErrorCode, TicketType
from vibesoar_contracts.ids import ticket_type_for_id
from vibesoar_contracts.portal import SecurityReportOutcome
from vibesoar_contracts.ticket_details import SecurityReportClose, SecurityReportConvert
from vibesoar_contracts.tickets import InvalidTransitionDetails, TicketCreate
from vibesoar_contracts.workflows import allowed_next_states, is_closed_state, workflow_for
from vibesoar_db.models import Signal as SignalRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import TicketSlaClock as ClockRow
from vibesoar_policy import Action, TicketView, ticket_view
from vibesoar_policy.classification import rank

CONVERTED = "converted"
CLOSED = "closed"
JOINED = "security_report.joined"
"""Event on an existing incident that a report joined."""

STANDARD_OUTCOMES: dict[SecurityReportOutcome, str] = {
    SecurityReportOutcome.CONVERTED_TO_CASE: (
        "Thank you for your report. Our security team is now investigating it."
    ),
    SecurityReportOutcome.NO_THREAT: (
        "Thank you for your report. We checked it and found no threat. "
        "You do not need to do anything else."
    ),
    SecurityReportOutcome.DUPLICATE: (
        "Thank you for your report. Someone reported the same thing already, "
        "and we are handling it there."
    ),
    SecurityReportOutcome.ALREADY_HANDLED: (
        "Thank you for your report. Our security team had already dealt with this."
    ),
    SecurityReportOutcome.MARKETING_OR_SPAM: (
        "Thank you for your report. This was advertising or spam, not an attack. You can delete it."
    ),
    SecurityReportOutcome.OTHER: (
        "Thank you for your report. Our security team reviewed it and closed it."
    ),
}
"""The reply the requester reads when triage gives none. The UI translates by reason."""


@dataclass(frozen=True)
class Conversion:
    report_id: str
    incident_id: str
    created: bool
    signal_ids: list[str]


def _invalid(field: str, message: str) -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_FAILED, message, {"field": field})


async def load_report(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> LoadedTicket:
    """The report, locked, or 404 if it is no report or the caller has no full view."""
    if ticket_type_for_id(ticket_id) is not TicketType.SECURITY_REPORT:
        raise tickets.not_found()
    report = await tickets.require_readable(session, principal, ticket_id, now, for_update=True)
    if ticket_view(principal, report.resource) is not TicketView.FULL:
        raise tickets.not_found()
    return report


def _require_transition(row: TicketRow, to_state: str) -> None:
    allowed = allowed_next_states(row.type, row.state)
    if to_state not in allowed:
        raise ApiError(
            409,
            ErrorCode.INVALID_TRANSITION,
            "Transition not allowed",
            InvalidTransitionDetails(
                from_state=row.state, to_state=to_state, allowed_next_states=allowed
            ).model_dump(mode="json", by_alias=True),
        )


async def _stop_clocks(session: AsyncSession, row: TicketRow, now: datetime) -> list[str]:
    """Mark the open SLA clocks the report's new state meets (as ``transitionTicket``)."""
    initial = workflow_for(row.type).initial_state
    met: list[str] = []
    for clock in await session.scalars(
        select(ClockRow).where(ClockRow.ticket_id == row.id, ClockRow.met_at.is_(None))
    ):
        if sla.stops_clock(clock.name, row.state, initial):
            clock.met_at = now
            clock.breached = now > clock.due_at
            met.append(clock.name)
    return sorted(met)


async def _join_target(
    session: AsyncSession, principal: Principal, incident_id: str, now: datetime
) -> LoadedTicket:
    incident = await tickets.load(session, incident_id, now, for_update=True)
    if incident is None or not tickets.readable(principal, incident):
        raise _invalid("incidentId", "Unknown incident")
    authorize(principal, Action.TICKET_UPDATE, incident.resource)
    if is_closed_state(incident.row.type, incident.row.state):
        raise ApiError(
            409,
            ErrorCode.CONFLICT,
            "The incident is resolved; reopen it or create a new one",
            {"reason": "incident_closed", "state": incident.row.state},
        )
    return incident


async def _move_signals(session: AsyncSession, report_id: str, incident_id: str) -> list[str]:
    """Signals linked to the report now belong to the incident (those the caller sees;
    row level security keeps the others where they are)."""
    moved = await session.scalars(
        update(SignalRow)
        .where(SignalRow.ticket_id == report_id)
        .values(ticket_id=incident_id)
        .returning(SignalRow.id)
    )
    return sorted(str(signal_id) for signal_id in moved)


async def convert(
    session: AsyncSession,
    principal: Principal,
    report_id: str,
    body: SecurityReportConvert,
    now: datetime,
) -> Conversion:
    report = await load_report(session, principal, report_id, now)
    authorize(principal, Action.TICKET_TRANSITION, report.resource)
    row = report.row
    _require_transition(row, CONVERTED)

    if body.incident_id is None:
        title = body.title or row.title
        classification = max(body.classification, row.classification, key=rank)
        incident_id = await mutations.create(
            session,
            principal,
            TicketCreate(
                type=TicketType.INCIDENT,
                title=title,
                description_md=f"Raised from security report {report_id}.",
                priority=body.priority,
                classification=classification,
                assignment_group_id=body.assignment_group_id or row.assignment_group_id,
            ),
            now,
        )
        created = True
    else:
        incident = await _join_target(session, principal, body.incident_id, now)
        incident_id = incident.row.id
        created = False

    signal_ids = await _move_signals(session, report_id, incident_id)
    from_state = row.state
    row.parent_id = incident_id
    row.state = CONVERTED
    row.report_outcome = SecurityReportOutcome.CONVERTED_TO_CASE
    row.outcome_text = body.outcome
    row.updated_at = now
    met = await _stop_clocks(session, row, now)
    payload: dict[str, JsonValue] = {
        "fromState": from_state,
        "toState": CONVERTED,
        "slaMet": list(met),
        "reportOutcome": SecurityReportOutcome.CONVERTED_TO_CASE.value,
        "incidentId": incident_id,
        "incidentCreated": created,
        "signalCount": len(signal_ids),
        **events.note_fields(body.note_md, row.classification),
    }
    events.emit_ticket_event(session, events.TRANSITIONED, row.id, principal.user_id, payload)
    if not created:
        events.emit_ticket_event(
            session,
            JOINED,
            incident_id,
            principal.user_id,
            {
                "verb": "linked the security report",
                "object": report_id,
                "reportId": report_id,
                "signalCount": len(signal_ids),
            },
        )
    await session.flush()
    return Conversion(report_id, incident_id, created, signal_ids)


async def close(
    session: AsyncSession,
    principal: Principal,
    report_id: str,
    body: SecurityReportClose,
    now: datetime,
) -> None:
    report = await load_report(session, principal, report_id, now)
    authorize(principal, Action.TICKET_TRANSITION, report.resource)
    row = report.row
    _require_transition(row, CLOSED)
    from_state = row.state
    row.state = CLOSED
    row.report_outcome = body.reason
    row.outcome_text = body.outcome or STANDARD_OUTCOMES[body.reason]
    row.updated_at = now
    met = await _stop_clocks(session, row, now)
    payload: dict[str, JsonValue] = {
        "fromState": from_state,
        "toState": CLOSED,
        "slaMet": list(met),
        "reportOutcome": body.reason.value,
        **events.note_fields(body.note_md, row.classification),
    }
    events.emit_ticket_event(session, events.TRANSITIONED, row.id, principal.user_id, payload)
    await session.flush()
