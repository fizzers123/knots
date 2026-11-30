"""convertSecurityReport and closeSecurityReport: workflow, policy, signals, outcome, events."""

import httpx
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.reports.service import STANDARD_OUTCOMES
from vibesoar_contracts.portal import SecurityReportOutcome
from vibesoar_contracts.ticket_details import SecurityReportConversion
from vibesoar_contracts.tickets import Ticket
from vibesoar_db.models import Signal

from .conftest import (
    INCIDENT,
    NEW_REPORT,
    REPORT,
    RESOLVED_INCIDENT,
    SIGNAL_ID,
    Caller,
    _system,
    assert_one_entry_and_record_each,
    outbox_count,
    outbox_since,
    system_ticket,
)

OUTCOME = "Thank you. This was a phishing attempt and we are investigating it."


async def _signal_ticket(session: AsyncSession) -> str | None:
    [ticket_id] = await _system(session, select(Signal.ticket_id).where(Signal.id == SIGNAL_ID))
    return ticket_id


async def test_convert_creates_an_incident_and_moves_the_signals(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    response = await client.post(
        f"/security-reports/{REPORT}/conversion",
        json={
            "title": "Phishing with invoice ZIP",
            "priority": "high",
            "noteMd": "Same campaign as last week.",
            "outcome": OUTCOME,
        },
    )
    assert response.status_code == 201, response.text
    result = SecurityReportConversion.model_validate(response.json())
    assert result.created is True
    assert result.report_id == REPORT
    assert result.signal_ids == [str(SIGNAL_ID)]
    assert result.incident.type.value == "incident"
    assert result.incident.state == "new"
    assert result.incident.assignment_group_id == "soc-l1"

    report = await system_ticket(session, REPORT)
    assert (report.state, report.parent_id) == ("converted", result.incident.id)
    assert report.report_outcome is SecurityReportOutcome.CONVERTED_TO_CASE
    assert report.outcome_text == OUTCOME
    assert report.closed_at is not None
    assert await _signal_ticket(session) == result.incident.id

    emitted = await outbox_since(session, before)
    assert [(e.event_type, e.aggregate_id) for e in emitted] == [
        ("ticket.created", result.incident.id),
        ("ticket.transitioned", REPORT),
    ]
    payload = emitted[1].payload
    assert payload["toState"] == "converted"
    assert payload["incidentId"] == result.incident.id
    assert payload["signalCount"] == 1
    assert OUTCOME not in str(payload)
    await assert_one_entry_and_record_each(session, emitted)


async def test_convert_joins_an_existing_incident(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    response = await client.post(
        f"/security-reports/{REPORT}/conversion",
        json={"incidentId": INCIDENT, "outcome": OUTCOME},
    )
    assert response.status_code == 201, response.text
    result = SecurityReportConversion.model_validate(response.json())
    assert (result.created, result.incident.id) == (False, INCIDENT)
    assert (await system_ticket(session, REPORT)).parent_id == INCIDENT
    assert await _signal_ticket(session) == INCIDENT
    emitted = await outbox_since(session, before)
    assert [(e.event_type, e.aggregate_id) for e in emitted] == [
        ("ticket.transitioned", REPORT),
        ("security_report.joined", INCIDENT),
    ]
    await assert_one_entry_and_record_each(session, emitted)


async def test_convert_rejects_a_resolved_or_unknown_incident(client: httpx.AsyncClient) -> None:
    resolved = await client.post(
        f"/security-reports/{REPORT}/conversion",
        json={"incidentId": RESOLVED_INCIDENT, "outcome": OUTCOME},
    )
    assert resolved.status_code == 409
    unknown = await client.post(
        f"/security-reports/{REPORT}/conversion",
        json={"incidentId": "SEC-INC-99999", "outcome": OUTCOME},
    )
    assert unknown.status_code == 422


async def test_convert_follows_the_workflow(client: httpx.AsyncClient) -> None:
    """``new -> converted`` is no transition of the contract: triage first."""
    response = await client.post(
        f"/security-reports/{NEW_REPORT}/conversion", json={"title": "Case", "outcome": OUTCOME}
    )
    assert response.status_code == 409
    assert response.json()["code"] == "invalid_transition"
    assert response.json()["details"]["allowedNextStates"] == ["triage", "closed"]


async def test_convert_validates_the_body(client: httpx.AsyncClient) -> None:
    no_title = await client.post(f"/security-reports/{REPORT}/conversion", json={"outcome": "x"})
    assert no_title.status_code == 422
    both = await client.post(
        f"/security-reports/{REPORT}/conversion",
        json={"incidentId": INCIDENT, "title": "x", "outcome": "x"},
    )
    assert both.status_code == 422


async def test_close_with_a_reason_and_the_standard_outcome(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    response = await client.post(
        f"/security-reports/{NEW_REPORT}/closure",
        json={"reason": "marketing_or_spam", "noteMd": "Newsletter."},
    )
    assert response.status_code == 200, response.text
    assert Ticket.model_validate(response.json()).state == "closed"
    report = await system_ticket(session, NEW_REPORT)
    assert report.report_outcome is SecurityReportOutcome.MARKETING_OR_SPAM
    assert report.outcome_text == STANDARD_OUTCOMES[SecurityReportOutcome.MARKETING_OR_SPAM]
    [event] = await outbox_since(session, before)
    assert (event.event_type, event.payload["toState"]) == ("ticket.transitioned", "closed")
    assert event.payload["reportOutcome"] == "marketing_or_spam"
    await assert_one_entry_and_record_each(session, [event])

    again = await client.post(f"/security-reports/{NEW_REPORT}/closure", json={"reason": "other"})
    assert again.status_code == 409


async def test_close_keeps_a_given_outcome(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    response = await client.post(
        f"/security-reports/{REPORT}/closure",
        json={"reason": "no_threat", "outcome": "We checked the mail: it is safe."},
    )
    assert response.status_code == 200
    assert (await system_ticket(session, REPORT)).outcome_text == "We checked the mail: it is safe."


async def test_close_cannot_claim_a_conversion(client: httpx.AsyncClient) -> None:
    response = await client.post(
        f"/security-reports/{REPORT}/closure", json={"reason": "converted_to_case"}
    )
    assert response.status_code == 422


async def test_requester_and_other_teams_cannot_triage(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The employee who raised the report has the requester view only; another team may
    not transition it."""
    caller.use("jmeier")
    as_requester = await client.post(
        f"/security-reports/{REPORT}/closure", json={"reason": "no_threat"}
    )
    assert as_requester.status_code == 404
    caller.use("agrc")
    other_team = await client.post(f"/security-reports/{REPORT}/closure", json={"reason": "other"})
    assert other_team.status_code in {403, 404}


async def test_not_a_report_answers_404(client: httpx.AsyncClient) -> None:
    response = await client.post(f"/security-reports/{INCIDENT}/closure", json={"reason": "other"})
    assert response.status_code == 404


async def test_requests_run_as_app_rw(session: AsyncSession) -> None:
    assert await session.scalar(text("SELECT current_user")) == "app_rw"
