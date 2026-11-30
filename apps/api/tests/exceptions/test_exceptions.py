"""getExceptionDetails and updateExceptionDetails: 12-month limit, reminder, locking."""

from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Priority, TicketType
from vibesoar_contracts.ticket_details import ExceptionDetails
from vibesoar_db.models import Ticket

from .conftest import (
    EXCEPTION,
    FINDING,
    INCIDENT,
    NOW,
    VULN,
    Caller,
    assert_one_entry_and_record_each,
    outbox_count,
    outbox_since,
    system_ticket,
)

NEW_EXCEPTION = "SEC-EXC-48601"


async def _new_exception(session: AsyncSession, state: str = "requested") -> None:
    session.add(
        Ticket(
            id=NEW_EXCEPTION,
            type=TicketType.SECURITY_EXCEPTION,
            title="Unsupported Java on a reporting server",
            state=state,
            priority=Priority.MEDIUM,
            classification="internal",
            assignment_group_id="grc",
            created_at=NOW - timedelta(days=1),
        )
    )
    await session.flush()


def _first_details(expires: datetime) -> dict[str, object]:
    return {
        "riskOwnerId": "pfrei",
        "riskStatement": "Reporting server runs Java 8 until the vendor upgrade.",
        "compensatingControls": [{"description": "No inbound internet", "controlId": "net-seg"}],
        "expiresAt": expires.isoformat(),
        "coveredTicketIds": [VULN],
    }


async def test_get_details(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("agrc")
    response = await client.get(f"/exceptions/{EXCEPTION}")
    assert response.status_code == 200, response.text
    details = ExceptionDetails.model_validate(response.json())
    assert details.reminder_at == details.expires_at - timedelta(days=30)
    assert details.covered_ticket_ids == [VULN]


async def test_first_update_records_the_details(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("agrc")
    await _new_exception(session)
    assert (await client.get(f"/exceptions/{NEW_EXCEPTION}")).status_code == 404
    partial = await client.patch(f"/exceptions/{NEW_EXCEPTION}", json={"riskOwnerId": "pfrei"})
    assert partial.status_code == 409
    assert partial.json()["details"]["reason"] == "details_missing"

    before = await outbox_count(session)
    expires = datetime(2027, 6, 30, tzinfo=UTC)
    response = await client.patch(f"/exceptions/{NEW_EXCEPTION}", json=_first_details(expires))
    assert response.status_code == 200, response.text
    details = ExceptionDetails.model_validate(response.json())
    assert details.reminder_at == expires - timedelta(days=30)
    assert details.requested_at == NOW - timedelta(days=1)
    assert (await system_ticket(session, NEW_EXCEPTION)).due_at == expires
    [event] = await outbox_since(session, before)
    assert (event.event_type, event.payload["detailsCreated"]) == (
        "security_exception.updated",
        True,
    )
    await assert_one_entry_and_record_each(session, [event])


async def test_expiry_at_most_12_months_and_in_the_future(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("agrc")
    await _new_exception(session)
    too_late = NOW - timedelta(days=1) + timedelta(days=370)
    response = await client.patch(f"/exceptions/{NEW_EXCEPTION}", json=_first_details(too_late))
    assert response.status_code == 422
    past = await client.patch(
        f"/exceptions/{NEW_EXCEPTION}", json=_first_details(NOW - timedelta(hours=1))
    )
    assert past.status_code == 422


async def test_covered_items_are_readable_vulnerabilities_or_findings(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("agrc")
    await _new_exception(session)
    body = _first_details(datetime(2027, 3, 1, tzinfo=UTC))
    for covered in ([INCIDENT], ["SEC-VUL-99999"], [NEW_EXCEPTION]):
        response = await client.patch(
            f"/exceptions/{NEW_EXCEPTION}", json={**body, "coveredTicketIds": covered}
        )
        assert response.status_code == 422, covered
    ok = await client.patch(
        f"/exceptions/{NEW_EXCEPTION}", json={**body, "coveredTicketIds": [VULN, FINDING]}
    )
    assert ok.status_code == 200, ok.text


async def test_an_approved_exception_can_only_be_narrowed(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("agrc")
    longer = await client.patch(
        f"/exceptions/{EXCEPTION}", json={"expiresAt": "2027-02-01T00:00:00Z"}
    )
    assert longer.status_code == 409
    assert longer.json()["details"]["fields"] == ["expiresAt"]
    wider = await client.patch(
        f"/exceptions/{EXCEPTION}", json={"coveredTicketIds": [VULN, FINDING]}
    )
    assert wider.status_code == 409
    statement = await client.patch(f"/exceptions/{EXCEPTION}", json={"riskStatement": "Other."})
    assert statement.status_code == 409

    shorter = await client.patch(
        f"/exceptions/{EXCEPTION}",
        json={"expiresAt": "2026-11-15T00:00:00Z", "riskOwnerId": "agrc", "coveredTicketIds": []},
    )
    assert shorter.status_code == 200, shorter.text
    details = ExceptionDetails.model_validate(shorter.json())
    assert details.reminder_at == datetime(2026, 10, 16, tzinfo=UTC)
    assert details.covered_ticket_ids == []


async def test_closed_exceptions_are_final(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("agrc")
    revoked = await client.post(f"/tickets/{EXCEPTION}/transitions", json={"toState": "revoked"})
    assert revoked.status_code == 200, revoked.text
    response = await client.patch(f"/exceptions/{EXCEPTION}", json={"riskOwnerId": "agrc"})
    assert response.status_code == 409


async def test_outsiders_cannot_read_or_change(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("jmeier")
    assert (await client.get(f"/exceptions/{EXCEPTION}")).status_code == 404
    caller.use("lmeier")
    response = await client.patch(f"/exceptions/{EXCEPTION}", json={"riskOwnerId": "agrc"})
    assert response.status_code in {403, 404}


async def _requested_by_agrc(client: httpx.AsyncClient) -> str:
    created = await client.post(
        "/tickets",
        json={
            "type": "security_exception",
            "title": "Unsupported Java on a reporting server",
            "priority": "medium",
            "assignmentGroupId": "grc",
        },
    )
    assert created.status_code == 201, created.text
    return str(created.json()["id"])


async def test_an_exception_is_approved_through_four_eyes_only(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A plain transition cannot approve or reject, and the requester cannot decide."""
    caller.use("agrc")
    ticket_id = await _requested_by_agrc(client)
    expires = NOW + timedelta(days=180)
    recorded = await client.patch(f"/exceptions/{ticket_id}", json=_first_details(expires))
    assert recorded.status_code == 200, recorded.text
    moved = await client.post(f"/tickets/{ticket_id}/transitions", json={"toState": "assessing"})
    assert moved.status_code == 200, moved.text
    for target in ("approved", "rejected"):
        plain = await client.post(f"/tickets/{ticket_id}/transitions", json={"toState": target})
        assert plain.status_code == 409, target
        assert plain.json()["details"]["allowedNextStates"] == []
    own = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
    assert own.status_code == 403

    caller.use("rhuber")
    before = await outbox_count(session)
    decided = await client.post(
        f"/tickets/{ticket_id}/decision", json={"decision": "approve", "noteMd": "Accepted."}
    )
    assert decided.status_code == 200, decided.text
    assert (await system_ticket(session, ticket_id)).state == "approved"
    [event] = await outbox_since(session, before)
    assert (event.event_type, event.payload["toState"]) == ("ticket.decided", "approved")
    await assert_one_entry_and_record_each(session, [event])
    caller.use("agrc")
    details = ExceptionDetails.model_validate((await client.get(f"/exceptions/{ticket_id}")).json())
    assert details.approved_at is not None
    assert details.approved_at >= details.requested_at


async def test_an_exception_without_details_cannot_be_approved(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("agrc")
    ticket_id = await _requested_by_agrc(client)
    moved = await client.post(f"/tickets/{ticket_id}/transitions", json={"toState": "assessing"})
    assert moved.status_code == 200, moved.text
    caller.use("rhuber")
    early = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
    assert early.status_code == 409
    assert early.json()["details"]["reason"] == "details_missing"
    rejected = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "reject"})
    assert rejected.status_code == 200, rejected.text
    assert (await system_ticket(session, ticket_id)).state == "rejected"
