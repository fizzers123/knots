"""KN-033: the staff portal's boundary for every free-text and every create route
(threat model KT-P2, KT-P3, KT-P5): client data refused everywhere and never echoed or
stored, no mass assignment, enumeration answers that say nothing."""

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import Ticket

from .conftest import Caller, as_system, outbox_count, outbox_since

IBAN = "CH93 0076 2011 6238 5295 7"
REPORT = {
    "category": "phishing_mail",
    "occurredAt": "2026-10-30T07:25:00Z",
    "affected": ["my_mail"],
    "description": "I opened the attachment of an invoice mail.",
}
ACCESS = {
    "forUserId": "jmeier",
    "entitlementId": "payments-viewer",
    "startsAt": "2026-11-02T07:00:00Z",
    "endsAt": "2027-04-30T17:00:00Z",
    "justification": "Read the payment status for the month-end report.",
}
FIREWALL = {
    "sourceId": "zone:vendor-maintenance",
    "destinationId": "service_instance:at-1402",
    "service": "ssh",
    "environment": "TEST",
    "temporaryUntil": "2026-11-06T18:00:00Z",
    "justification": "Vendor maintenance window for the Vendor portal TEST upgrade.",
}
ROUTES = (
    ("/portal/security-reports", REPORT, "description"),
    ("/portal/access-requests", ACCESS, "justification"),
    ("/portal/firewall-requests", FIREWALL, "justification"),
)


async def _tickets(session: AsyncSession) -> int:
    [count] = await as_system(session, select(func.count()).select_from(Ticket))
    return int(count)


@pytest.mark.parametrize(("path", "body", "free_text"), ROUTES)
async def test_client_data_in_any_portal_free_text_is_refused_and_never_kept(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    path: str,
    body: dict[str, object],
    free_text: str,
) -> None:
    """The same body without the IBAN goes through: the refusal was the client data."""
    caller.use("jmeier")
    tickets, events = await _tickets(session), await outbox_count(session)
    response = await client.post(path, json=body | {free_text: f"Refund to {IBAN} today"})
    assert response.status_code == 422
    assert response.json()["details"] == {"field": free_text, "reason": "possible_client_data"}
    assert "6238" not in response.text
    assert await _tickets(session) == tickets
    assert all("6238" not in str(e.payload) for e in await outbox_since(session, events))
    assert (await client.post(path, json=body)).status_code == 201


SMUGGLED = {
    "priority": "critical",
    "assignmentGroupId": "soc-l2",
    "classification": "internal",
    "assigneeId": "jmeier",
    "requesterId": "pmuster",
    "state": "approved",
    "source": "defender-xdr",
}


@pytest.mark.parametrize(("path", "body", "free_text"), ROUTES)
@pytest.mark.parametrize("field", sorted(SMUGGLED))
async def test_routing_fields_cannot_be_set_by_the_requester(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    path: str,
    body: dict[str, object],
    free_text: str,
    field: str,
) -> None:
    caller.use("jmeier")
    tickets = await _tickets(session)
    response = await client.post(path, json=body | {field: SMUGGLED[field]})
    assert response.status_code == 422, (path, field)
    assert await _tickets(session) == tickets


async def test_for_whom_does_not_tell_who_exists_or_who_reports_to_whom(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """A colleague, a stranger, an inactive or unknown login: the same answer."""
    caller.use("jmeier")
    answers = set()
    for target in ("tmeyer", "pmuster", "droth", "nobody-here", "rkeller"):
        response = await client.post("/portal/access-requests", json=ACCESS | {"forUserId": target})
        assert response.status_code == 422, target
        answers.add((response.json()["details"]["field"], response.json()["details"]["reason"]))
    assert answers == {("forUserId", "not_requestable_for")}


async def test_the_directory_is_for_staff_only(client: httpx.AsyncClient, caller: Caller) -> None:
    """An employee and a platform admin cannot list people; staff get names and ids only."""
    for who in ("jmeier", "droth", "admin1"):
        caller.use(who)
        assert (await client.get("/users")).status_code == 403, who
    caller.use("lhofer")
    response = await client.get("/users", params={"q": "mus"})
    assert response.status_code == 200
    assert response.json()["items"] == [{"id": "pmuster", "displayName": "Paula Muster"}]
