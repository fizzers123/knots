"""KN-033: the requester view across routes (threat model KT-I3, KT-P4). The requester and
the routed approvers (line manager, service owner) read a portal item only in the
requester view: no internal notes, no staff identities, no routing fields."""

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending

from .conftest import Caller, outbox_count

ACCESS = {
    "forUserId": "jmeier",
    "entitlementId": "payments-viewer",
    "startsAt": "2026-11-02T07:00:00Z",
    "endsAt": "2027-04-30T17:00:00Z",
    "justification": "Read the payment status for the month-end report.",
}
INTERNAL_NOTE = "Owner said off the record that this is fine, see IAM-INTERNAL-7731."
REPLY = "Please confirm the start date."
STAFF = ("lhofer", "L. Hofer", "Hofer")
IBAN = "CH93 0076 2011 6238 5295 7"


async def _worked_request(client: httpx.AsyncClient, caller: Caller, session: AsyncSession) -> str:
    caller.use("jmeier")
    created = await client.post("/portal/access-requests", json=ACCESS)
    assert created.status_code == 201, created.text
    ticket_id = str(created.json()["ticketId"])
    caller.use("lhofer")
    assigned = await client.post(f"/tickets/{ticket_id}/assignment", json={"assigneeId": "lhofer"})
    assert assigned.status_code == 200, assigned.text
    for text, visibility in ((INTERNAL_NOTE, "internal"), (REPLY, "requester")):
        comment = await client.post(
            f"/tickets/{ticket_id}/comments", json={"textMd": text, "visibility": visibility}
        )
        assert comment.status_code == 201, comment.text
    await process_pending(session, limit=1000)
    return ticket_id


@pytest.mark.parametrize("who", ["jmeier", "droth", "nammann"])
async def test_requester_and_routed_approvers_see_no_internal_notes_and_no_staff(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, who: str
) -> None:
    ticket_id = await _worked_request(client, caller, session)
    caller.use(who)
    ticket = await client.get(f"/tickets/{ticket_id}")
    activity = await client.get(f"/tickets/{ticket_id}/activity")
    portal = await client.get(f"/portal/requests/{ticket_id}")
    for response in (ticket, activity, portal):
        assert response.status_code == 200, (who, response.request.url, response.text)
        assert INTERNAL_NOTE not in response.text
        assert "IAM-INTERNAL" not in response.text
        for name in STAFF:
            assert name not in response.text, (who, response.request.url, name)
    body = ticket.json()
    for hidden in ("priority", "assignmentGroupId", "assigneeId", "slaPolicyId", "source"):
        assert body.get(hidden) in (None, [], ""), hidden
    entries = activity.json()["items"]
    reply = [e for e in entries if e["textMd"] == REPLY]
    assert len(reply) == 1
    assert reply[0]["actorId"] is None
    assert all(e["visibility"] == "requester" or e["kind"] == "system" for e in entries)
    assert all(e["entityRef"] is None and e["eventRef"] is None for e in entries)


async def test_staff_see_the_full_feed_and_strangers_nothing(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Positive control for the test above, and the 404 for anyone not named on it."""
    ticket_id = await _worked_request(client, caller, session)
    caller.use("lhofer")
    feed = (await client.get(f"/tickets/{ticket_id}/activity")).text
    assert INTERNAL_NOTE in feed
    assert REPLY in feed
    for who in ("tmeyer", "pmuster", "hleiter", "admin1"):
        caller.use(who)
        for path in (f"/tickets/{ticket_id}", f"/tickets/{ticket_id}/activity"):
            assert (await client.get(path)).status_code == 404, (who, path)


async def test_a_requester_reply_stays_requester_visible_and_notifies_nobody(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A requester cannot write an internal note nor pull staff onto the item by mention."""
    ticket_id = await _worked_request(client, caller, session)
    caller.use("jmeier")
    reply = await client.post(
        f"/tickets/{ticket_id}/comments",
        json={"textMd": "Thanks @rkeller @pfrei", "visibility": "internal"},
    )
    assert reply.status_code == 201, reply.text
    assert reply.json()["visibility"] == "requester"
    assert reply.headers.get("X-Mentions-Not-Notified") in (None, "0", "2")
    caller.use("rkeller")
    assert (await client.get(f"/tickets/{ticket_id}")).status_code == 404
    queue = await client.get("/tickets", params={"involved": "me", "status": "all"})
    assert ticket_id not in queue.text


async def test_requester_side_text_with_client_data_is_refused_on_create_and_edit(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """KT-F3: a requester's reply, its edit and a staff reply to the requester go through
    the portal's client-data check; nothing is stored or echoed. Internal staff notes are
    not the requester's text and stay as written."""
    ticket_id = await _worked_request(client, caller, session)
    path = f"/tickets/{ticket_id}/comments"
    caller.use("jmeier")
    before = await outbox_count(session)
    refused = await client.post(path, json={"textMd": f"Refund to {IBAN} please"})
    assert refused.status_code == 422
    assert refused.json()["details"] == {"field": "textMd", "reason": "possible_client_data"}
    assert "6238" not in refused.text
    assert await outbox_count(session) == before

    reply = await client.post(path, json={"textMd": "See https://intranet.example/x"})
    assert reply.status_code == 201, reply.text
    assert reply.json()["textMd"] == "See hxxps[://]intranet.example/x"
    edit = await client.patch(
        f"{path}/{reply.json()['id']}", json={"textMd": f"Card 4111 1111 1111 1111, {IBAN}"}
    )
    assert edit.status_code == 422
    assert edit.json()["details"]["reason"] == "possible_client_data"

    caller.use("lhofer")
    staff = await client.post(path, json={"textMd": f"IBAN {IBAN}?", "visibility": "requester"})
    assert staff.status_code == 422
    internal = await client.post(path, json={"textMd": "See https://intranet.example/y"})
    assert internal.status_code == 201
    assert internal.json()["textMd"] == "See https://intranet.example/y"
