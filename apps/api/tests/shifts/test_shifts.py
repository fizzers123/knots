"""Shift handovers: open cases picked automatically, reads per team, acknowledgement rules."""

from datetime import timedelta

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.common import Page
from vibesoar_contracts.shifts import ShiftHandover

from .conftest import (
    ADVISORY,
    CID_INCIDENT,
    INCIDENT,
    NOW,
    SLA_TICKET,
    Caller,
    assert_one_entry_and_record_each,
    outbox_count,
    outbox_since,
)


def _body(**fields: object) -> dict[str, object]:
    return {
        "team": "soc-l2",
        "shiftStart": (NOW - timedelta(hours=8)).isoformat(),
        "shiftEnd": NOW.isoformat(),
        "notesMd": "Quiet shift. **Watch** the 7-Zip advisory.",
        "openItems": [{"ticketId": ADVISORY, "kind": "decision", "note": "Decide applicability"}],
        **fields,
    }


async def _create(client: httpx.AsyncClient, **fields: object) -> ShiftHandover:
    response = await client.post("/shift-handovers", json=_body(**fields))
    assert response.status_code == 201, response.text
    return ShiftHandover.model_validate(response.json())


async def test_create_picks_open_cases_and_is_audited(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The advisory is a manual decision item; the team's cid incident is critical (rkeller
    works it, so he reads it masked); the hunt's SLA clock is due within 4 h of the end."""
    caller.use("rkeller")
    before = await outbox_count(session)
    handover = await _create(client)
    assert handover.author == "rkeller"
    assert "<strong>Watch</strong>" in handover.html
    items = [(i.ticket_id, i.kind.value) for i in handover.open_items]
    assert items == [(ADVISORY, "decision"), (CID_INCIDENT, "open_case"), (SLA_TICKET, "open_case")]
    assert handover.open_items[1].note == "critical; in progress"
    assert "SLA at risk: resolution" in handover.open_items[2].note
    [event] = await outbox_since(session, before)
    assert (event.event_type, event.aggregate_type) == ("shift_handover.created", "shift_handover")
    assert event.payload["openItemCount"] == 3
    await assert_one_entry_and_record_each(session, [event])


async def test_readers_see_only_items_they_may_read(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("skaufmann")
    handover = await _create(client)
    assert {i.ticket_id for i in handover.open_items} == {ADVISORY, CID_INCIDENT, SLA_TICKET}
    soc_lead_of_another_team = "mlead"
    caller.use(soc_lead_of_another_team)
    page = Page[ShiftHandover].model_validate((await client.get("/shift-handovers")).json())
    [listed] = page.items
    assert listed.notes_md == handover.notes_md
    assert listed.open_items == []


async def test_create_validates(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("rkeller")
    future = await client.post(
        "/shift-handovers",
        json=_body(
            shiftStart=(NOW + timedelta(hours=1)).isoformat(),
            shiftEnd=(NOW + timedelta(hours=9)).isoformat(),
        ),
    )
    assert future.status_code == 422
    long = await client.post(
        "/shift-handovers", json=_body(shiftStart=(NOW - timedelta(hours=25)).isoformat())
    )
    assert long.status_code == 422
    unreadable = await client.post(
        "/shift-handovers", json=_body(openItems=[{"ticketId": INCIDENT, "kind": "watch_item"}])
    )
    assert unreadable.status_code == 422
    other_team = await client.post("/shift-handovers", json=_body(team="soc-l1"))
    assert other_team.status_code == 403
    caller.use("pfrei")
    unknown = await client.post("/shift-handovers", json=_body(team="no-such-team"))
    assert unknown.status_code == 422


async def test_list_by_team_and_pages(client: httpx.AsyncClient, caller: Caller) -> None:
    """SOC L1 does not read SOC L2's handovers; the SOC leads and audit read every team's."""
    caller.use("rkeller")
    first = await _create(client, shiftEnd=(NOW - timedelta(hours=1)).isoformat())
    second = await _create(client)
    page = (await client.get("/shift-handovers", params={"team": "soc-l2", "limit": 1})).json()
    assert [h["id"] for h in page["items"]] == [second.id]
    following = await client.get(
        "/shift-handovers", params={"limit": 1, "cursor": page["nextCursor"]}
    )
    assert [h["id"] for h in following.json()["items"]] == [first.id]
    assert following.json()["nextCursor"] is None

    caller.use("lmeier")
    assert (await client.get("/shift-handovers")).json()["items"] == []
    assert (await client.get("/shift-handovers", params={"team": "soc-l2"})).json()["items"] == []
    for reader in ("pfrei", "mlead", "aweber"):
        caller.use(reader)
        assert len((await client.get("/shift-handovers")).json()["items"]) == 2
    for outsider in ("jmeier", "tadmin"):
        caller.use(outsider)
        assert (await client.get("/shift-handovers")).status_code == 403


async def test_acknowledge_rules(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Another team cannot see the handover, audit reads but never acknowledges, and the
    next shift acknowledges it only once."""
    caller.use("rkeller")
    handover = await _create(client)
    path = f"/shift-handovers/{handover.id}/acknowledgement"

    own = await client.post(path)
    assert own.status_code == 403
    assert own.json()["details"]["reason"] == "own_handover"
    caller.use("lmeier")
    assert (await client.post(path)).status_code == 404
    caller.use("aweber")
    assert (await client.post(path)).status_code == 403

    next_shift = "skaufmann"
    caller.use(next_shift)
    before = await outbox_count(session)
    response = await client.post(path)
    assert response.status_code == 200, response.text
    acknowledged = ShiftHandover.model_validate(response.json())
    assert (acknowledged.acknowledged_by, acknowledged.acknowledged_at) == ("skaufmann", NOW)
    [event] = await outbox_since(session, before)
    assert event.event_type == "shift_handover.acknowledged"
    await assert_one_entry_and_record_each(session, [event])

    caller.use("pfrei")
    again = await client.post(path)
    assert again.status_code == 409
    assert again.json()["details"]["acknowledgedBy"] == "skaufmann"


async def test_unknown_handover_is_404(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("pfrei")
    response = await client.post(
        "/shift-handovers/00000000-0000-4000-8000-000000000000/acknowledgement"
    )
    assert response.status_code == 404
