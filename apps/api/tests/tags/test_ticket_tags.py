"""``addTicketTag`` and ``removeTicketTag`` (LV-014): team tags by whoever may update the
work item, system tags by nobody, one activity entry and one audit record per change."""

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_audit.writer import append_all, verify_database
from vibesoar_contracts.tags import MAX_TAGS_PER_TICKET, TagKind
from vibesoar_db.models import ActivityEntry, AuditRecord, OutboxEvent, Tag

from .conftest import (
    CANARY,
    DDOS,
    INCIDENT,
    OTHER,
    PRINCIPALS,
    REHEARSAL,
    REQUEST,
    RETIRED,
    THIRD_PARTY,
    Caller,
    observe,
    outbox_count,
    outbox_since,
    tag_as_knots,
    tags_on,
)


async def test_analyst_adds_and_removes_a_team_tag(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    added = await client.post(f"/tickets/{INCIDENT}/tags", json={"tagId": THIRD_PARTY})
    assert added.status_code == 200, added.text
    assert added.json()["tags"] == [THIRD_PARTY]
    second = await client.post(f"/tickets/{INCIDENT}/tags", json={"tagId": DDOS})
    assert second.json()["tags"] == [DDOS, THIRD_PARTY]
    assert (await client.get(f"/tickets/{INCIDENT}")).json()["tags"] == [DDOS, THIRD_PARTY]

    removed = await client.delete(f"/tickets/{INCIDENT}/tags/{THIRD_PARTY}")
    assert removed.status_code == 200, removed.text
    assert removed.json()["tags"] == [DDOS]
    emitted = await outbox_since(session, before)
    assert [(e.event_type, e.aggregate_id, e.actor_id, e.payload) for e in emitted] == [
        (
            "ticket.tag_added",
            INCIDENT,
            "rkeller",
            {
                "ticketId": INCIDENT,
                "verb": "added the tag",
                "object": THIRD_PARTY,
                "tagId": THIRD_PARTY,
                "policyVersion": "code",
            },
        ),
        (
            "ticket.tag_added",
            INCIDENT,
            "rkeller",
            {
                "ticketId": INCIDENT,
                "verb": "added the tag",
                "object": DDOS,
                "tagId": DDOS,
                "policyVersion": "code",
            },
        ),
        (
            "ticket.tag_removed",
            INCIDENT,
            "rkeller",
            {
                "ticketId": INCIDENT,
                "verb": "removed the tag",
                "object": THIRD_PARTY,
                "tagId": THIRD_PARTY,
                "policyVersion": "code",
            },
        ),
    ]


async def test_repeating_a_change_is_idempotent_and_emits_nothing(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await client.post(f"/tickets/{INCIDENT}/tags", json={"tagId": THIRD_PARTY})
    before = await outbox_count(session)
    again = await client.post(f"/tickets/{INCIDENT}/tags", json={"tagId": THIRD_PARTY})
    assert again.status_code == 200
    absent = await client.delete(f"/tickets/{INCIDENT}/tags/{DDOS}")
    assert absent.status_code == 200
    assert absent.json()["tags"] == [THIRD_PARTY]
    assert await outbox_count(session) == before


async def test_each_tag_change_yields_one_activity_entry_and_one_audit_record(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Catalog changes belong to no work item: an audit record, no activity entry."""
    before = await outbox_count(session)
    await client.post(f"/tickets/{INCIDENT}/tags", json={"tagId": THIRD_PARTY})
    caller.use("pfrei")
    await client.delete(f"/tickets/{INCIDENT}/tags/{THIRD_PARTY}")
    await client.post("/tags", json={"id": "lessons-learned", "label": "Lessons learned"})
    await client.patch("/tags/lessons-learned", json={"color": "success"})
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == [
        "ticket.tag_added",
        "ticket.tag_removed",
        "tag.created",
        "tag.updated",
    ]

    await process_pending(session, limit=1000)
    assert await session.run_sync(lambda s: append_all(s)) >= len(events)
    for event in events:
        entries = await session.scalar(
            select(func.count())
            .select_from(ActivityEntry)
            .where(ActivityEntry.event_ref == str(event.event_id))
        )
        records = await session.scalar(
            select(func.count())
            .select_from(AuditRecord)
            .where(AuditRecord.details["eventId"].astext == str(event.event_id))
        )
        expected = 1 if event.aggregate_type == "ticket" else 0
        assert (event.event_type, entries, records) == (event.event_type, expected, 1)
    notes = list(
        await session.scalars(
            select(ActivityEntry.text_md)
            .where(ActivityEntry.ticket_id == INCIDENT)
            .order_by(ActivityEntry.created_at)
        )
    )
    assert notes == ["R. Keller added the tag third-party", "P. Frei removed the tag third-party"]
    assert (await session.run_sync(lambda s: verify_database(s))).ok


@pytest.mark.parametrize("name", list(PRINCIPALS))
@pytest.mark.parametrize("tag_id", ["testing", "migrated-history"])
async def test_nobody_adds_or_removes_a_system_tag_whatever_their_roles(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, name: str, tag_id: str
) -> None:
    """404 when the caller cannot read the item (no existence oracle), else 403."""
    await tag_as_knots(session, OTHER, tag_id)
    caller.use(name)
    before = await outbox_count(session)
    for ticket_id in (INCIDENT, REHEARSAL, CANARY, OTHER, REQUEST):
        added = await client.post(f"/tickets/{ticket_id}/tags", json={"tagId": tag_id})
        removed = await client.delete(f"/tickets/{ticket_id}/tags/{tag_id}")
        for response in (added, removed):
            assert response.status_code in {403, 404}, (ticket_id, response.text)
            if response.status_code == 403:
                assert response.json()["code"] == "system_tag"
    assert await outbox_count(session) == before
    assert await tags_on(session, REHEARSAL) == ["testing"]
    assert await tags_on(session, CANARY) == ["testing"]
    assert tag_id in await tags_on(session, OTHER)
    assert tag_id not in await tags_on(session, INCIDENT)


async def test_soc_lead_and_auditor_get_system_tag_refusal_on_a_readable_item(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    for name in ("pfrei", "aweber", "rkeller"):
        caller.use(name)
        response = await client.delete(f"/tickets/{REHEARSAL}/tags/testing")
        assert response.status_code == 403, name
        body = response.json()
        assert (body["code"], body["details"]) == ("system_tag", {"reason": "system_tag"})


async def test_unknown_and_inactive_tags_answer_422(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    unknown = await client.post(f"/tickets/{INCIDENT}/tags", json={"tagId": "no-such-tag"})
    assert unknown.status_code == 422
    assert unknown.json()["details"] == {"field": "tagId", "reason": "tag_unknown"}
    inactive = await client.post(f"/tickets/{INCIDENT}/tags", json={"tagId": RETIRED})
    assert inactive.status_code == 422
    assert inactive.json()["details"] == {"field": "tagId", "reason": "tag_inactive"}
    gone = await client.delete(f"/tickets/{INCIDENT}/tags/no-such-tag")
    assert gone.status_code == 422
    free_text = await client.post(f"/tickets/{INCIDENT}/tags", json={"tagId": "Client X"})
    assert free_text.status_code == 422


async def test_an_inactive_tag_can_still_be_removed(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await tag_as_knots(session, INCIDENT, RETIRED)
    response = await client.delete(f"/tickets/{INCIDENT}/tags/{RETIRED}")
    assert response.status_code == 200, response.text
    assert response.json()["tags"] == []


async def test_callers_who_may_not_update_the_item_are_refused(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """aweber reads every item and updates none; avogel and tadmin cannot read it at all;
    jmeier reads her request in the requester view only."""
    before = await outbox_count(session)
    caller.use("aweber")
    response = await client.post(f"/tickets/{INCIDENT}/tags", json={"tagId": THIRD_PARTY})
    assert response.status_code == 403
    assert response.json()["code"] == "forbidden"
    for name in ("avogel", "tadmin"):
        caller.use(name)
        response = await client.post(f"/tickets/{INCIDENT}/tags", json={"tagId": THIRD_PARTY})
        assert response.status_code == 404, name
    caller.use("jmeier")
    response = await client.delete(f"/tickets/{REQUEST}/tags/{THIRD_PARTY}")
    assert response.status_code == 404
    assert await outbox_count(session) == before


async def test_a_work_item_holds_at_most_the_contract_limit_of_tags(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    for n in range(MAX_TAGS_PER_TICKET + 1):
        session.add(Tag(id=f"bulk-{n:02d}", label=f"Bulk {n}", kind=TagKind.TEAM))
    await session.flush()
    for n in range(MAX_TAGS_PER_TICKET):
        await tag_as_knots(session, INCIDENT, f"bulk-{n:02d}")
    response = await client.post(f"/tickets/{INCIDENT}/tags", json={"tagId": "bulk-20"})
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "too_many_tags"


async def test_requester_view_shows_system_tags_only(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await tag_as_knots(session, REQUEST, "testing")
    caller.use("jmeier")
    response = await client.get(f"/tickets/{REQUEST}")
    assert response.status_code == 200
    assert response.json()["tags"] == ["testing"]
    caller.use("aweber")
    assert (await client.get(f"/tickets/{REQUEST}")).json()["tags"] == ["testing", THIRD_PARTY]


async def test_outbox_payloads_name_tag_ids_only(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    await client.post(f"/tickets/{INCIDENT}/tags", json={"tagId": THIRD_PARTY})
    [event] = await outbox_since(session, before)
    assert set(event.payload) == {"ticketId", "verb", "object", "tagId", "policyVersion"}
    rows = await observe(session, select(OutboxEvent.payload).where(OutboxEvent.id == event.id))
    assert "Malware" not in str(rows)
