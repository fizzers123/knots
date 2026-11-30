"""Outbox consumer: domain events become system notes, comments are linked, once each."""

import asyncio

from pydantic import JsonValue
from sqlalchemy import Engine, func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from vibesoar_api.activity.consumer import drain, process_pending
from vibesoar_api.kernel.events import emit
from vibesoar_db.models import ActivityEntry, OutboxEvent
from vibesoar_markdown import render

from .helpers import Harness

TICKET = "SEC-INC-48213"


async def emit_one(
    session: AsyncSession,
    event_type: str,
    *,
    actor_id: str | None = "rkeller",
    aggregate_type: str = "ticket",
    aggregate_id: str = TICKET,
    payload: dict[str, JsonValue] | None = None,
) -> None:
    async with session.begin():
        emit(
            session,
            event_type=event_type,
            aggregate_type=aggregate_type,
            aggregate_id=aggregate_id,
            actor_id=actor_id,
            payload=payload,
        )


async def notes(session: AsyncSession) -> list[ActivityEntry]:
    rows = await session.scalars(
        select(ActivityEntry)
        .where(ActivityEntry.kind == "system")
        .order_by(ActivityEntry.created_at)
    )
    return list(rows)


async def pending(session: AsyncSession) -> int:
    count = await session.scalar(
        select(func.count())
        .select_from(OutboxEvent)
        .where(OutboxEvent.activity_processed_at.is_(None))
    )
    return count or 0


async def test_action_event_becomes_a_clear_sentence(
    session: AsyncSession, async_engine: AsyncEngine
) -> None:
    await emit_one(
        session,
        "action.completed",
        payload={
            "verb": "ran",
            "object": "Reset password and revoke sessions",
            "via": "identity",
            "entityRef": "user:jmeier",
        },
    )
    assert await drain(async_engine) == 1

    [note] = await notes(session)
    assert note.text_md == "R. Keller ran Reset password and revoke sessions via Identity"
    assert note.actor_id == "rkeller"
    assert note.via == "identity"
    assert note.entity_ref == "user:jmeier"
    assert note.classification == "internal"
    event = await session.scalar(select(OutboxEvent))
    assert event is not None
    assert note.event_ref == str(event.event_id)
    assert note.created_at == event.occurred_at
    assert event.activity_processed_at is not None


async def test_known_event_types(session: AsyncSession, async_engine: AsyncEngine) -> None:
    await emit_one(session, "ticket.created")
    await emit_one(
        session, "ticket.transitioned", payload={"fromState": "in_progress", "toState": "contained"}
    )
    await emit_one(session, "ticket.assigned", payload={"assigneeId": "avogel"})
    await emit_one(session, "ticket.assigned", payload={})
    await emit_one(session, "ticket.updated", payload={"fields": ["priority", "title"]})
    await emit_one(
        session,
        "action.completed",
        payload={"actionTitle": "Isolate device", "via": "defender-endpoint"},
    )
    await emit_one(
        session,
        "action.completed",
        payload={"actionTitle": "Isolate device", "via": "defender", "viaLabel": "Defender XDR"},
    )
    await drain(async_engine)
    assert [n.text_md for n in await notes(session)] == [
        "R. Keller created this ticket",
        "R. Keller changed the state from in progress to contained",
        "R. Keller assigned this ticket to A. Vogel",
        "R. Keller removed the assignee",
        "R. Keller updated priority, title",
        "R. Keller ran Isolate device via Defender Endpoint",
        "R. Keller ran Isolate device via Defender XDR",
    ]


async def test_system_and_unknown_actors(session: AsyncSession, async_engine: AsyncEngine) -> None:
    await emit_one(session, "ticket.created", actor_id=None)
    await emit_one(session, "ticket.created", actor_id="svc-defender")
    await drain(async_engine)
    first, second = await notes(session)
    assert first.text_md == "KNOTS created this ticket"
    assert first.actor_id is None
    assert second.text_md == "svc-defender created this ticket"
    assert second.actor_id is None


async def test_unknown_event_type_still_gets_a_note(
    session: AsyncSession, async_engine: AsyncEngine
) -> None:
    await emit_one(session, "ticket.sla_breached")
    await drain(async_engine)
    [note] = await notes(session)
    assert note.text_md == "R. Keller recorded ticket.sla\\_breached"
    assert render(note.text_md) == "<p>R. Keller recorded ticket.sla_breached</p>"


async def test_ticket_id_from_payload(session: AsyncSession, async_engine: AsyncEngine) -> None:
    await emit_one(
        session,
        "approval.decided",
        aggregate_type="approval",
        aggregate_id="00000000-0000-4000-8000-000000000001",
        payload={"ticketId": "FW-REQ-31402", "verb": "approved", "object": "the request"},
    )
    await drain(async_engine)
    [note] = await notes(session)
    assert note.ticket_id == "FW-REQ-31402"
    assert note.text_md == "R. Keller approved the request"


async def test_note_inherits_ticket_classification(
    session: AsyncSession, async_engine: AsyncEngine
) -> None:
    await emit_one(
        session,
        "ticket.created",
        aggregate_id="SEC-INC-47702",
        payload={"containsCid": True},
    )
    await drain(async_engine)
    [note] = await notes(session)
    assert note.classification == "cid"
    assert note.contains_cid is True


async def test_events_without_ticket_are_only_marked(
    session: AsyncSession, async_engine: AsyncEngine
) -> None:
    await emit_one(session, "session.started", aggregate_type="session", aggregate_id="s-1")
    await emit_one(session, "ticket.created", aggregate_id="SEC-INC-99999")
    await emit_one(
        session,
        "user.updated",
        aggregate_type="user",
        aggregate_id="rkeller",
        payload={"ticketId": "not-a-ticket"},
    )
    assert await drain(async_engine) == 3
    assert await notes(session) == []
    assert await pending(session) == 0


async def test_malformed_payload_yields_generic_safe_note(
    session: AsyncSession, async_engine: AsyncEngine
) -> None:
    await emit_one(session, "ticket.created", payload={"via": "Bad Slug!", "verb": 42})
    await drain(async_engine)
    [note] = await notes(session)
    assert note.text_md == "R. Keller created this ticket"
    assert note.via is None


async def test_producer_text_cannot_inject_markdown(
    session: AsyncSession, async_engine: AsyncEngine
) -> None:
    await emit_one(
        session,
        "action.completed",
        payload={
            "verb": "ran",
            "object": "[click](https://evil.example) <img src=x onerror=alert(1)> **bold**",
        },
    )
    await drain(async_engine)
    [note] = await notes(session)
    html = render(note.text_md, lambda _: True)
    assert "<a" not in html
    assert "<strong>" not in html
    assert "<img" not in html


async def test_processing_is_idempotent(session: AsyncSession, async_engine: AsyncEngine) -> None:
    await emit_one(session, "ticket.created")
    assert await drain(async_engine) == 1
    assert await drain(async_engine) == 0
    async with session.begin():
        await session.execute(text("UPDATE outbox SET activity_processed_at = NULL"))
    assert await drain(async_engine) == 1
    assert len(await notes(session)) == 1


async def test_batches(session: AsyncSession, async_engine: AsyncEngine) -> None:
    for _ in range(5):
        await emit_one(session, "ticket.created")
    async with session.begin():
        assert await process_pending(session, limit=2) == 2
    assert await drain(async_engine, batch=2) == 3
    assert len(await notes(session)) == 5


def test_comment_events_link_the_comment_and_add_no_note(
    api: Harness, seeded: Engine, async_engine: AsyncEngine
) -> None:
    """Every mutation yields exactly one activity entry: the comment itself."""
    url = f"/api/v1/tickets/{TICKET}/comments"
    entry_id = api.client.post(url, json={"textMd": "first"}).json()["id"]
    assert api.client.patch(f"{url}/{entry_id}", json={"textMd": "second"}).status_code == 200

    asyncio.run(drain(async_engine))

    with seeded.connect() as conn:
        entries = conn.execute(text("SELECT kind, event_ref FROM activity_entries")).all()
        created_event = conn.execute(
            text("SELECT event_id FROM outbox WHERE event_type = 'comment.created'")
        ).scalar_one()
        unprocessed = conn.execute(
            text("SELECT count(*) FROM outbox WHERE activity_processed_at IS NULL")
        ).scalar_one()
    assert entries == [("comment", str(created_event))]
    assert unprocessed == 0
