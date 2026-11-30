"""Acceptance: each mutation creates exactly one activity entry and one audit record.

The API writes exactly one outbox event per mutation. The real writers then run in the
same transaction: the activity consumer (VS-014) and the hash-chained audit writer
(VS-012, as ``audit_append``). Each event must yield one entry and one record.
"""

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_audit.writer import append_all, verify_database
from vibesoar_db.models import ActivityEntry, AuditRecord, OutboxEvent

from .conftest import FW_REQ, INCIDENT, Caller, outbox_count, outbox_since

MUTATIONS: list[tuple[str, str, str, dict[str, object], str]] = [
    (
        "rkeller",
        "POST",
        "/tickets",
        {
            "type": "incident",
            "title": "Phishing ZIP opened",
            "priority": "high",
            "classification": "confidential",
            "assignmentGroupId": "soc-l2",
        },
        "ticket.created",
    ),
    ("rkeller", "PATCH", "/tickets/{new}", {"priority": "critical"}, "ticket.updated"),
    (
        "rkeller",
        "POST",
        "/tickets/{new}/transitions",
        {"toState": "in_progress"},
        "ticket.transitioned",
    ),
    (
        "rkeller",
        "POST",
        "/tickets/{new}/assignment",
        {"assigneeId": "skaufmann"},
        "ticket.assigned",
    ),
    (
        "rkeller",
        "POST",
        "/tickets/{new}/children",
        {
            "type": "firewall_change",
            "title": "Block 203.0.113.47",
            "priority": "high",
            "assignmentGroupId": "network-security",
        },
        "ticket.created",
    ),
    ("rhuber", "POST", f"/tickets/{FW_REQ}/decision", {"decision": "approve"}, "ticket.decided"),
    ("msteiner", "POST", f"/tickets/{FW_REQ}/decision", {"decision": "approve"}, "ticket.decided"),
    (
        "lmeier",
        "POST",
        f"/tickets/{FW_REQ}/transitions",
        {"toState": "implemented"},
        "ticket.transitioned",
    ),
    ("rkeller", "PATCH", f"/tickets/{INCIDENT}", {"title": "Stealer contained"}, "ticket.updated"),
    ("rkeller", "PUT", f"/tickets/{INCIDENT}/watch", {}, "ticket.watched"),
    ("rkeller", "DELETE", f"/tickets/{INCIDENT}/watch", {}, "ticket.unwatched"),
]
"""(caller, method, path, body, expected event type); ``{new}`` is the created ticket."""


async def test_each_mutation_yields_one_event_one_activity_entry_and_one_audit_record(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    new_id = ""
    events: list[OutboxEvent] = []
    for name, method, path, body, event_type in MUTATIONS:
        caller.use(name)
        before = await outbox_count(session)
        response = await client.request(method, path.format(new=new_id), json=body)
        assert response.status_code in {200, 201}, (path, response.text)
        if not new_id:
            new_id = response.json()["id"]
        emitted = await outbox_since(session, before)
        assert [e.event_type for e in emitted] == [event_type], path
        assert emitted[0].aggregate_type == "ticket"
        assert emitted[0].actor_id == name
        events += emitted

    assert await process_pending(session, limit=1000) == len(events)
    assert await session.run_sync(lambda s: append_all(s)) == len(events)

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
        assert (event.event_type, entries, records) == (event.event_type, 1, 1)

    notes = list(
        await session.scalars(
            select(ActivityEntry.text_md)
            .where(ActivityEntry.ticket_id == FW_REQ)
            .order_by(ActivityEntry.created_at)
        )
    )
    assert "approved approval step 1 of 2" in notes[0]
    result = await session.run_sync(lambda s: verify_database(s))
    assert result.ok
