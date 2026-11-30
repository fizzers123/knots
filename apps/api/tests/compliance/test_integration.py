"""Every compliance mutation yields one event, one activity entry and one audit record."""

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_audit.writer import append_all, verify_database
from vibesoar_db.models import ActivityEntry, AuditRecord, OutboxEvent

from .conftest import INCIDENT, outbox_count, outbox_since

BASE = f"/tickets/{INCIDENT}/reporting/finma"
MUTATIONS: list[tuple[str, str, dict[str, object], str]] = [
    (
        "PUT",
        f"{BASE}/assessment",
        {"applies": True, "criteriaMet": ["successful-attack"], "rationale": "Stealer hit C2."},
        "reporting.assessed",
    ),
    ("POST", f"{BASE}/drafts", {"ruleId": "initial"}, "reporting.draft_created"),
    (
        "POST",
        f"{BASE}/submissions",
        {
            "ruleId": "initial",
            "submittedAt": "2026-10-28T06:30:00Z",
            "authorityReference": "FINMA-2026-10-0042",
        },
        "reporting.submitted",
    ),
]


async def test_each_mutation_yields_one_activity_entry_and_one_audit_record(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    events: list[OutboxEvent] = []
    for method, path, body, event_type in MUTATIONS:
        before = await outbox_count(session)
        response = await client.request(method, path, json=body)
        assert response.status_code in {200, 201}, (path, response.text)
        emitted = await outbox_since(session, before)
        assert [e.event_type for e in emitted] == [event_type], path
        assert emitted[0].aggregate_type == "ticket"
        assert emitted[0].actor_id == "rkeller"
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
            .where(ActivityEntry.event_ref.in_([str(e.event_id) for e in events]))
            .order_by(ActivityEntry.created_at, ActivityEntry.id)
        )
    )
    joined = "\n".join(notes)
    assert "assessed FINMA Guidance 05/2020 cyber attack report as reportable" in joined
    assert "drafted the Initial report for FINMA" in joined
    assert (
        "recorded the Initial report to FINMA as submitted (reference FINMA-2026-10-0042)" in joined
    )
    result = await session.run_sync(lambda s: verify_database(s))
    assert result.ok
