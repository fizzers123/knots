"""Every JIT step becomes one activity note on the ticket and one audit record.

The real writers run in the test transaction: the activity consumer (VS-014) and the
hash-chained audit writer (VS-012, as ``audit_append``).
"""

from datetime import timedelta

import httpx
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.access.revocation import sweep
from vibesoar_api.access.runtime import AccessRuntime
from vibesoar_api.activity.consumer import process_pending
from vibesoar_audit.writer import append_all, verify_database
from vibesoar_db.models import ActivityEntry, AuditRecord

from .conftest import FILE_SERVER, INCIDENT, LAPTOP, NOW, Caller, outbox_count, outbox_since
from .helpers import connect, decide


async def test_each_step_yields_one_activity_note_and_one_audit_record(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
) -> None:
    """The PAM steps are the requester's in their own request (the auto-approved EDR session)
    and KNOTS' in the approver's (the tier-0 RDP session): the outbox refuses an event in
    another person's name than the request's (migration 0040, FT-080). The seed's own events
    are processed first."""
    await process_pending(session, limit=1000)
    before = await outbox_count(session)
    edr = (await connect(client, INCIDENT, LAPTOP)).json()
    rdp = (await connect(client, INCIDENT, FILE_SERVER)).json()
    await decide(app, session, runtime, caller, rdp["id"])
    await decide(app, session, runtime, caller, rdp["id"], approver="msteiner")
    await client.post(f"/access-sessions/{edr['id']}/extend", json={"minutes": 30})
    await client.post(f"/access-sessions/{edr['id']}/end")
    caller.use("rkeller")
    assert (await connect(client, INCIDENT, LAPTOP)).status_code == 403
    caller.use("avogel")
    await client.get(f"/tickets/{INCIDENT}/access-sessions")
    await sweep(runtime, NOW + timedelta(hours=5))

    emitted = await outbox_since(session, before)
    steps = [e for e in emitted if e.activity_processed_at is None]
    audit_only = [e for e in emitted if e.activity_processed_at is not None]
    assert [e.event_type for e in steps] == [
        "access_session.requested",
        "access_session.role_activated",
        "access_session.started",
        "access_session.requested",
        "access_session.approved",
        "access_session.approved",
        "access_session.account_checked_out",
        "access_session.started",
        "access_session.extended",
        "access_session.ended",
        "access_session.ended",
    ]
    pam_steps = {"role_activated", "account_checked_out", "started"}
    assert [
        (e.event_type, e.actor_id) for e in steps if e.event_type.split(".")[1] in pam_steps
    ] == [
        ("access_session.role_activated", "avogel"),
        ("access_session.started", "avogel"),
        ("access_session.account_checked_out", None),
        ("access_session.started", None),
    ]
    assert {e.event_type for e in audit_only} == {"access_session.request", "access_session.read"}
    assert all(
        e.payload["audit"] == {"outcome": "denied", "sourceIp": "127.0.0.1"}
        for e in audit_only
        if e.event_type.endswith(".request")
    )

    assert await process_pending(session, limit=1000) == len(steps)
    await session.run_sync(lambda s: append_all(s))
    for event in emitted:
        notes = await session.scalar(
            select(func.count())
            .select_from(ActivityEntry)
            .where(ActivityEntry.event_ref == str(event.event_id))
        )
        records = await session.scalar(
            select(func.count())
            .select_from(AuditRecord)
            .where(AuditRecord.details["eventId"].astext == str(event.event_id))
        )
        expected_notes = 0 if event in audit_only else 1
        assert (event.event_type, notes, records) == (event.event_type, expected_notes, 1)

    texts = list(
        await session.scalars(
            select(ActivityEntry.text_md)
            .where(ActivityEntry.ticket_id == INCIDENT, ActivityEntry.via == "jit-access")
            .order_by(ActivityEntry.created_at, ActivityEntry.id)
        )
    )
    assert any("requested privileged access to device:fs-zh01 as domain" in t for t in texts)
    assert any("opened a recorded privileged session" in t for t in texts)
    denied = await session.scalar(
        select(AuditRecord).where(AuditRecord.action == "access_session.request")
    )
    assert denied is not None
    assert denied.outcome == "denied"
    result = await session.run_sync(lambda s: verify_database(s))
    assert result.ok
    assert all(e.aggregate_type == "access_session" for e in emitted)
