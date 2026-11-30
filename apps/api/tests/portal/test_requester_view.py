"""listMyRequests and getMyRequest; one activity entry and one audit record per item;
rate limits and the cross-origin guard."""

from datetime import timedelta

import httpx
from fastapi import FastAPI
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.portal.ratelimit import STATE_KEY, PortalLimiter
from vibesoar_audit.writer import append_all, verify_database
from vibesoar_db.models import ActivityEntry, AuditRecord, Ticket

from .conftest import (
    ANALYST_INCIDENT,
    OTHERS_REPORT,
    Caller,
    assess,
    outbox_count,
    outbox_since,
)
from .test_access_requests import REQUEST as ACCESS
from .test_firewall_requests import REQUEST as FIREWALL
from .test_security_reports import REPORT


async def test_an_employee_sees_only_their_own_items(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Another person's item, an incident and an unknown id are all 404, all alike. The
    person the access is for sees it too; the reporter's report stays hidden from them."""
    caller.use("droth")
    report = await client.post("/portal/security-reports", json=REPORT)
    caller.now += timedelta(minutes=1)
    access = await client.post(
        "/portal/access-requests",
        json=ACCESS | {"forUserId": "tmeyer", "entitlementId": "gg-zh-finance"},
    )
    assert {report.status_code, access.status_code} == {201}
    mine = await client.get("/portal/requests")
    assert mine.status_code == 200
    ids = [i["ticketId"] for i in mine.json()["items"]]
    assert ids == [access.json()["ticketId"], report.json()["ticketId"]]

    for ticket_id in (OTHERS_REPORT, ANALYST_INCIDENT, "SEC-RPT-99999"):
        response = await client.get(f"/portal/requests/{ticket_id}")
        assert response.status_code == 404
        assert response.json()["code"] == "not_found"

    caller.use("tmeyer")
    theirs = await client.get("/portal/requests")
    assert [i["ticketId"] for i in theirs.json()["items"]] == [access.json()["ticketId"]]
    hidden = await client.get(f"/portal/requests/{report.json()['ticketId']}")
    assert hidden.status_code == 404
    caller.use("pmuster")
    assert [i["ticketId"] for i in (await client.get("/portal/requests")).json()["items"]] == [
        OTHERS_REPORT
    ]


async def test_an_analyst_sees_only_portal_items_in_the_requester_view(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("avogel")
    created = await client.post("/portal/security-reports", json=REPORT)
    assert created.status_code == 201
    listed = await client.get("/portal/requests")
    assert [i["ticketId"] for i in listed.json()["items"]] == [created.json()["ticketId"]]


async def test_conflict_details_are_shown_only_to_the_person_the_access_is_for(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """droth requests payments-release for jmeier, who holds the conflicting group. The
    catalog floor shows at once."""
    caller.use("droth")
    created = await client.post("/portal/access-requests", json=ACCESS)
    assert created.status_code == 201, created.text
    assert created.json()["sodConflicts"] == [
        {"entitlementId": "payments-release", "conflictsWith": None, "heldSince": None}
    ]
    await assess(session)
    shown = await client.get(f"/portal/requests/{created.json()['ticketId']}")
    assert shown.json()["sodConflicts"] == [
        {"entitlementId": "payments-release", "conflictsWith": None, "heldSince": None}
    ]
    listed = (await client.get("/portal/requests")).json()["items"]
    assert listed[0]["sodConflicts"][0]["conflictsWith"] is None
    caller.use("jmeier")
    view = await client.get(f"/portal/requests/{created.json()['ticketId']}")
    assert view.status_code == 200
    assert view.json()["sodConflicts"][0]["heldSince"] == "2025-02-01T08:00:00Z"


async def test_status_filter_outcome_and_paging(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    ids = []
    for _ in range(3):
        response = await client.post("/portal/security-reports", json=REPORT)
        ids.append(response.json()["ticketId"])
    await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
    await session.execute(
        update(Ticket)
        .where(Ticket.id == ids[0])
        .values(
            state="closed",
            report_outcome="no_threat",
            outcome_text="A legitimate invoice. Thank you for reporting.",
        )
    )
    open_items = (await client.get("/portal/requests")).json()["items"]
    assert [i["ticketId"] for i in open_items] == [ids[2], ids[1]]
    closed = (await client.get("/portal/requests", params={"status": "closed"})).json()
    assert [i["ticketId"] for i in closed["items"]] == [ids[0]]
    assert closed["items"][0]["reportOutcome"] == "no_threat"
    assert closed["items"][0]["outcome"].startswith("A legitimate invoice")
    assert closed["items"][0]["closedAt"] is not None
    first = (await client.get("/portal/requests", params={"status": "all", "limit": 2})).json()
    second = (
        await client.get(
            "/portal/requests", params={"status": "all", "limit": 2, "cursor": first["nextCursor"]}
        )
    ).json()
    assert [i["ticketId"] for i in first["items"] + second["items"]] == list(reversed(ids))
    assert second["nextCursor"] is None
    bad = await client.get("/portal/requests", params={"cursor": "forged"})
    assert bad.status_code == 422


async def test_an_item_raised_above_internal_disappears_from_the_employee(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    created = await client.post("/portal/security-reports", json=REPORT)
    ticket_id = created.json()["ticketId"]
    await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
    await session.execute(
        update(Ticket).where(Ticket.id == ticket_id).values(classification="confidential")
    )
    assert (await client.get(f"/portal/requests/{ticket_id}")).status_code == 404
    assert (await client.get("/portal/requests")).json()["items"] == []


async def test_each_creation_yields_one_event_one_activity_entry_and_one_audit_record(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    events = []
    for path, body in (
        ("/portal/security-reports", REPORT),
        ("/portal/access-requests", ACCESS),
        ("/portal/firewall-requests", FIREWALL),
    ):
        before = await outbox_count(session)
        response = await client.post(path, json=body)
        assert response.status_code == 201, response.text
        emitted = await outbox_since(session, before)
        assert [e.event_type for e in emitted] == ["ticket.created"]
        assert emitted[0].actor_id == "jmeier"
        assert emitted[0].aggregate_id == response.json()["ticketId"]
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
        assert (entries, records) == (1, 1)
    notes = list(
        await session.scalars(
            select(ActivityEntry.text_md).where(
                ActivityEntry.event_ref.in_([str(e.event_id) for e in events])
            )
        )
    )
    assert sorted(notes) == [
        "J. Meier reported phishing mail via Staff portal",
        "J. Meier requested a firewall rule via Staff portal",
        "J. Meier requested access from the catalog via Staff portal",
    ]
    assert (await session.run_sync(lambda s: verify_database(s))).ok


async def test_portal_creations_are_rate_limited_per_user(
    app: FastAPI, client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A request is counted before its body is validated, and per user: someone else is
    not affected."""
    setattr(app.state, STATE_KEY, PortalLimiter(limits={"create": (2, 600.0), "read": (3, 60.0)}))
    statuses = [
        (await client.post("/portal/security-reports", json=REPORT)).status_code for _ in range(2)
    ]
    before = await outbox_count(session)
    blocked = await client.post("/portal/security-reports", json=REPORT)
    invalid = await client.post("/portal/security-reports", json={"priority": "critical"})
    assert statuses == [201, 201]
    assert blocked.status_code == 429
    assert blocked.json()["details"]["retryAfterSeconds"] >= 1
    assert invalid.status_code == 429
    assert await outbox_count(session) == before
    caller.use("tmeyer")
    assert (await client.post("/portal/security-reports", json=REPORT)).status_code == 201
    reads = [(await client.get("/portal/requests")).status_code for _ in range(4)]
    assert reads == [200, 200, 200, 429]


async def test_cross_origin_writes_are_refused(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    response = await client.post(
        "/portal/security-reports", json=REPORT, headers={"Origin": "https://evil.example"}
    )
    assert response.status_code == 403
    site = await client.post(
        "/portal/access-requests", json=ACCESS, headers={"Sec-Fetch-Site": "cross-site"}
    )
    assert site.status_code == 403
    assert await outbox_count(session) == before
