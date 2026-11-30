"""AN-013 acceptance: one audit record and one activity entry per mutating call, event
payloads without free text (ADR 0028 PD8), and every read of an assessment or the register
a sensitive-read audit record (NFR-06).

Each mutating call adds exactly one outbox event that the activity writer will see
(``activity_processed_at`` empty): it becomes the one activity entry and the one audit
record. A sensitive read adds one row the activity writer never sees (already marked).
"""

import hashlib
import json
from collections.abc import Awaitable, Callable
from datetime import timedelta

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.breaches.events import EVENT_TYPES
from vibesoar_contracts.breaches import BreachAssessment, BreachDraft
from vibesoar_db.models import OutboxEvent

from . import helpers as h
from .conftest import Caller, outbox_count, outbox_since

FREE_TEXT_BY_FIELD = {
    "title": "Mailbox reachable",
    "discoveredRationale": "The analyst confirmed",
    "consequences": "Follow-up phishing",
    "measures": "Sessions revoked",
    "rationale": "Invoices with bank details",
    "draft": "A credential stealer reached",
    "noticeSection": "fake invoices",
    "mailingReference": "MAIL-DEMO-0042",
    "decisionNote": "Count checked",
    "correctionReason": "earlier than first noted",
}
FREE_TEXT = tuple(FREE_TEXT_BY_FIELD.values())


async def one_event(
    session: AsyncSession, step: Callable[[], Awaitable[httpx.Response]], kind: str
) -> OutboxEvent:
    before = await outbox_count(session)
    response = await step()
    assert response.status_code in {200, 201}, response.text
    added = await outbox_since(session, before)
    written = [e for e in added if e.activity_processed_at is None]
    assert [e.event_type for e in written] == [kind]
    (event,) = written
    assert event.event_type in EVENT_TYPES
    text = json.dumps(event.payload)
    for value in FREE_TEXT:
        assert value not in text, (kind, value)
    return event


async def test_every_mutating_call_emits_one_event_without_free_text(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("rkeller")
    created = await one_event(
        session,
        lambda: client.post(
            "/breaches",
            json={
                "controllerId": "example-privatbank-ag",
                "parentId": "SEC-INC-48213",
                "title": "Mailbox reachable with stolen session cookies",
                "discoveredAt": h.AWARE.isoformat(),
                "discoveredRationale": "The analyst confirmed mailbox access.",
            },
        ),
        "breach.created",
    )
    ticket = created.aggregate_id
    assert created.payload["controllerId"] == "example-privatbank-ag"
    await h.assign(client, caller, ticket, "dpo-ch-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    caller.use("dpo-ch-1")
    await one_event(
        session,
        lambda: client.put(
            f"/breaches/{ticket}/discovered-at",
            json={
                "discoveredAt": (h.AWARE - timedelta(minutes=10)).isoformat(),
                "reason": "The mail arrived earlier than first noted.",
            },
        ),
        "breach.discovered_correction_requested",
    )
    asked = (await client.get(f"/breaches/{ticket}/discovered-at")).json()["requests"][0]
    caller.use("dpo-ch-2")
    corrected = await one_event(
        session,
        lambda: client.post(
            f"/breaches/{ticket}/discovered-at/decision",
            json={"decision": "approve", "sha256": asked["sha256"], "note": "Count checked."},
        ),
        "breach.discovered_corrected",
    )
    assert corrected.payload["previousAt"] == h.AWARE.isoformat()
    caller.use("dpo-ch-1")
    assessed = await one_event(
        session,
        lambda: client.put(
            f"/breaches/{ticket}/assessment", json={"baseRevision": 0, "content": h.COMPLETE}
        ),
        "breach.assessed",
    )
    assert (
        assessed.payload["rationaleSha256"]
        == hashlib.sha256(str(h.COMPLETE["rationaleMd"]).encode()).hexdigest()
    )
    caller.use("dpo-ch-1")
    view = BreachAssessment.model_validate(
        (await client.get(f"/breaches/{ticket}/assessment")).json()
    )
    await one_event(
        session, lambda: h.ask_sign_off(client, caller, view), "breach.sign_off_requested"
    )
    signed = await one_event(
        session,
        lambda: h.decide_sign_off(client, caller, ticket, view.sha256, note="Count checked."),
        "breach.signed_off",
    )
    assert (signed.payload["fromState"], signed.payload["toState"]) == ("assessing", "signed_off")
    drafted = await one_event(
        session, lambda: h.draft(client, caller, ticket), "breach.draft_created"
    )
    caller.use("dpo-ch-1")
    found = BreachDraft.model_validate(
        {
            "id": drafted.payload["draftId"],
            "ticketId": ticket,
            "regimeId": "fadp-art24",
            "ruleId": "report",
            "textMd": "x",
            "sha256": drafted.payload["sha256"],
            "cidRemoved": False,
            "assessmentRevision": 1,
            "authorId": "dpo-ch-1",
            "createdAt": caller.now.isoformat(),
            "status": "pending",
        }
    )
    await one_event(session, lambda: h.decide_draft(client, caller, found), "breach.draft_approved")
    letter = await h.notice(client, caller, ticket)
    await one_event(
        session, lambda: h.decide_notice(client, caller, letter), "breach.notice_approved"
    )
    recorded = await one_event(
        session, lambda: h.sent(client, caller, letter, caller.now), "breach.notice_recorded"
    )
    assert (recorded.payload["channel"], recorded.payload["recipientCount"]) == ("letter", 350)
    rejected_notice = await h.notice(client, caller, ticket)
    await one_event(
        session,
        lambda: h.decide_notice(client, caller, rejected_notice, decision="reject"),
        "breach.notice_rejected",
    )


async def test_a_notice_and_a_draft_rejection_each_emit_one_event(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    signed = await h.signed_off_breach(client, caller)
    created = await one_event(
        session,
        lambda: client.post(
            f"/breaches/{signed.ticket_id}/notices",
            json={
                "templateId": "letter",
                "sections": [{"section": k, "textMd": v} for k, v in h.SECTIONS.items()],
            },
        ),
        "breach.notice_created",
    )
    assert created.payload["missingSections"] == []
    response = await h.draft(client, caller, signed.ticket_id)
    found = BreachDraft.model_validate(response.json())
    await one_event(
        session,
        lambda: h.decide_draft(client, caller, found, decision="reject"),
        "breach.draft_rejected",
    )


async def test_a_request_that_changes_nothing_emits_nothing(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await h.create(client, caller)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    await h.assess(client, caller, ticket)
    before = await outbox_count(session)
    again = await h.assess(client, caller, ticket, base=1)
    assert again.revision == 1
    assert await outbox_count(session) == before


async def test_every_read_of_an_assessment_and_the_register_is_audited(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    signed = await h.signed_off_breach(client, caller)
    for name in ("dpo-ch-1", "aweber"):
        caller.use(name)
        before = await outbox_count(session)
        assert (await client.get(f"/breaches/{signed.ticket_id}/assessment")).status_code == 200
        (read,) = await outbox_since(session, before)
        assert read.activity_processed_at is not None, "never an activity entry"
        assert (read.event_type, read.aggregate_id, read.actor_id) == (
            "ticket.breach_assessment_read",
            signed.ticket_id,
            name,
        )
        before = await outbox_count(session)
        assert (await client.get("/breaches/register")).status_code == 200
        (page,) = await outbox_since(session, before)
        assert page.event_type == "breach_register.read"
        assert page.payload["ticketIds"] == [signed.ticket_id]
        assert page.activity_processed_at is not None


async def test_the_export_is_one_audit_record_with_its_hash(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    signed = await h.signed_off_breach(client, caller)
    caller.use("aweber")
    for fmt, media in (("jsonl", "application/x-ndjson"), ("csv", "text/csv")):
        before = await outbox_count(session)
        response = await client.get(f"/breaches/register/export?format={fmt}")
        assert response.status_code == 200, response.text
        assert response.headers["content-type"].startswith(media)
        (record,) = await outbox_since(session, before)
        assert record.event_type == "breach_register.exported"
        assert record.payload["sha256"] == hashlib.sha256(response.content).hexdigest()
        assert (record.payload["format"], record.payload["count"]) == (fmt, 1)
        assert record.payload["ticketIds"] == [signed.ticket_id]
        assert record.activity_processed_at is not None
