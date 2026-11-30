"""AN-060: the four-eyes correction of a breach's awareness (ADR 0028 PD1, NFR-05).

``correctBreachDiscoveredAt`` asks; nothing moves until another member of the controller's
DPO team approves it (``decideBreachDiscoveredAt``, bound to the request's hash). The
approval writes 0048's correction row and moves ``discoveredAt``, and with it every clock
that counts from awareness: a submission already sent stays as sent and becomes ``late``
when the earlier awareness puts its due time before it; a clock that needs no notice
(AN-059) stays not required, never late. The earlier value stays in the event, the audit
record and the activity entry; the reason never enters either. Everything is fictional.
"""

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_audit.writer import append_all
from vibesoar_contracts.breaches import BreachDiscovery, BreachRegisterEntry
from vibesoar_db.models import ActivityEntry, AuditRecord, Ticket
from vibesoar_db.models import TicketDiscoveredCorrection as CorrectionRow
from vibesoar_policy import CID_MASK

from . import helpers as h
from .conftest import DISCOVERED, Caller, outbox_count, outbox_since
from .test_closure import fadp_reported
from .test_no_notice_clocks import DISPENSED, register_clock
from .test_register import cid_breach, cid_dpo

REASON = "The processor's first mail reached the DPO earlier than noted."


async def discovery(client: httpx.AsyncClient, ticket: str) -> BreachDiscovery:
    response = await client.get(f"/breaches/{ticket}/discovered-at")
    assert response.status_code == 200, response.text
    return BreachDiscovery.model_validate(response.json())


async def ask(
    client: httpx.AsyncClient,
    caller: Caller,
    ticket: str,
    at: datetime = DISCOVERED,
    *,
    reason: str = REASON,
    by: str = "dpo-ch-1",
) -> httpx.Response:
    caller.use(by)
    return await client.put(
        f"/breaches/{ticket}/discovered-at",
        json={"discoveredAt": at.isoformat(), "reason": reason},
    )


async def decide(
    client: httpx.AsyncClient,
    caller: Caller,
    ticket: str,
    sha256: str,
    *,
    by: str = "dpo-ch-2",
    decision: str = "approve",
) -> httpx.Response:
    caller.use(by)
    return await client.post(
        f"/breaches/{ticket}/discovered-at/decision",
        json={"decision": decision, "sha256": sha256, "note": "Checked against the mail."},
    )


async def asked(client: httpx.AsyncClient, caller: Caller, ticket: str) -> str:
    """Ask for the correction to ``DISCOVERED``; the pending request's hash."""
    response = await ask(client, caller, ticket)
    assert response.status_code == 200, response.text
    view = BreachDiscovery.model_validate(response.json())
    (pending,) = [r for r in view.requests if r.status == "pending"]
    return pending.sha256


async def report(client: httpx.AsyncClient, ticket: str) -> BreachRegisterEntry:
    response = await client.get("/breaches/register")
    assert response.status_code == 200, response.text
    (item,) = [i for i in response.json()["items"] if i["ticketId"] == ticket]
    return BreachRegisterEntry.model_validate(item)


async def stored_awareness(session: AsyncSession, ticket: str) -> datetime | None:
    return await session.scalar(
        select(Ticket.discovered_at)
        .where(Ticket.id == ticket)
        .execution_options(populate_existing=True)
    )


async def test_a_request_moves_nothing_until_another_dpo_approves_it(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await h.create(client, caller)
    sha = await asked(client, caller, ticket)
    assert await stored_awareness(session, ticket) == h.AWARE
    caller.use("dpo-ch-2")
    waiting = await discovery(client, ticket)
    assert waiting.discovered_at == h.AWARE
    assert waiting.corrections == []
    (request,) = waiting.requests
    assert (request.status, request.previous_at, request.discovered_at) == (
        "pending",
        h.AWARE,
        DISCOVERED,
    )
    assert (request.requested_by, request.reason) == ("dpo-ch-1", REASON)

    approved = await decide(client, caller, ticket, sha)
    assert approved.status_code == 200, approved.text
    view = BreachDiscovery.model_validate(approved.json())
    assert view.discovered_at == DISCOVERED
    assert await stored_awareness(session, ticket) == DISCOVERED
    (correction,) = view.corrections
    assert (correction.previous_at, correction.corrected_at) == (h.AWARE, DISCOVERED)
    assert (correction.requested_by, correction.approved_by) == ("dpo-ch-1", "dpo-ch-2")
    assert view.requests[0].status == "approved"
    assert view.requests[0].decided_by == "dpo-ch-2"


async def test_a_correction_without_a_second_approver_does_not_apply(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The requester never decides their own correction, nor do the SOC analyst who opened
    the breach, the other team, the auditor or the admin. A rejection ends it: still nothing
    moves."""
    ticket = await h.create(client, caller)
    sha = await asked(client, caller, ticket)
    own = await decide(client, caller, ticket, sha, by="dpo-ch-1")
    assert own.status_code == 403, own.text
    assert own.json()["details"]["reason"] == "self_approval"
    for name, status in (("rkeller", 403), ("dpo-eu-1", 404), ("aweber", 403), ("tadmin", 404)):
        refused = await decide(client, caller, ticket, sha, by=name)
        assert refused.status_code == status, (name, refused.text)
    assert await stored_awareness(session, ticket) == h.AWARE
    caller.use("dpo-ch-1")
    assert (await discovery(client, ticket)).requests[0].status == "pending"
    rejected = await decide(client, caller, ticket, sha, decision="reject")
    assert rejected.status_code == 200, rejected.text
    assert await stored_awareness(session, ticket) == h.AWARE
    view = BreachDiscovery.model_validate(rejected.json())
    assert (view.requests[0].status, view.corrections) == ("rejected", [])
    again = await decide(client, caller, ticket, sha, by="dpo-ch-3")
    assert again.status_code == 409
    assert again.json()["details"]["reason"] == "already_decided"


async def test_the_decision_is_bound_to_the_request_it_reviewed(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await h.create(client, caller)
    await asked(client, caller, ticket)
    other = await decide(client, caller, ticket, "0" * 64)
    assert other.status_code == 409
    assert other.json()["details"]["reason"] == "hash_mismatch"
    nothing = await h.create(client, caller)
    caller.use("dpo-ch-2")
    unasked = await decide(client, caller, nothing, "0" * 64)
    assert unasked.status_code == 409
    assert unasked.json()["details"]["reason"] == "not_waiting_for_approval"
    assert await stored_awareness(session, ticket) == h.AWARE


async def test_one_request_waits_at_a_time_and_the_same_one_twice_changes_nothing(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await h.create(client, caller)
    await asked(client, caller, ticket)
    before = await outbox_count(session)
    same = await ask(client, caller, ticket)
    assert same.status_code == 200, same.text
    assert await outbox_since(session, before) == []
    other = await ask(client, caller, ticket, DISCOVERED + timedelta(minutes=5), by="dpo-ch-3")
    assert other.status_code == 409
    assert other.json()["details"]["reason"] == "correction_pending"
    caller.use("dpo-ch-1")
    assert len((await discovery(client, ticket)).requests) == 1


async def test_a_correction_without_a_reason_is_refused(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await h.create(client, caller)
    caller.use("dpo-ch-1")
    before = await outbox_count(session)
    missing = await client.put(
        f"/breaches/{ticket}/discovered-at", json={"discoveredAt": DISCOVERED.isoformat()}
    )
    assert missing.status_code == 422, missing.text
    for reason in ("", "Too short.", " " * 25, "​" * 20 + "x"):
        refused = await ask(client, caller, ticket, reason=reason)
        assert refused.status_code == 422, (reason, refused.text)
    cid = await ask(client, caller, ticket, reason="The client CH9300762011623852957 called.")
    assert cid.status_code == 422, cid.text
    assert await outbox_since(session, before) == []
    assert (await discovery(client, ticket)).requests == []


async def test_a_correction_to_a_later_time_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """A later awareness would push every clock out (PD1): refused, with its message."""
    ticket = await h.create(client, caller)
    later = await ask(client, caller, ticket, h.AWARE + timedelta(hours=1))
    assert later.status_code == 409
    body = later.json()
    assert body["details"]["reason"] == "discovered_only_earlier"
    assert body["message"] == (
        "A correction moves awareness earlier only: a running clock never extends"
    )
    before_parent = await ask(client, caller, ticket, DISCOVERED - timedelta(hours=1))
    assert before_parent.status_code == 422
    assert before_parent.json()["details"]["reason"] == "discovered_before_parent"
    caller.use("dpo-ch-1")
    assert (await discovery(client, ticket)).requests == []


async def test_only_the_dpo_team_asks(client: httpx.AsyncClient, caller: Caller) -> None:
    ticket = await h.create(client, caller)
    for name, status in (("rkeller", 403), ("aweber", 403), ("dpo-eu-1", 404), ("tadmin", 404)):
        refused = await ask(client, caller, ticket, by=name)
        assert refused.status_code == status, (name, refused.text)


async def test_a_pending_correction_blocks_closing(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await fadp_reported(client, caller, DISPENSED)
    sha = await asked(client, caller, ticket)
    caller.use("dpo-ch-1")
    refused = await h.transition(client, ticket, "closed")
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["reason"] == "discovery_correction_pending"
    assert (await decide(client, caller, ticket, sha, decision="reject")).status_code == 200
    caller.use("dpo-ch-1")
    assert (await h.transition(client, ticket, "closed")).status_code == 200
    closed = await ask(client, caller, ticket, DISCOVERED + timedelta(minutes=1))
    assert closed.status_code == 409
    assert closed.json()["details"]["reason"] == "breach_closed"


async def test_a_correction_to_an_earlier_date_moves_the_deadlines_and_makes_a_submission_late(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The FADP report counts 72 hours from awareness. Submitted 10 minutes before its due
    time, it was on time; the awareness corrected 30 minutes earlier puts the due time 20
    minutes before the submission. The submission stays as sent, and the register shows
    it late."""
    caller.now = h.AWARE + timedelta(hours=72) - timedelta(minutes=5)
    ticket = await fadp_reported(client, caller, {"subjectInformationNeeded": "yes"})
    caller.use("dpo-ch-1")
    before = register_clock(await report(client, ticket), rule="report")
    assert before["dueAt"] == (h.AWARE + timedelta(hours=72)).isoformat().replace("+00:00", "Z")
    assert before["late"] is False
    submitted_at = before["metAt"]

    sha = await asked(client, caller, ticket)
    caller.use("dpo-ch-1")
    assert register_clock(await report(client, ticket), rule="report") == before
    assert (await decide(client, caller, ticket, sha)).status_code == 200

    caller.use("dpo-ch-1")
    entry = await report(client, ticket)
    after = register_clock(entry, rule="report")
    assert after["dueAt"] == (DISCOVERED + timedelta(hours=72)).isoformat().replace("+00:00", "Z")
    assert (after["metAt"], after["late"]) == (submitted_at, True)
    assert entry.discovered_at == DISCOVERED
    (fadp,) = [o for o in entry.obligations if o.regime_id == "fadp-art24"]
    (submission,) = fadp.submissions
    assert submission.submitted_at.isoformat().replace("+00:00", "Z") == submitted_at
    late = await client.get("/breaches/register", params={"deadline": "late"})
    assert ticket in {i["ticketId"] for i in late.json()["items"]}
    overdue = await client.get("/breaches/register", params={"deadline": "overdue"})
    assert ticket not in {i["ticketId"] for i in overdue.json()["items"]}, "met, if late"


async def test_a_clock_not_required_stays_not_required_past_its_moved_due_time(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The data-subject clock runs from the classification (72 h) or from awareness
    (144 h), the earlier; the FADP decided 80 hours after awareness, so awareness counts.
    The correction moves it 30 minutes earlier; past that moved due time (and before the
    old one) it is still not required: never late, never overdue."""
    caller.now = h.AWARE + timedelta(hours=80)
    ticket = await fadp_reported(client, caller, DISPENSED)
    sha = await asked(client, caller, ticket)
    assert (await decide(client, caller, ticket, sha)).status_code == 200
    caller.now = DISCOVERED + timedelta(hours=144, minutes=5)
    assert caller.now < h.AWARE + timedelta(hours=144)
    caller.use("dpo-ch-1")
    entry = await report(client, ticket)
    subjects = register_clock(entry)
    assert subjects["dueAt"] == (
        (DISCOVERED + timedelta(hours=144)).isoformat().replace("+00:00", "Z")
    )
    assert subjects["notRequired"] is not None
    assert subjects["late"] is False
    late_rules = [d.rule_id for o in entry.obligations for d in o.deadlines if d.late]
    assert late_rules == ["report"], "the report was submitted after its due time"
    overdue = await client.get("/breaches/register", params={"deadline": "overdue"})
    assert ticket not in {i["ticketId"] for i in overdue.json()["items"]}


async def test_each_step_is_one_event_with_the_earlier_time_and_never_the_reason(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await h.create(client, caller)
    before = await outbox_count(session)
    sha = await asked(client, caller, ticket)
    approved = await decide(client, caller, ticket, sha)
    assert approved.status_code == 200, approved.text
    added = [e for e in await outbox_since(session, before) if e.activity_processed_at is None]
    assert [e.event_type for e in added] == [
        "breach.discovered_correction_requested",
        "breach.discovered_corrected",
    ]
    requested, corrected = added
    for event in added:
        assert REASON not in json.dumps(event.payload)
        assert event.payload["previousAt"] == h.AWARE.isoformat()
        assert event.payload["discoveredAt"] == DISCOVERED.isoformat()
    assert (requested.actor_id, corrected.actor_id) == ("dpo-ch-1", "dpo-ch-2")
    assert corrected.payload["requestedBy"] == "dpo-ch-1"
    assert corrected.payload["decision"] == "approve"

    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        assert await process_pending(session, limit=1000) >= 2
        await session.run_sync(lambda s: append_all(s))
        for event in added:
            entries = list(
                await session.scalars(
                    select(ActivityEntry).where(ActivityEntry.event_ref == str(event.event_id))
                )
            )
            records = await session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.details["eventId"].astext == str(event.event_id))
            )
            (entry,) = entries
            assert records == 1, event.event_type
            assert "2026-10-27 08:12 UTC" in entry.text_md, entry.text_md
            assert "2026-10-27 07:42 UTC" in entry.text_md, entry.text_md
            assert REASON not in entry.text_md
        stored = list(
            await session.scalars(select(CorrectionRow).where(CorrectionRow.ticket_id == ticket))
        )
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    (row,) = stored
    assert (row.previous_at, row.corrected_at, row.reason) == (h.AWARE, DISCOVERED, REASON)


async def test_reading_the_awareness_is_a_sensitive_read(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await h.create(client, caller)
    await asked(client, caller, ticket)
    before = await outbox_count(session)
    caller.use("aweber")
    view = await discovery(client, ticket)
    (record,) = await outbox_since(session, before)
    assert record.event_type == "ticket.breach_discovery_read"
    assert record.activity_processed_at is not None, "never an activity entry"
    assert (record.aggregate_id, record.actor_id) == (ticket, "aweber")
    assert record.payload["requestIds"] == [str(view.requests[0].id)]
    assert REASON not in json.dumps(record.payload)


async def test_a_cid_breach_reads_its_rationale_and_reasons_masked_without_need_to_know(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await cid_breach(client, caller)
    caller.principal = cid_dpo("dpo-ch-1")
    response = await client.put(
        f"/breaches/{ticket}/discovered-at",
        json={"discoveredAt": DISCOVERED.isoformat(), "reason": REASON},
    )
    assert response.status_code == 200, response.text
    revealed = BreachDiscovery.model_validate(response.json())
    assert revealed.requests[0].reason == REASON, "the cid-cleared team reveals it"
    caller.principal = cid_dpo("dpo-ch-3")
    decided = await client.post(
        f"/breaches/{ticket}/discovered-at/decision",
        json={"decision": "approve", "sha256": revealed.requests[0].sha256},
    )
    assert decided.status_code == 200, decided.text
    for reader in ("dpo-ch-2", "aweber"):
        caller.use(reader)
        view = await discovery(client, ticket)
        assert view.discovered_rationale == CID_MASK, reader
        assert {c.reason for c in view.corrections} == {CID_MASK}, reader
        assert {r.reason for r in view.requests} == {CID_MASK}, reader
        assert view.discovered_at == DISCOVERED


def test_the_utc_minute_of_the_activity_sentence() -> None:
    from vibesoar_api.breaches.service import _at

    assert _at(datetime(2026, 10, 27, 9, 12, 30, tzinfo=UTC)) == "2026-10-27 09:12 UTC"


@pytest.mark.parametrize("state", ["assessing", "signed_off"])
async def test_a_correction_is_asked_and_decided_in_any_open_state(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, state: str
) -> None:
    if state == "assessing":
        ticket = await h.create(client, caller)
        await h.assign(client, caller, ticket, "dpo-ch-1")
        assert (await h.transition(client, ticket, "assessing")).status_code == 200
    else:
        ticket = (await h.signed_off_breach(client, caller)).ticket_id
    sha = await asked(client, caller, ticket)
    assert (await decide(client, caller, ticket, sha, by="dpo-ch-3")).status_code == 200
    assert await stored_awareness(session, ticket) == DISCOVERED
