"""AN-022: the reveal (ADR 0029 IR5): HR, then Legal; the identity for the named readers only,
until the reveal ends (frozen clock); one ``insider.subject_read`` per read; notifications
without title or subject; the DPO told that a reveal happened, never whom."""

from datetime import timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import Notification, OutboxEvent

from .conftest import (
    REASON,
    SUBJECT,
    SUBJECT_ALIASES,
    Caller,
    assert_one_entry_and_record,
    frozen_now,
    open_case,
    outbox_count,
    outbox_since,
    system,
    world,
)


async def _case(client: httpx.AsyncClient, caller: Caller) -> str:
    caller.now = frozen_now()
    opened = await open_case(client, caller)
    assert opened.status_code == 201, opened.text
    case_id = str(opened.json()["ticketId"])
    started = await client.post(f"/insider-cases/{case_id}/investigation")
    assert started.status_code == 200, started.text
    return case_id


async def _request(
    client: httpx.AsyncClient, caller: Caller, case_id: str, readers: list[str] | None = None
) -> httpx.Response:
    caller.use("pfrei")
    return await client.post(
        f"/insider-cases/{case_id}/reveals",
        json={"reason": REASON, "readers": readers or [], "durationDays": 14},
    )


async def _decide(
    client: httpx.AsyncClient, caller: Caller, case_id: str, reveal_id: str, who: str
) -> httpx.Response:
    caller.use(who)
    return await client.post(
        f"/insider-cases/{case_id}/reveals/{reveal_id}/decision",
        json={"decision": "approve", "note": "Proportionate to the trigger."},
    )


async def test_hr_then_legal_reveal_the_subject_to_the_named_readers_until_it_ends(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Legal before HR is refused: the steps run in order. With the frozen clock, the reveal
    ends exactly 14 days after Legal's approval."""
    with world():
        case_id = await _case(client, caller)
        requested = await _request(client, caller, case_id, ["irt2"])
        assert requested.status_code == 201, requested.text
        reveal_id = requested.json()["id"]
        early = await _decide(client, caller, case_id, reveal_id, "ylang")
        assert early.status_code in {403, 404}, early.text
        hr = await _decide(client, caller, case_id, reveal_id, "hbaer")
        assert hr.status_code == 200, hr.text
        assert hr.json()["status"] == "requested"
        legal = await _decide(client, caller, case_id, reveal_id, "ylang")
        assert legal.status_code == 200, legal.text
        assert legal.json()["status"] == "approved"
        assert legal.json()["approvedBy"] == ["hbaer", "ylang"]

        for reader in ("pfrei", "irt2"):
            caller.use(reader)
            before = await outbox_count(session)
            subject = await client.get(f"/insider-cases/{case_id}/subject")
            assert subject.status_code == 200, (reader, subject.text)
            assert subject.json()["userEntityId"] == SUBJECT
            reads = await outbox_since(session, before)
            assert [e.event_type for e in reads] == ["insider.subject_read"]
            grant = (await client.get(f"/insider-cases/{case_id}")).json()["reveal"]
            assert grant["approvedBy"] == ["hbaer", "ylang"]

        for outsider in ("irt3", "hbaer", "ylang", "aweber", "rkeller", "tadmin"):
            caller.use(outsider)
            refused = await client.get(f"/insider-cases/{case_id}/subject")
            assert refused.status_code == 404, (outsider, refused.text)

        caller.use("irt2")
        approved_at = caller.now
        caller.now = approved_at + timedelta(days=14) - timedelta(seconds=1)
        assert (await client.get(f"/insider-cases/{case_id}/subject")).status_code == 200
        caller.now = approved_at + timedelta(days=14)
        ended = await client.get(f"/insider-cases/{case_id}/subject")
        assert ended.status_code == 404, ended.text
        case = (await client.get(f"/insider-cases/{case_id}")).json()
        assert case["reveal"] is None
        assert not any(a.casefold() in str(case).casefold() for a in SUBJECT_ALIASES)


async def test_the_reveal_steps_refuse_the_requester_a_reader_twice_and_outsiders(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        case_id = await _case(client, caller)
        reveal_id = (await _request(client, caller, case_id, ["hstutz"])).json()["id"]
        own = await _decide(client, caller, case_id, reveal_id, "pfrei")
        assert own.status_code in {403, 404}, own.text
        reader = await _decide(client, caller, case_id, reveal_id, "hstutz")
        assert reader.status_code == 403, reader.text
        assert reader.json()["details"]["reason"] == "named_reader"
        outsider = await _decide(client, caller, case_id, reveal_id, "hr-outsider")
        assert outsider.status_code in {403, 404}, outsider.text
        assert (await _decide(client, caller, case_id, reveal_id, "hbaer")).status_code == 200
        twice = await _decide(client, caller, case_id, reveal_id, "hbaer")
        assert twice.status_code == 403, twice.text
        assert twice.json()["details"]["reason"] == "same_approver_twice"


async def test_one_rejection_ends_the_request(client: httpx.AsyncClient, caller: Caller) -> None:
    """Nothing waits for Legal any more, so Legal no longer reads the case."""
    with world():
        case_id = await _case(client, caller)
        reveal_id = (await _request(client, caller, case_id)).json()["id"]
        caller.use("hbaer")
        rejected = await client.post(
            f"/insider-cases/{case_id}/reveals/{reveal_id}/decision",
            json={"decision": "reject", "note": "Not proportionate yet."},
        )
        assert rejected.status_code == 200, rejected.text
        assert rejected.json()["status"] == "rejected"
        again = await _decide(client, caller, case_id, reveal_id, "ylang")
        assert again.status_code == 404, again.text
        caller.use("hbaer")
        decided = await client.post(
            f"/insider-cases/{case_id}/reveals/{reveal_id}/decision",
            json={"decision": "approve", "note": ""},
        )
        assert decided.status_code == 409, decided.text
        assert decided.json()["details"]["reason"] == "request_decided"


async def test_a_reveal_is_one_audit_record_and_activity_entry_per_call(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _case(client, caller)
        before = await outbox_count(session)
        reveal_id = (await _request(client, caller, case_id)).json()["id"]
        await assert_one_entry_and_record(session, await outbox_since(session, before))
        for who in ("hbaer", "ylang"):
            before = await outbox_count(session)
            assert (await _decide(client, caller, case_id, reveal_id, who)).status_code == 200
            await assert_one_entry_and_record(session, await outbox_since(session, before))


async def test_notifications_carry_neither_title_nor_subject(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A notification is a kind and ids: neither the title nor the subject can be in it."""
    with world():
        case_id = await _case(client, caller)
        reveal_id = (await _request(client, caller, case_id)).json()["id"]
        rows = await system(session, select(Notification).where(Notification.ticket_id == case_id))
        assert {(n.user_id, n.kind) for n in rows} == {
            ("hbaer", "insider_decision"),
            ("hstutz", "insider_decision"),
        }
        await _decide(client, caller, case_id, reveal_id, "hbaer")
        await _decide(client, caller, case_id, reveal_id, "ylang")
        rows = await system(session, select(Notification).where(Notification.ticket_id == case_id))
        kinds = {(n.user_id, n.kind) for n in rows}
        assert ("ylang", "insider_decision") in kinds
        assert ("mkessler", "insider_decision") in kinds
        assert ("nmarti", "insider_reveal_granted") in kinds, "the DPO is told (ADR 0029 Q3)"
        columns = {c.name for c in Notification.__table__.columns}
        assert columns == {
            "id",
            "user_id",
            "kind",
            "ticket_id",
            "actor_id",
            "created_at",
            "read_at",
        }
        for row in rows:
            values = " ".join(str(getattr(row, c)) for c in columns).casefold()
            assert "insider risk case" not in values
            assert not any(a.casefold() in values for a in SUBJECT_ALIASES)
        events = await system(
            session, select(OutboxEvent).where(OutboxEvent.aggregate_id == case_id)
        )
        for event in events:
            dumped = str(event.payload).casefold()
            assert not any(a.casefold() in dumped for a in SUBJECT_ALIASES), event.event_type


async def test_closing_ends_every_reveal(client: httpx.AsyncClient, caller: Caller) -> None:
    with world():
        case_id = await _case(client, caller)
        reveal_id = (await _request(client, caller, case_id)).json()["id"]
        await _decide(client, caller, case_id, reveal_id, "hbaer")
        await _decide(client, caller, case_id, reveal_id, "ylang")
        caller.use("pfrei")
        assert (await client.get(f"/insider-cases/{case_id}/subject")).status_code == 200
        closed = await client.post(
            f"/insider-cases/{case_id}/close",
            json={"rationale": "The copy was the approved hand-over list of the line manager."},
        )
        assert closed.status_code == 200, closed.text
        assert closed.json()["outcome"]["kind"] == "no_finding"
        assert (await client.get(f"/insider-cases/{case_id}/subject")).status_code == 404
