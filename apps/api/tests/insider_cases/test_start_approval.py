"""AN-044 (ADR 0029 IR2's trigger table): a whistleblowing case leaves ``open`` only after
Legal's approval. The owning team asks (no free text), a ``legal_counsel`` of ``legal``
who is not the requester decides with a note; one audit record and one activity entry
per call; Legal is notified by kind and id only; deny by default for everyone else."""

from datetime import timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import Notification, OutboxEvent

from .conftest import (
    SUBJECT_ALIASES,
    Caller,
    assert_one_entry_and_record,
    open_case,
    outbox_count,
    outbox_since,
    system,
    world,
)

REFERENCE = "WB-2026-0007"
WHISTLEBLOWING = {
    "kind": "whistleblowing_report",
    "reference": REFERENCE,
    "summary": "A whistleblowing report names Demo Employee C (u10227); the report stays there.",
}
APPROVE = {"decision": "approve", "note": "The report names a concrete act; proportionate."}
REJECT = {"decision": "reject", "note": "The report needs the reporter's follow-up first."}


async def _whistleblowing(client: httpx.AsyncClient, caller: Caller, who: str = "pfrei") -> str:
    opened = await open_case(client, caller, trigger=WHISTLEBLOWING, who=who)
    assert opened.status_code == 201, opened.text
    return str(opened.json()["ticketId"])


async def _ask(
    client: httpx.AsyncClient, caller: Caller, case_id: str, who: str = "pfrei"
) -> httpx.Response:
    caller.use(who)
    return await client.post(f"/insider-cases/{case_id}/start-approvals")


async def _decide(
    client: httpx.AsyncClient,
    caller: Caller,
    case_id: str,
    approval_id: str,
    who: str,
    body: dict[str, str] = APPROVE,
) -> httpx.Response:
    caller.use(who)
    return await client.post(
        f"/insider-cases/{case_id}/start-approvals/{approval_id}/decision", json=body
    )


async def _start(client: httpx.AsyncClient, caller: Caller, case_id: str) -> httpx.Response:
    caller.use("pfrei")
    return await client.post(f"/insider-cases/{case_id}/investigation")


def _reason(answer: httpx.Response) -> object:
    return answer.json().get("details", {}).get("reason")


async def test_the_start_passes_only_after_legals_approval(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """None, requested, rejected: ``legal_approval_missing``; approved: the start passes."""
    with world():
        case_id = await _whistleblowing(client, caller)
        none = await _start(client, caller, case_id)
        assert (none.status_code, _reason(none)) == (409, "legal_approval_missing")

        before = await outbox_count(session)
        asked = await _ask(client, caller, case_id)
        assert asked.status_code == 201, asked.text
        first = asked.json()
        assert (first["status"], first["requestedBy"], first["note"]) == (
            "requested",
            "pfrei",
            None,
        )
        await assert_one_entry_and_record(session, await outbox_since(session, before))
        requested = await _start(client, caller, case_id)
        assert (requested.status_code, _reason(requested)) == (409, "legal_approval_missing")
        again = await _ask(client, caller, case_id, "irt2")
        assert (again.status_code, _reason(again)) == (409, "request_pending")

        before = await outbox_count(session)
        rejected = await _decide(client, caller, case_id, first["id"], "ylang", REJECT)
        assert rejected.status_code == 200, rejected.text
        assert (rejected.json()["status"], rejected.json()["decidedBy"]) == ("rejected", "ylang")
        assert rejected.json()["note"] == REJECT["note"]
        await assert_one_entry_and_record(session, await outbox_since(session, before))
        twice = await _decide(client, caller, case_id, first["id"], "mkessler")
        assert twice.status_code in {404, 409}, twice.text
        after_rejection = await _start(client, caller, case_id)
        assert (after_rejection.status_code, _reason(after_rejection)) == (
            409,
            "legal_approval_missing",
        )

        caller.now += timedelta(hours=1)
        second = (await _ask(client, caller, case_id)).json()
        before = await outbox_count(session)
        approved = await _decide(client, caller, case_id, second["id"], "mkessler")
        assert approved.status_code == 200, approved.text
        assert (approved.json()["status"], approved.json()["decidedBy"]) == ("approved", "mkessler")
        await assert_one_entry_and_record(session, await outbox_since(session, before))
        given = await _ask(client, caller, case_id)
        assert (given.status_code, _reason(given)) == (409, "legal_approval_given")

        caller.use("pfrei")
        case = (await client.get(f"/insider-cases/{case_id}")).json()
        assert [a["status"] for a in case["startApprovals"]] == ["approved", "rejected"]
        before = await outbox_count(session)
        started = await _start(client, caller, case_id)
        assert started.status_code == 200, started.text
        assert started.json()["state"] == "investigating"
        await assert_one_entry_and_record(session, await outbox_since(session, before))
        late = await _ask(client, caller, case_id)
        assert (late.status_code, _reason(late)) == (409, "case_not_open")


async def test_every_other_case_needs_no_approval_and_takes_none(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        opened = await open_case(client, caller)
        assert opened.status_code == 201, opened.text
        case_id = opened.json()["ticketId"]
        refused = await _ask(client, caller, case_id)
        assert (refused.status_code, _reason(refused)) == (409, "legal_approval_not_required")
        assert (await _start(client, caller, case_id)).status_code == 200
        case = (await client.get(f"/insider-cases/{case_id}")).json()
        assert case["startApprovals"] == []


async def test_the_requester_and_every_non_legal_reader_cannot_decide(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """The requester holds legal_counsel of legal too: four-eyes still refuses (NFR-05). The
    owning team, HR, the auditor and the DPO read or not, but never decide. Nobody but the
    owning team asks. Once Legal decided, Legal is named and reads the case."""
    with world():
        case_id = await _whistleblowing(client, caller, who="irtlegal")
        asked = await _ask(client, caller, case_id, "irtlegal")
        assert asked.status_code == 201, asked.text
        approval_id = asked.json()["id"]
        own = await _decide(client, caller, case_id, approval_id, "irtlegal")
        assert (own.status_code, _reason(own)) == (403, "self_approval"), own.text
        for who in ("pfrei", "irt2"):
            answer = await _decide(client, caller, case_id, approval_id, who)
            assert (answer.status_code, _reason(answer)) == (403, "no_rule"), (who, answer.text)
        for who in ("hbaer", "hr-outsider", "nmarti", "tadmin", "rkeller"):
            answer = await _decide(client, caller, case_id, approval_id, who)
            assert answer.status_code == 404, (who, answer.text)
        audit = await _decide(client, caller, case_id, approval_id, "aweber")
        assert audit.status_code in {403, 404}, audit.text
        for who in ("ylang", "hbaer", "aweber", "nmarti", "tadmin", "rkeller"):
            answer = await _ask(client, caller, case_id, who)
            assert answer.status_code in {403, 404}, (who, answer.text)
        caller.use("ylang")
        assert (await client.get(f"/insider-cases/{case_id}")).status_code == 200
        decided = await _decide(client, caller, case_id, approval_id, "ylang")
        assert decided.status_code == 200, decided.text
        caller.use("ylang")
        assert (await client.get(f"/insider-cases/{case_id}")).status_code == 200


async def test_a_decision_needs_a_note_and_a_known_request(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        case_id = await _whistleblowing(client, caller)
        approval_id = (await _ask(client, caller, case_id)).json()["id"]
        blank = await _decide(
            client, caller, case_id, approval_id, "ylang", {"decision": "approve"}
        )
        assert blank.status_code == 422, blank.text
        unknown = await _decide(
            client, caller, case_id, "00000000-0000-4000-8000-000000000000", "ylang"
        )
        assert unknown.status_code == 404, unknown.text


async def test_legal_is_notified_by_kind_and_id_only(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The note appears only as its SHA-256."""
    with world():
        case_id = await _whistleblowing(client, caller)
        approval_id = (await _ask(client, caller, case_id)).json()["id"]
        rows = await system(session, select(Notification).where(Notification.ticket_id == case_id))
        assert {(n.user_id, n.kind, n.actor_id) for n in rows} == {
            ("ylang", "insider_decision", "pfrei"),
            ("mkessler", "insider_decision", "pfrei"),
            ("irtlegal", "insider_decision", "pfrei"),
        }
        await _decide(client, caller, case_id, approval_id, "ylang")
        rows = await system(session, select(Notification).where(Notification.ticket_id == case_id))
        columns = [c.name for c in Notification.__table__.columns]
        for row in rows:
            values = " ".join(str(getattr(row, c)) for c in columns).casefold()
            assert not any(a.casefold() in values for a in SUBJECT_ALIASES)
            assert REFERENCE.casefold() not in values
            assert "insider risk case" not in values
        events = await system(
            session, select(OutboxEvent).where(OutboxEvent.aggregate_id == case_id)
        )
        starts = [e for e in events if e.event_type.startswith("insider.start_")]
        assert [e.event_type for e in starts] == [
            "insider.start_requested",
            "insider.start_decided",
        ]
        for event in starts:
            dumped = str(event.payload).casefold()
            assert not any(a.casefold() in dumped for a in SUBJECT_ALIASES), event.event_type
            assert REFERENCE.casefold() not in dumped
            assert APPROVE["note"].casefold() not in dumped


async def test_the_answers_carry_no_alias_of_the_subject(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    with world():
        opened = await open_case(client, caller, trigger=WHISTLEBLOWING)
        assert opened.status_code == 201, opened.text
        case_id, label = opened.json()["ticketId"], opened.json()["pseudonym"]["label"]
        approval_id = (await _ask(client, caller, case_id)).json()["id"]
        named = {"decision": "approve", "note": "Demo Employee C (u10227) is named; proceed."}
        decided = await _decide(client, caller, case_id, approval_id, "ylang", named)
        assert decided.status_code == 200, decided.text
        assert not any(a.casefold() in decided.text.casefold() for a in SUBJECT_ALIASES)
        assert decided.json()["note"] == f"{label} is named; proceed."
        caller.use("aweber")
        case = await client.get(f"/insider-cases/{case_id}")
        assert case.status_code == 200, case.text
        assert case.json()["startApprovals"][0]["status"] == "approved"
        assert not any(a.casefold() in case.text.casefold() for a in SUBJECT_ALIASES)
