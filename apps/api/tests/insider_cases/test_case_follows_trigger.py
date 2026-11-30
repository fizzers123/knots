"""AN-054 (ADR 0029 IR1): a trigger raised to ``cid`` raises its insider case, a person who
works the case raises it with a note, and a case never falls.

- The incident's raise (``updateTicket``, the only path that raises an incident) raises
  every case it triggered, open or closed, in the same transaction: one
  ``insider.case_raised`` per case (one audit record and one activity entry), KNOTS as the
  actor. A team member without ``cid`` reads the case masked from then on; an approved
  reveal naming such a person ends (its own ``insider.reveal_expired``), such an assignee is
  unassigned.
- Lowering the incident changes no case.
- ``raiseInsiderCaseClassification``: upward only, by a person who works the case and is
  cleared for the new level, with a note (pseudonymised; only its hash in the audit
  record, never in the activity or a notification), behind the same rate limit and
  cross-origin guard as every write.

Fictional: the demo DLP story ``SEC-INC-48198`` and its subject (``conftest``)."""

import re

import httpx
import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.security.ratelimit import address_buckets, user_bucket
from vibesoar_audit.writer import append_all
from vibesoar_contracts.enums import Classification
from vibesoar_db.models import ActivityEntry, AuditRecord, InsiderReveal, Notification, OutboxEvent
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_policy import CID_MASK
from vibesoar_policy.model import Decision, allow

from .conftest import (
    DLP,
    REASON,
    SUBJECT_ALIASES,
    Caller,
    frozen_now,
    open_case,
    outbox_count,
    outbox_since,
    system,
    world,
)

RAISER = "irtlegal"
"""Raises the DLP incident: a member of its team who keeps ``cid`` outside insider cases
(also in Legal), so ``ticket.reclassify`` to ``cid`` is in scope."""
HR = {
    "kind": "hr_referral",
    "reference": "HR-ER-2026-0099",
    "summary": "HR referred the person in writing; the text stays with HR.",
}
DESCRIPTION = "Subject A copied a client list; the review of the USB log is pending."
NOTE = "HR's referral now quotes the client list u10227@privatbank.example copied to USB."
"""A note that names the subject: stored and shown pseudonymised."""


async def _case(
    client: httpx.AsyncClient,
    caller: Caller,
    *,
    trigger: dict[str, str] | None = None,
    who: str = "esutter",
) -> str:
    opened = await open_case(
        client,
        caller,
        who=who,
        trigger=trigger,
        classification="confidential",
        description=DESCRIPTION,
    )
    assert opened.status_code == 201, opened.text
    assert opened.json()["classification"] == "confidential"
    return str(opened.json()["ticketId"])


async def _raise_incident(
    client: httpx.AsyncClient, caller: Caller, level: str = "cid"
) -> httpx.Response:
    caller.use(RAISER)
    return await client.patch(f"/tickets/{DLP}", json={"classification": level})


async def _level(session: AsyncSession, ticket_id: str) -> Classification:
    [found] = await system(
        session, select(TicketRow.classification).where(TicketRow.id == ticket_id)
    )
    return found


async def _each_one_entry_and_record(session: AsyncSession, events: list[OutboxEvent]) -> None:
    """Every event is one audit record and one activity entry (the real consumer and
    audit writer)."""
    await process_pending(session, limit=1000)
    await session.run_sync(lambda s: append_all(s))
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


async def _entry_text(session: AsyncSession, event: OutboxEvent) -> str:
    [found] = await system(
        session,
        select(ActivityEntry.text_md).where(ActivityEntry.event_ref == str(event.event_id)),
    )
    return str(found)


async def test_raising_the_incident_to_cid_raises_every_case_it_triggered(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """From then on the team member without cid reads the case masked, and the case page
    shows that the classification came from the trigger, and when."""
    with world():
        first = await _case(client, caller)
        second = await _case(client, caller)
        caller.use("esutter")
        closed = await client.post(f"/insider-cases/{second}/investigation")
        assert closed.status_code == 200, closed.text
        closed = await client.post(f"/insider-cases/{second}/close", json={"rationale": REASON})
        assert closed.status_code == 200, closed.text
        outside = await _case(client, caller, trigger=HR, who="hbaer")
        caller.use("irtconf")
        before_raise = await client.get(f"/insider-cases/{first}")
        assert before_raise.json()["descriptionMd"] == DESCRIPTION

        count = await outbox_count(session)
        raised = await _raise_incident(client, caller)
        assert raised.status_code == 200, raised.text
        assert await _level(session, DLP) is Classification.CID
        assert await _level(session, first) is Classification.CID
        assert await _level(session, second) is Classification.CID, "a closed case rises too"
        assert await _level(session, outside) is Classification.CONFIDENTIAL

        events = await outbox_since(session, count)
        kinds = sorted((e.event_type, e.aggregate_id) for e in events)
        assert kinds == sorted(
            [
                ("ticket.updated", DLP),
                ("insider.case_raised", first),
                ("insider.case_raised", second),
            ]
        )
        for event in events:
            if event.event_type != "insider.case_raised":
                continue
            assert event.actor_id is None, "KNOTS raises the case"
            payload = event.payload
            assert payload["source"] == "trigger"
            assert payload["fromClassification"] == "confidential"
            assert payload["toClassification"] == "cid"
            assert payload["triggerTicketId"] == DLP
            assert payload["raisedBy"] == RAISER
            assert payload["noteSha256"] is None
        await _each_one_entry_and_record(session, events)
        note = await _entry_text(session, next(e for e in events if e.aggregate_id == first))
        assert "from confidential to cid" in note
        assert DLP in note

        caller.use("irtconf")
        masked = await client.get(f"/insider-cases/{first}")
        assert masked.status_code == 200, masked.text
        assert masked.json()["classification"] == "cid"
        assert masked.json()["descriptionMd"] == CID_MASK
        assert DESCRIPTION not in masked.text
        commented = await client.post(
            f"/insider-cases/{first}/comments", json={"textMd": "Still on it."}
        )
        assert commented.status_code == 403, commented.text

        caller.use("esutter")
        case = (await client.get(f"/insider-cases/{first}")).json()
        [shown] = case["classificationRaises"]
        assert (shown["source"], shown["triggerTicketId"]) == ("trigger", DLP)
        assert (shown["fromClassification"], shown["toClassification"]) == ("confidential", "cid")
        assert shown["raisedBy"] is None
        assert shown["raisedAt"]


async def test_a_case_at_or_above_the_new_level_does_not_move(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        opened = await open_case(client, caller, who="esutter", classification="cid")
        assert opened.status_code == 201, opened.text
        count = await outbox_count(session)
        assert (await _raise_incident(client, caller)).status_code == 200
        kinds = [e.event_type for e in await outbox_since(session, count)]
        assert kinds == ["ticket.updated"]


async def test_lowering_the_incident_changes_no_case(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No route proposes a downgrade, so the approved one is simulated: the policy's
    answer and the database flag that ``authorize_reclassification`` sets after an
    approved downgrade. The cases keep their level and nothing is written about them."""
    with world():
        raised_case = await _case(client, caller)
        assert (await _raise_incident(client, caller)).status_code == 200
        assert await _level(session, raised_case) is Classification.CID
        cid_case = await open_case(client, caller, who="esutter", classification="cid")
        assert cid_case.status_code == 201, cid_case.text
        cid_id = str(cid_case.json()["ticketId"])

        async def approved(db: AsyncSession, *_: object, **__: object) -> Decision:
            await db.execute(text("SELECT set_config('vibesoar.reclassify_approved', 'on', true)"))
            return allow()

        monkeypatch.setattr("vibesoar_api.tickets.mutations.authorize_reclassification", approved)
        for level in ("confidential", "internal"):
            count = await outbox_count(session)
            lowered = await _raise_incident(client, caller, level)
            assert lowered.status_code == 200, lowered.text
            assert await _level(session, DLP) is Classification(level)
            assert [e.event_type for e in await outbox_since(session, count)] == ["ticket.updated"]
            assert await _level(session, raised_case) is Classification.CID
            assert await _level(session, cid_id) is Classification.CID


async def _approved_reveal(
    client: httpx.AsyncClient, caller: Caller, case_id: str, requester: str, readers: list[str]
) -> str:
    caller.use(requester)
    asked = await client.post(
        f"/insider-cases/{case_id}/reveals",
        json={"reason": REASON, "readers": readers, "durationDays": 14},
    )
    assert asked.status_code == 201, asked.text
    reveal_id = str(asked.json()["id"])
    for who in ("hbaer", "ylang"):
        caller.use(who)
        decided = await client.post(
            f"/insider-cases/{case_id}/reveals/{reveal_id}/decision",
            json={"decision": "approve", "note": "Proportionate to the trigger."},
        )
        assert decided.status_code == 200, decided.text
    return reveal_id


async def test_a_reveal_of_an_uncleared_reader_ends_and_the_uncleared_assignee_is_unassigned(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.now = frozen_now()
    with world():
        case_id = await _case(client, caller, who="irtconf")
        caller.use("irtconf")
        started = await client.post(f"/insider-cases/{case_id}/investigation")
        assert started.status_code == 200, started.text
        assert started.json()["assigneeId"] == "irtconf"
        losing = await _approved_reveal(client, caller, case_id, "esutter", ["irtconf"])
        keeping = await _approved_reveal(client, caller, case_id, "esutter", ["irt2"])
        caller.use("irtconf")
        assert (await client.get(f"/insider-cases/{case_id}/subject")).status_code == 200

        count = await outbox_count(session)
        assert (await _raise_incident(client, caller)).status_code == 200
        events = [e for e in await outbox_since(session, count) if e.aggregate_id == case_id]
        assert sorted(e.event_type for e in events) == [
            "insider.case_raised",
            "insider.reveal_expired",
        ]
        [raised] = [e for e in events if e.event_type == "insider.case_raised"]
        assert raised.payload["revealsEnded"] == [losing]
        assert raised.payload["previousAssigneeId"] == "irtconf"
        [ended] = [e for e in events if e.event_type == "insider.reveal_expired"]
        assert ended.payload["revealId"] == losing
        assert ended.payload["reason"] == "classification_raised"
        await _each_one_entry_and_record(session, events)

        statuses = dict(
            (str(r.id), r.status)
            for r in await system(
                session, select(InsiderReveal).where(InsiderReveal.case_id == case_id)
            )
        )
        assert statuses == {losing: "expired", keeping: "approved"}
        caller.use("irtconf")
        assert (await client.get(f"/insider-cases/{case_id}/subject")).status_code == 404
        caller.use("irt2")
        assert (await client.get(f"/insider-cases/{case_id}/subject")).status_code == 200
        caller.use("esutter")
        case = (await client.get(f"/insider-cases/{case_id}")).json()
        assert case["assigneeId"] is None


async def _raise_case(
    client: httpx.AsyncClient, caller: Caller, case_id: str, level: str, who: str = "esutter"
) -> httpx.Response:
    caller.use(who)
    return await client.post(
        f"/insider-cases/{case_id}/classification", json={"classification": level, "note": NOTE}
    )


async def test_an_outside_triggers_case_is_raised_by_its_investigator_with_a_note(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _case(client, caller, trigger=HR, who="hbaer")
        count = await outbox_count(session)
        notifications = len(await system(session, select(Notification.id)))
        answer = await _raise_case(client, caller, case_id, "cid")
        assert answer.status_code == 200, answer.text
        body = answer.json()
        assert body["classification"] == "cid"
        [shown] = body["classificationRaises"]
        assert (shown["source"], shown["raisedBy"]) == ("investigator", "esutter")
        assert shown["triggerTicketId"] is None
        assert re.fullmatch(
            r"HR's referral now quotes the client list Subject [A-Z]{1,2} copied to USB\.",
            shown["note"],
        ), shown["note"]
        assert not any(a.casefold() in answer.text.casefold() for a in SUBJECT_ALIASES)

        [event] = await outbox_since(session, count)
        assert event.event_type == "insider.case_raised"
        assert event.actor_id == "esutter"
        assert event.payload["source"] == "investigator"
        assert isinstance(event.payload["noteSha256"], str)
        assert len(event.payload["noteSha256"]) == 64
        assert "client list" not in str(event.payload), "the note's hash only, never its text"
        await _each_one_entry_and_record(session, [event])
        entry = await _entry_text(session, event)
        assert "from confidential to cid" in entry
        assert "client list" not in entry
        assert "Subject" not in entry
        assert not any(a.casefold() in entry.casefold() for a in SUBJECT_ALIASES)
        assert len(await system(session, select(Notification.id))) == notifications

        caller.use("irtconf")
        masked = (await client.get(f"/insider-cases/{case_id}")).json()
        assert masked["classificationRaises"][0]["note"] == CID_MASK


async def test_a_case_is_never_lowered_or_raised_sideways(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _case(client, caller, trigger=HR, who="hbaer")
        assert (await _raise_case(client, caller, case_id, "cid")).status_code == 200
        count = await outbox_count(session)
        for level in ("internal", "confidential", "cid"):
            refused = await _raise_case(client, caller, case_id, level)
            assert refused.status_code == 422, (level, refused.text)
            assert refused.json()["details"]["reason"] == "classification_not_raised"
        assert await _level(session, case_id) is Classification.CID
        assert await outbox_since(session, count) == []


async def test_only_a_person_who_works_the_case_and_is_cleared_raises_it(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _case(client, caller, trigger=HR, who="hbaer")
        count = await outbox_count(session)
        uncleared = await _raise_case(client, caller, case_id, "cid", who="irtconf")
        assert uncleared.status_code == 403, uncleared.text
        assert uncleared.json()["details"]["reason"] == "classification"
        for outsider in ("rkeller", "aweber", "hbaer", "ylang", "tadmin", "nmarti"):
            refused = await _raise_case(client, caller, case_id, "cid", who=outsider)
            assert refused.status_code in {403, 404}, (outsider, refused.text)
        assert await _level(session, case_id) is Classification.CONFIDENTIAL
        assert await outbox_since(session, count) == []


async def test_the_raise_route_is_behind_the_write_guard_and_the_mutation_limits(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    with world():
        case_id = await _case(client, caller, trigger=HR, who="hbaer")
        caller.use("esutter")
        path = f"/api/v1/insider-cases/{case_id}/classification"
        cross = await client.post(
            f"/insider-cases/{case_id}/classification",
            json={"classification": "cid", "note": NOTE},
            headers={"Origin": "https://evil.example"},
        )
        assert cross.status_code == 403, cross.text
        assert await _level(session, case_id) is Classification.CONFIDENTIAL
    scope = {"method": "POST", "path": path, "client": ("192.0.2.10", 40000)}
    assert address_buckets(scope) == [("mutation_ip", "ip:192.0.2.10")]
    assert user_bucket(scope) == ("mutation", "ip:192.0.2.10")


async def test_a_raise_of_a_deleted_case_by_its_trigger_still_happens(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A case the retention sweep deleted keeps its stub and trigger: it rises with the
    trigger, but no person raises it (with a note) any more: a note written now would never
    be erased."""
    with world():
        case_id = await _case(client, caller)
        caller.use("esutter")
        assert (await client.post(f"/insider-cases/{case_id}/investigation")).status_code == 200
        closed = await client.post(f"/insider-cases/{case_id}/close", json={"rationale": REASON})
        assert closed.status_code == 200, closed.text
        await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        await session.execute(
            text(
                "UPDATE insider_cases SET trigger_reference = NULL, trigger_summary = NULL, "
                "outcome_rationale = NULL, deleted_at = now() WHERE ticket_id = :c"
            ),
            {"c": case_id},
        )
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
        assert (await _raise_incident(client, caller)).status_code == 200
        assert await _level(session, case_id) is Classification.CID
        refused = await _raise_case(client, caller, case_id, "cid")
        assert refused.status_code == 404, refused.text
