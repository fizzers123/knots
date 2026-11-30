"""AN-081: a submission made late by a correction of awareness carries the reason for its
delay.

The GDPR Art. 33 notification is a legal deadline of 72 hours from awareness. Sent on time
it carries no reasons; an approved correction of awareness that puts the due time before
it makes it late, and the controller's DPO team gives the reasons afterwards, as a record
of their own (``breach_delay_reasons``): the submission stays as sent. Until then the
awareness view and the register show it "late, reason missing" and closing is refused
(``delay_reason_missing``). A reason covers its due time; a correction that moves it again
asks again. A ``compliance`` version with a shorter rule asks too, with no correction in
force. Everything is fictional.
"""

import hashlib
import json
import shutil
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_audit.writer import append_all
from vibesoar_compliance import DEFAULT_DATA_DIR, CatalogCache
from vibesoar_compliance.config.active import use_compliance
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_contracts.breaches import BreachDiscovery, BreachDraft, BreachLateSubmission
from vibesoar_db.models import ActivityEntry, AuditRecord, BreachDelayReasonRow
from vibesoar_policy import CID_MASK

from . import helpers as h
from .conftest import DISCOVERED, V2, V3, Caller, outbox_count, outbox_since
from .test_discovery import discovery, report
from .test_register import cid_breach, cid_dpo

REASON = "The awareness was corrected after the notification was sent: the processor's log."
SECOND = "The second correction moved awareness to the incident's discovery, half an hour."
DUE = h.AWARE + timedelta(hours=72)
"""The notification's due time from the awareness first recorded."""
EARLIER = h.AWARE - timedelta(minutes=10)
"""A first correction: ten minutes earlier."""

type Act = Callable[[str], None]


def plain(caller: Caller) -> Act:
    return caller.use


def cleared(caller: Caller) -> Act:
    def act(name: str) -> None:
        caller.principal = cid_dpo(name)

    return act


def _at(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


async def _decide(client: httpx.AsyncClient, ticket: str, regime: str, criteria: list[str]) -> None:
    response = await client.put(
        f"/tickets/{ticket}/reporting/{regime}/assessment",
        json={"applies": bool(criteria), "criteriaMet": criteria, "rationale": "Decided."},
    )
    assert response.status_code == 200, response.text


async def notified(client: httpx.AsyncClient, caller: Caller, ticket: str, act: Act) -> str:
    """The signed-off breach ``ticket``: GDPR Art. 33 decided as applying (the other regimes
    not), its notification drafted, approved and submitted five minutes before
    ``caller.now``, the breach notifying (the draft approved by dpo-ch-3, who neither wrote
    it nor opened the breach). The submission's id."""
    act("dpo-ch-1")
    await _decide(client, ticket, "gdpr-art33", ["controller-eu", "risk"])
    await _decide(client, ticket, "fadp-art24", [])
    await _decide(client, ticket, "gdpr-art34", [])
    created = await client.post(
        f"/breaches/{ticket}/drafts",
        json={
            "regimeId": "gdpr-art33",
            "ruleId": "notification",
            "textMd": "A credential stealer reached a mailbox; about 350 persons are concerned.",
        },
    )
    assert created.status_code == 201, created.text
    found = BreachDraft.model_validate(created.json())
    act("dpo-ch-3")
    approved = await client.post(
        f"/breaches/{ticket}/drafts/{found.id}/decision",
        json={"decision": "approve", "sha256": found.sha256},
    )
    assert approved.status_code == 200, approved.text
    act("dpo-ch-1")
    assert (await h.transition(client, ticket, "notifying")).status_code == 200
    submitted = await client.post(
        f"/tickets/{ticket}/reporting/gdpr-art33/submissions",
        json={
            "ruleId": "notification",
            "submittedAt": (caller.now - timedelta(minutes=5)).isoformat(),
            "authorityReference": "CNPD-DEMO-0081",
        },
    )
    assert submitted.status_code == 201, submitted.text
    (submission,) = submitted.json()["submissions"]
    assert "delayReason" not in submission, "sent on time: no reasons"
    return str(submission["id"])


async def reported(client: httpx.AsyncClient, caller: Caller) -> tuple[str, str]:
    """A CH breach from the incident, nobody to inform, signed off, notified as above."""
    ticket = await h.create(client, caller)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    assessed = await h.assess(client, caller, ticket, h.content(subjectInformationNeeded="no"))
    assert (await h.ask_sign_off(client, caller, assessed)).status_code == 200
    assert (await h.decide_sign_off(client, caller, ticket, assessed.sha256)).status_code == 200
    return ticket, await notified(client, caller, ticket, plain(caller))


async def correct(client: httpx.AsyncClient, act: Act, ticket: str, at: datetime) -> None:
    """Asked by dpo-ch-1, approved by dpo-ch-3."""
    act("dpo-ch-1")
    asked = await client.put(
        f"/breaches/{ticket}/discovered-at",
        json={"discoveredAt": at.isoformat(), "reason": "The processor's first mail came earlier."},
    )
    assert asked.status_code == 200, asked.text
    (pending,) = [
        r for r in BreachDiscovery.model_validate(asked.json()).requests if r.status == "pending"
    ]
    act("dpo-ch-3")
    decided = await client.post(
        f"/breaches/{ticket}/discovered-at/decision",
        json={"decision": "approve", "sha256": pending.sha256},
    )
    assert decided.status_code == 200, decided.text


async def give(
    client: httpx.AsyncClient,
    ticket: str,
    submission: str,
    due_at: datetime,
    reason: str = REASON,
) -> httpx.Response:
    return await client.post(
        f"/breaches/{ticket}/delay-reasons",
        json={"submissionId": submission, "dueAt": due_at.isoformat(), "reason": reason},
    )


async def late_one(client: httpx.AsyncClient, ticket: str) -> BreachLateSubmission:
    (found,) = (await discovery(client, ticket)).late_submissions
    return found


async def notification(client: httpx.AsyncClient, ticket: str) -> dict[str, object]:
    entry = await report(client, ticket)
    (art33,) = [o for o in entry.obligations if o.regime_id == "gdpr-art33"]
    (clock,) = [d for d in art33.deadlines if d.rule_id == "notification"]
    return clock.model_dump(mode="json", by_alias=True)


async def closing(client: httpx.AsyncClient, caller: Caller, ticket: str) -> httpx.Response:
    caller.use("dpo-ch-1")
    return await h.transition(client, ticket, "closed")


async def test_a_correction_that_makes_a_submission_late_asks_for_its_reason_and_closing_waits(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.now = DUE - timedelta(minutes=1)
    ticket, submission = await reported(client, caller)
    caller.use("dpo-ch-1")
    assert (await discovery(client, ticket)).late_submissions == [], "on time: nothing asked"
    await correct(client, plain(caller), ticket, EARLIER)

    caller.use("dpo-ch-1")
    late = await late_one(client, ticket)
    moved = EARLIER + timedelta(hours=72)
    assert (late.submission_id, late.regime_id, late.rule_id) == (
        submission,
        "gdpr-art33",
        "notification",
    )
    assert (late.due_at, late.late, late.reason_missing, late.reasons) == (moved, True, True, [])
    clock = await notification(client, ticket)
    assert (clock["late"], clock["delayReasonMissing"], clock.get("delayReason")) == (
        True,
        True,
        None,
    )
    refused = await closing(client, caller, ticket)
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"] == {
        "reason": "delay_reason_missing",
        "submissionIds": [submission],
    }

    caller.use("dpo-ch-2")
    given = await give(client, ticket, submission, moved)
    assert given.status_code == 200, given.text
    (answered,) = BreachDiscovery.model_validate(given.json()).late_submissions
    assert (answered.late, answered.reason_missing) == (True, False)
    (reason,) = answered.reasons
    assert (reason.due_at, reason.reason, reason.given_by) == (moved, REASON, "dpo-ch-2")
    assert reason.corrected_at == EARLIER, "the correction in force when it was given"
    caller.use("dpo-ch-1")
    clock = await notification(client, ticket)
    assert (clock["late"], clock["delayReasonMissing"], clock["delayReason"]) == (
        True,
        False,
        REASON,
    )
    stored = await session.scalar(
        select(func.count())
        .select_from(BreachDelayReasonRow)
        .where(BreachDelayReasonRow.ticket_id == ticket)
    )
    assert stored == 1
    assert (await closing(client, caller, ticket)).status_code == 200


async def test_a_correction_that_leaves_every_submission_on_time_asks_for_nothing(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.now = h.AWARE + timedelta(hours=70)
    ticket, submission = await reported(client, caller)
    await correct(client, plain(caller), ticket, DISCOVERED)
    caller.use("dpo-ch-1")
    view = await discovery(client, ticket)
    assert view.discovered_at == DISCOVERED
    assert view.late_submissions == []
    clock = await notification(client, ticket)
    assert (clock["dueAt"], clock["late"], clock["delayReasonMissing"]) == (
        _at(DISCOVERED + timedelta(hours=72)),
        False,
        False,
    )
    unneeded = await give(client, ticket, submission, DISCOVERED + timedelta(hours=72))
    assert unneeded.status_code == 409, unneeded.text
    assert unneeded.json()["details"]["reason"] == "delay_reason_not_needed"
    assert (await closing(client, caller, ticket)).status_code == 200


async def test_a_submission_sent_late_keeps_the_reason_given_at_recording(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """Sent after its due time, it states its reasons at recording (422 otherwise); a later
    correction never asks again, and that reason stays the one shown."""
    caller.now = DUE + timedelta(hours=1)
    ticket = await h.create(client, caller)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    assert (await h.transition(client, ticket, "assessing")).status_code == 200
    assessed = await h.assess(client, caller, ticket, h.content(subjectInformationNeeded="no"))
    assert (await h.ask_sign_off(client, caller, assessed)).status_code == 200
    assert (await h.decide_sign_off(client, caller, ticket, assessed.sha256)).status_code == 200
    caller.use("dpo-ch-1")
    await _decide(client, ticket, "gdpr-art33", ["controller-eu", "risk"])
    created = await h.draft(client, caller, ticket, regime="gdpr-art33", rule="notification")
    assert created.status_code == 201, created.text
    found = BreachDraft.model_validate(created.json())
    assert (await h.decide_draft(client, caller, found)).status_code == 200
    caller.use("dpo-ch-1")
    at_recording = "The supervisory authority's portal was unavailable for a day."
    submitted = await client.post(
        f"/tickets/{ticket}/reporting/gdpr-art33/submissions",
        json={
            "ruleId": "notification",
            "submittedAt": (caller.now - timedelta(minutes=5)).isoformat(),
            "authorityReference": "CNPD-DEMO-0082",
            "delayReason": at_recording,
        },
    )
    assert submitted.status_code == 201, submitted.text
    await correct(client, plain(caller), ticket, DISCOVERED)
    caller.use("dpo-ch-1")
    assert (await discovery(client, ticket)).late_submissions == []
    clock = await notification(client, ticket)
    assert (clock["late"], clock["delayReasonMissing"], clock["delayReason"]) == (
        True,
        False,
        at_recording,
    )


async def test_a_reason_then_a_correction_that_moves_the_date_again_asks_again(
    client: httpx.AsyncClient, caller: Caller, shorter: CompiledCompliance
) -> None:
    """Late first by a shorter rule (no correction in force), its reason given; then a
    correction of awareness moves the due time again and asks again. One correction only:
    a test runs in one transaction, where two corrections would share their ``created_at``
    (0048's trigger moves ``discoveredAt`` only with a row of the transaction's time) and
    AN-060's order could not tell them apart."""
    caller.now = h.AWARE + timedelta(hours=60)
    ticket, submission = await reported(client, caller)
    with use_compliance(shorter):
        first_due = h.AWARE + timedelta(hours=48)
        caller.use("dpo-ch-1")
        assert (await give(client, ticket, submission, first_due)).status_code == 200
        again = await give(client, ticket, submission, first_due)
        assert again.status_code == 200, "the same reason again changes nothing"
        other = await give(client, ticket, submission, first_due, SECOND)
        assert other.status_code == 409
        assert other.json()["details"]["reason"] == "delay_reason_given", "never replaced"

        await correct(client, plain(caller), ticket, DISCOVERED)
        second_due = DISCOVERED + timedelta(hours=48)
        caller.use("dpo-ch-1")
        late = await late_one(client, ticket)
        assert (late.due_at, late.reason_missing) == (second_due, True)
        assert [r.due_at for r in late.reasons] == [first_due], "the first reason stays"
        assert (await notification(client, ticket))["delayReasonMissing"] is True
        refused = await closing(client, caller, ticket)
        assert refused.json()["details"]["reason"] == "delay_reason_missing"

        stale = await give(client, ticket, submission, first_due, SECOND)
        assert stale.status_code == 409
        assert stale.json()["details"]["reason"] == "due_moved", "bound to the due time seen"
        assert (await give(client, ticket, submission, second_due, SECOND)).status_code == 200
        late = await late_one(client, ticket)
        assert late.reason_missing is False
        assert [r.reason for r in late.reasons] == [SECOND, REASON], "newest first"
        assert [r.corrected_at for r in late.reasons] == [DISCOVERED, None], "its correction"
        assert (await closing(client, caller, ticket)).status_code == 200


async def test_a_reason_is_checked_like_every_breach_text(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.now = DUE - timedelta(minutes=1)
    ticket, submission = await reported(client, caller)
    await correct(client, plain(caller), ticket, EARLIER)
    due = EARLIER + timedelta(hours=72)
    caller.use("dpo-ch-1")
    short = await give(client, ticket, submission, due, "Too late, sorry.")
    assert short.status_code == 422
    iban = await give(client, ticket, submission, due, f"{REASON} CH93 0076 2011 6238 5295 7")
    assert iban.json()["details"]["reason"] == "cid_pattern_remains"
    unknown = await give(client, ticket, "00000000-0000-4000-8000-000000000081", due)
    assert unknown.status_code == 404
    assert (await late_one(client, ticket)).reasons == []


@pytest.fixture(scope="module")
def shorter(tmp_path_factory: pytest.TempPathFactory) -> CompiledCompliance:
    """The compliance of the breach tests with the GDPR Art. 33 notification due 48 hours
    after awareness instead of 72: a later version with a shorter rule."""
    target = tmp_path_factory.mktemp("shorter") / "data"
    shutil.copytree(DEFAULT_DATA_DIR, target)
    for path in [*V2.glob("regime-*.yaml"), *V3.glob("regime-*.yaml")]:
        (target / "regimes" / f"{path.stem.removeprefix('regime-')}.yaml").write_bytes(
            path.read_bytes()
        )
    regime = target / "regimes" / "gdpr-art33.yaml"
    offset = "- { anchor: discovered, amount: 72, unit: hours }"
    content = regime.read_text()
    assert content.count(offset) == 1
    regime.write_text(content.replace(offset, offset.replace("72", "48")))
    return CompiledCompliance.from_catalog(CatalogCache(Path(target)).get())


async def test_a_shorter_rule_makes_a_sent_submission_late_without_a_correction(
    client: httpx.AsyncClient, caller: Caller, shorter: CompiledCompliance, session: AsyncSession
) -> None:
    caller.now = h.AWARE + timedelta(hours=60)
    ticket, submission = await reported(client, caller)
    caller.use("dpo-ch-1")
    assert (await discovery(client, ticket)).late_submissions == []
    with use_compliance(shorter):
        late = await late_one(client, ticket)
        due = h.AWARE + timedelta(hours=48)
        assert (late.due_at, late.reason_missing) == (due, True)
        refused = await closing(client, caller, ticket)
        assert refused.json()["details"]["reason"] == "delay_reason_missing"
        assert (await give(client, ticket, submission, due)).status_code == 200
        (reason,) = (await late_one(client, ticket)).reasons
        assert reason.corrected_at is None, "no correction in force"
        row = await session.scalar(
            select(BreachDelayReasonRow).where(BreachDelayReasonRow.ticket_id == ticket)
        )
        assert row is not None
        assert row.correction_id is None
        assert (await closing(client, caller, ticket)).status_code == 200


async def test_a_reason_is_given_on_a_closed_breach_too(
    client: httpx.AsyncClient, caller: Caller, shorter: CompiledCompliance
) -> None:
    """Giving a reason corrects nothing, so a closed breach takes it (unlike a correction,
    ``breach_closed``): a shorter rule may make its submission late after it closed."""
    caller.now = h.AWARE + timedelta(hours=60)
    ticket, submission = await reported(client, caller)
    assert (await closing(client, caller, ticket)).status_code == 200
    with use_compliance(shorter):
        caller.use("dpo-ch-1")
        assert (await late_one(client, ticket)).reason_missing is True
        given = await give(client, ticket, submission, h.AWARE + timedelta(hours=48))
        assert given.status_code == 200, given.text
        assert (await late_one(client, ticket)).reason_missing is False
        assert (await notification(client, ticket))["delayReason"] == REASON


async def test_the_controllers_dpo_team_gives_the_reason_one_person_is_enough(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.now = DUE - timedelta(minutes=1)
    ticket, submission = await reported(client, caller)
    await correct(client, plain(caller), ticket, EARLIER)
    due = EARLIER + timedelta(hours=72)
    for who, status in (("dpo-eu-1", 404), ("sbrunner", 404), ("tadmin", 404), ("aweber", 403)):
        caller.use(who)
        refused = await give(client, ticket, submission, due)
        assert refused.status_code == status, (who, refused.text)
    caller.use("rkeller")
    assert (await give(client, ticket, submission, due)).status_code in {403, 404}
    caller.use("dpo-ch-1")
    assert (await late_one(client, ticket)).reason_missing is True
    given = await give(client, ticket, submission, due)
    assert given.status_code == 200, "the DPO who recorded the submission gives it alone"


async def test_a_cid_breach_reads_the_reason_masked_without_need_to_know(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.now = DUE - timedelta(minutes=1)
    ticket = await cid_breach(client, caller)
    act = cleared(caller)
    submission = await notified(client, caller, ticket, act)
    await correct(client, act, ticket, EARLIER)
    act("dpo-ch-1")
    given = await give(client, ticket, submission, EARLIER + timedelta(hours=72))
    assert given.status_code == 200, given.text
    revealed = BreachDiscovery.model_validate(given.json())
    (late,) = revealed.late_submissions
    assert late.reasons[0].reason == REASON, "the cid-cleared team reveals it"
    assert revealed.masked_fields == [], "a cleared reader reads every value"
    for reader in ("dpo-ch-2", "aweber"):
        caller.use(reader)
        view = await discovery(client, ticket)
        (shown,) = view.late_submissions[0].reasons
        assert shown.reason == CID_MASK, reader
        assert "lateSubmissions.reasons.reason" in view.masked_fields, reader
    cid_cleared_register_reader = "aweber"
    caller.use(cid_cleared_register_reader)
    assert (await notification(client, ticket))["delayReason"] == CID_MASK
    assert "obligations.deadlines.delayReason" in (await report(client, ticket)).masked_fields
    act("dpo-ch-1")
    assert (await notification(client, ticket))["delayReason"] == REASON
    assert (await discovery(client, ticket)).masked_fields == []
    assert (await report(client, ticket)).masked_fields == []


async def test_a_reason_is_one_event_with_its_hash_and_never_its_text(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.now = DUE - timedelta(minutes=1)
    ticket, submission = await reported(client, caller)
    await correct(client, plain(caller), ticket, EARLIER)
    caller.use("dpo-ch-1")
    before = await outbox_count(session)
    given = await give(client, ticket, submission, EARLIER + timedelta(hours=72))
    assert given.status_code == 200, given.text
    (event,) = await outbox_since(session, before)
    assert (event.event_type, event.aggregate_id, event.actor_id) == (
        "breach.delay_reason_given",
        ticket,
        "dpo-ch-1",
    )
    assert REASON not in json.dumps(event.payload)
    assert event.payload["submissionId"] == submission
    assert event.payload["dueAt"] == (EARLIER + timedelta(hours=72)).isoformat()

    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        assert await process_pending(session, limit=1000) >= 1
        await session.run_sync(lambda s: append_all(s))
        (entry,) = list(
            await session.scalars(
                select(ActivityEntry).where(ActivityEntry.event_ref == str(event.event_id))
            )
        )
        (audit,) = list(
            await session.scalars(
                select(AuditRecord).where(
                    AuditRecord.details["eventId"].astext == str(event.event_id)
                )
            )
        )
        row = await session.scalar(
            select(BreachDelayReasonRow).where(BreachDelayReasonRow.ticket_id == ticket)
        )
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    assert "reasons for the delay" in entry.text_md
    assert REASON not in entry.text_md
    assert REASON not in json.dumps(audit.details)
    assert row is not None
    payload = audit.details["payload"]
    assert isinstance(payload, dict)
    assert payload["reasonSha256"] == hashlib.sha256(row.reason.encode()).hexdigest(), (
        "internal audit checks the stored text against the audit record"
    )
    assert payload["sha256"] == row.sha256
    assert payload["delayReasonId"] == str(row.id)


async def test_reading_the_late_submissions_names_the_reasons_in_the_sensitive_read(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.now = DUE - timedelta(minutes=1)
    ticket, submission = await reported(client, caller)
    await correct(client, plain(caller), ticket, EARLIER)
    caller.use("dpo-ch-1")
    given = await give(client, ticket, submission, EARLIER + timedelta(hours=72))
    (late,) = BreachDiscovery.model_validate(given.json()).late_submissions
    before = await outbox_count(session)
    caller.use("aweber")
    await discovery(client, ticket)
    (record,) = await outbox_since(session, before)
    assert record.event_type == "ticket.breach_discovery_read"
    assert record.payload["delayReasonIds"] == [str(late.reasons[0].id)]
    assert REASON not in json.dumps(record.payload)
