"""AN-022 acceptance: deletion after ``no_finding`` removes the subject link and the evidence
copies and keeps the stub, the trigger kind and the approvals; a held case is not deleted;
AN-054: the note of a classification raise goes with the deleted case, a held case keeps it;
the sweep waits while no ``insider`` version is loaded (ADR 0029 IR6, IR7, IR8). Frozen
clocks: the sweep is given its time, relative to the case's recorded closure."""

import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import text

from vibesoar_policy.config.insider.compiler import compile_baseline
from vibesoar_worker.insider.retention import end_reveals, sweep

from .conftest import Sessions

REASON = "The copy was the approved hand-over list agreed with the line manager."
NOTE = "HR's referral now quotes the client list Subject A copied, so the case is cid."
KEY = "d" * 64
VERSION = compile_baseline()


async def _people(owner: Sessions) -> None:
    async with owner() as s, s.begin():
        await s.execute(
            text(
                "INSERT INTO users (id, display_name, roles) VALUES "
                "('irt1', 'I', '{analyst_l2}'), ('legal1', 'L', '{legal_counsel}'), "
                "('legal2', 'M', '{legal_counsel}'), ('hr1', 'H', '{hr_case_officer}') "
                "ON CONFLICT DO NOTHING"
            )
        )
        await s.execute(
            text(
                "INSERT INTO assignment_groups (id, name, capability) VALUES "
                "('irt-an022', 'Insider Risk', 'ueba') ON CONFLICT DO NOTHING"
            )
        )


async def _case(owner: Sessions, sessions: Sessions, case_id: str) -> datetime:
    """A case closed ``no_finding`` with a subject link, a Bronze evidence copy, an
    enrichment section, a collection request with Legal's approval; its closure time."""
    async with owner() as s, s.begin():
        await s.execute(
            text(
                "INSERT INTO tickets (id, type, title, description_md, state, priority, "
                "classification, assignment_group_id, created_at) VALUES (:id, 'insider_case', "
                "'Insider risk case', 'Subject A copied a list.', 'investigating', 'medium', "
                "'cid', 'irt-an022', now() - interval '20 days')"
            ),
            {"id": case_id},
        )
    async with sessions() as s, s.begin():
        await s.execute(
            text("SELECT * FROM insider_subject_assign(:c, :e, :k)"),
            {"c": case_id, "e": f"user:u{case_id[-4:]}", "k": KEY},
        )
        await s.execute(
            text(
                "INSERT INTO insider_cases (ticket_id, trigger_kind, trigger_reference, "
                "trigger_summary, legal_entity_id, opened_by, opened_at, review_at, "
                "config_sha256) VALUES (:c, 'hr_referral', 'HR-ER-2026-0099', :r, "
                "'example-privatbank-ag', 'irt1', now() - interval '20 days', "
                "now() + interval '10 days', :h)"
            ),
            {"c": case_id, "r": REASON, "h": VERSION.sha256()},
        )
        collection = uuid.uuid4()
        await s.execute(
            text(
                "INSERT INTO insider_collections (id, case_id, reason, requested_by, "
                "requested_at, sources, window_start, window_end) VALUES (:i, :c, :r, 'irt1', "
                "now() - interval '10 days', '{exchange-mailbox}', now() - interval '40 days', "
                "now() - interval '11 days')"
            ),
            {"i": collection, "c": case_id, "r": REASON},
        )
        await s.execute(
            text(
                "INSERT INTO approvals (subject_type, subject_id, step, requested_by, "
                "approver_id, decision, note, decided_at) VALUES ('insider_collection', :i, 1, "
                "'irt1', 'legal1', 'approve', '', now())"
            ),
            {"i": str(collection)},
        )
        await s.execute(
            text(
                "UPDATE insider_collections SET status = 'approved', decided_by = 'legal1', "
                "decided_at = now() WHERE id = :i"
            ),
            {"i": collection},
        )
        await s.execute(
            text(
                "INSERT INTO insider_case_raises (case_id, source, from_classification, "
                "to_classification, raised_by, raised_at, note) VALUES (:c, 'investigator', "
                "'confidential', 'cid', 'irt1', now() - interval '15 days', :n)"
            ),
            {"c": case_id, "n": NOTE},
        )
        await s.execute(
            text(
                "INSERT INTO context_sections (ticket_id, kind, status, data) VALUES "
                "(:c, 'identity_risk', 'ok', '{\"user\": \"Subject A\"}')"
            ),
            {"c": case_id},
        )
        await s.execute(
            text(
                "UPDATE insider_cases SET outcome_kind = 'no_finding', outcome_rationale = :r, "
                "outcome_recorded_by = 'irt1', outcome_recorded_at = now() WHERE ticket_id = :c"
            ),
            {"c": case_id, "r": REASON},
        )
        await s.execute(text("UPDATE tickets SET state = 'closed' WHERE id = :c"), {"c": case_id})
    async with owner() as s, s.begin():
        await s.execute(text("SELECT set_config('vibesoar.bronze_owner', 'on', true)"))
        payload = '{"user": "u-subject"}'
        await s.execute(
            text(
                "INSERT INTO bronze_evidence (received_at, id, source_id, transport_id, "
                "event_kind, occurred_at, payload, payload_bytes, payload_sha256, "
                "classification, outcome, step, ticket_id) VALUES (now(), :id, 'dlp-gateway', "
                "'t1', 'alert', now(), :p, :n, :h, 'confidential', 'emitted', 'builtin', :c)"
            ),
            {"id": uuid.uuid4(), "p": payload, "n": len(payload), "h": "a" * 64, "c": case_id},
        )
        closed = await s.scalar(text("SELECT closed_at FROM tickets WHERE id = :c"), {"c": case_id})
    assert isinstance(closed, datetime)
    return closed


async def _state(sessions: Sessions, case_id: str) -> dict[str, object]:
    async with sessions() as s, s.begin():
        await s.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        await s.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
        link = await s.scalar(
            text("SELECT count(*) FROM insider_subject_pseudonym(:c)"), {"c": case_id}
        )
        row = (
            await s.execute(
                text(
                    "SELECT c.trigger_kind, c.trigger_reference, c.trigger_summary, "
                    "c.outcome_kind, c.outcome_rationale, c.deleted_at, t.state, t.title, "
                    "t.description_md FROM insider_cases c JOIN tickets t ON t.id = c.ticket_id "
                    "WHERE c.ticket_id = :c"
                ),
                {"c": case_id},
            )
        ).one()
        sections = await s.scalar(
            text("SELECT count(*) FROM context_sections WHERE ticket_id = :c"), {"c": case_id}
        )
        approvals = await s.scalar(
            text(
                "SELECT count(*) FROM approvals a JOIN insider_collections c "
                "ON a.subject_id = c.id::text WHERE c.case_id = :c"
            ),
            {"c": case_id},
        )
        reasons = await s.scalar(
            text("SELECT count(reason) FROM insider_collections WHERE case_id = :c"),
            {"c": case_id},
        )
        notes = await s.scalar(
            text("SELECT count(note) FROM insider_case_raises WHERE case_id = :c"),
            {"c": case_id},
        )
        raises = await s.scalar(
            text("SELECT count(*) FROM insider_case_raises WHERE case_id = :c"), {"c": case_id}
        )
        deleted_events = await s.scalar(
            text(
                "SELECT count(*) FROM outbox WHERE event_type = 'insider.deleted' "
                "AND aggregate_id = :c"
            ),
            {"c": case_id},
        )
    async with sessions() as s, s.begin():
        await s.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        bronze = await s.scalar(
            text("SELECT count(*) FROM bronze_evidence WHERE ticket_id = :c"), {"c": case_id}
        )
    return {
        "link": link,
        "trigger_kind": row.trigger_kind,
        "trigger_reference": row.trigger_reference,
        "trigger_summary": row.trigger_summary,
        "outcome_kind": row.outcome_kind,
        "outcome_rationale": row.outcome_rationale,
        "deleted": row.deleted_at is not None,
        "state": row.state,
        "title": row.title,
        "description": row.description_md,
        "sections": sections,
        "bronze": bronze,
        "approvals": approvals,
        "reasons": reasons,
        "notes": notes,
        "raises": raises,
        "deleted_events": deleted_events,
    }


async def test_a_no_finding_case_is_deleted_on_time_and_keeps_its_stub(
    owner: Sessions, sessions: Sessions
) -> None:
    await _people(owner)
    case_id = "SEC-ITP-2201"
    closed = await _case(owner, sessions, case_id)
    async with sessions() as s, s.begin():
        early = await sweep(s, closed + timedelta(days=30) - timedelta(seconds=1), VERSION)
    assert early.deleted == []
    assert (await _state(sessions, case_id))["link"] == 1
    async with sessions() as s, s.begin():
        report = await sweep(s, closed + timedelta(days=30), VERSION)
    assert report.deleted == [case_id]
    state = await _state(sessions, case_id)
    assert state == {
        "link": 0,
        "trigger_kind": "hr_referral",
        "trigger_reference": None,
        "trigger_summary": None,
        "outcome_kind": "no_finding",
        "outcome_rationale": None,
        "deleted": True,
        "state": "closed",
        "title": "Insider risk case",
        "description": "",
        "sections": 0,
        "bronze": 0,
        "approvals": 1,
        "reasons": 0,
        "notes": 0,
        "raises": 1,
        "deleted_events": 1,
    }
    async with sessions() as s, s.begin():
        again = await sweep(s, closed + timedelta(days=40), VERSION)
    assert again.deleted == [], "deleted once"


async def test_a_held_case_is_never_deleted(owner: Sessions, sessions: Sessions) -> None:
    await _people(owner)
    case_id = "SEC-ITP-2202"
    closed = await _case(owner, sessions, case_id)
    async with owner() as s, s.begin():
        hold = await s.scalar(
            text(
                "INSERT INTO legal_holds (legal_reference, reason, ordered_by) "
                "VALUES ('LH-2026-019', :r, 'legal1') RETURNING id"
            ),
            {"r": REASON},
        )
        await s.execute(
            text(
                "INSERT INTO legal_hold_objects (hold_id, object_kind, object_id, ticket_id) "
                "VALUES (:h, 'ticket', :c, :c)"
            ),
            {"h": hold, "c": case_id},
        )
    async with sessions() as s, s.begin():
        report = await sweep(s, closed + timedelta(days=60), VERSION)
    assert case_id in report.held
    assert case_id not in report.deleted
    state = await _state(sessions, case_id)
    assert (state["link"], state["deleted"], state["bronze"]) == (1, False, 1)
    assert (state["notes"], state["raises"]) == (1, 1), "a held case keeps its raise's note"
    with pytest.raises(Exception, match="legal_hold"):
        async with sessions() as s, s.begin():
            await s.execute(text("SELECT insider_case_forget_evidence(:c)"), {"c": case_id})
    async with sessions() as s:
        await s.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        wipe = text("UPDATE insider_case_raises SET note = NULL WHERE case_id = :c")
        with pytest.raises(Exception, match=r"never changed|legal_hold"):
            await s.execute(wipe, {"c": case_id})
        await s.rollback()
    assert (await _state(sessions, case_id))["notes"] == 1


async def test_the_sweep_waits_on_an_unknown_configuration(
    owner: Sessions, sessions: Sessions, caplog: pytest.LogCaptureFixture
) -> None:
    await _people(owner)
    case_id = "SEC-ITP-2203"
    closed = await _case(owner, sessions, case_id)
    async with sessions() as s, s.begin():
        report = await sweep(s, closed + timedelta(days=365), None)
    assert report.waiting
    assert report.deleted == []
    assert (await _state(sessions, case_id))["link"] == 1


async def test_an_ended_reveal_is_recorded_once(owner: Sessions, sessions: Sessions) -> None:
    await _people(owner)
    case_id = "SEC-ITP-2204"
    await _case(owner, sessions, case_id)
    reveal = uuid.uuid4()
    async with sessions() as s, s.begin():
        await s.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        await s.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
        await s.execute(
            text(
                "INSERT INTO insider_reveals (id, case_id, requested_by, requested_at, reason, "
                "duration_days) VALUES (:i, :c, 'irt1', now() - interval '3 days', :r, 1)"
            ),
            {"i": reveal, "c": case_id, "r": REASON},
        )
        await s.execute(
            text(
                "UPDATE insider_reveals SET status = 'approved', approved_at = now() - "
                "interval '2 days', expires_at = now() - interval '1 day' WHERE id = :i"
            ),
            {"i": reveal},
        )
        now = await s.scalar(text("SELECT now()"))
    assert isinstance(now, datetime)
    async with sessions() as s, s.begin():
        assert await end_reveals(s, now) == [str(reveal)]
    async with sessions() as s, s.begin():
        assert await end_reveals(s, now) == []
