"""AN-024 (ADR 0029 IR7): the worker's purges and the retention seams obey legal holds.

- the signal purge never selects a held signal, and takes it after the release;
- the Bronze purge keeps a held row as evidence, even one no signal links;
- the seams of the insider retention sweep (AN-022) and the breach retention (none yet)
  leave held tickets out, and the subject link of a held case cannot be forgotten.
"""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from vibesoar_contracts.legal_holds import LegalHoldObjectKind
from vibesoar_layers.retention import LegalHoldError, may_delete_tickets, refuse_if_held
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.signals.retention import RetentionSettings, purge_bronze, purge_unlinked

from .conftest import Sessions

REASON = "Litigation expected over the client list copied to USB in October."
HASH = "a" * 64


async def _people(owner: Sessions) -> None:
    async with owner() as s, s.begin():
        await s.execute(
            text(
                "INSERT INTO users (id, display_name, roles) VALUES "
                "('legal1', 'L', '{legal_counsel}'), ('legal2', 'M', '{legal_counsel}') "
                "ON CONFLICT DO NOTHING"
            )
        )
        await s.execute(
            text(
                "INSERT INTO assignment_groups (id, name, capability) VALUES "
                "('soc-lh', 'SOC', 'detection'), ('irt-lh', 'Insider Risk', 'ueba') "
                "ON CONFLICT DO NOTHING"
            )
        )


async def _ticket(owner: Sessions, ticket_id: str, ticket_type: str = "incident") -> None:
    state = {"incident": "in_progress", "insider_case": "closed", "data_breach": "closed"}
    group = "irt-lh" if ticket_type == "insider_case" else "soc-lh"
    async with owner() as s, s.begin():
        await s.execute(
            text(
                "INSERT INTO tickets (id, type, title, state, priority, classification, "
                "assignment_group_id, discovered_at) VALUES (:id, :type, 'x', :state, 'high', "
                "'confidential', :group, now())"
            ),
            {"id": ticket_id, "type": ticket_type, "state": state[ticket_type], "group": group},
        )


async def _hold(owner: Sessions, objects: list[tuple[str, str, str]]) -> str:
    async with owner() as s, s.begin():
        hold = await s.scalar(
            text(
                "INSERT INTO legal_holds (legal_reference, reason, ordered_by) "
                "VALUES ('LH-2026-019', :reason, 'legal1') RETURNING id"
            ),
            {"reason": REASON},
        )
        assert isinstance(hold, str)
        for kind, object_id, ticket_id in objects:
            await s.execute(
                text(
                    "INSERT INTO legal_hold_objects (hold_id, object_kind, object_id, ticket_id) "
                    "VALUES (:h, :k, :o, :t)"
                ),
                {"h": hold, "k": kind, "o": object_id, "t": ticket_id},
            )
    return hold


async def _release(owner: Sessions, hold: str) -> None:
    async with owner() as s, s.begin():
        await s.execute(
            text("UPDATE legal_holds SET status = 'release_requested' WHERE id = :h"), {"h": hold}
        )
        await s.execute(
            text(
                "INSERT INTO legal_hold_releases (hold_id, requested_by, reason, decision, "
                "decided_by, decided_at) VALUES (:h, 'legal1', :r, NULL, NULL, NULL)"
            ),
            {"h": hold, "r": REASON},
        )
        await s.execute(
            text(
                "UPDATE legal_hold_releases SET decision = 'approve', decided_by = 'legal2', "
                "decided_at = now() WHERE hold_id = :h"
            ),
            {"h": hold},
        )
        await s.execute(
            text("UPDATE legal_holds SET status = 'released', released_at = now() WHERE id = :h"),
            {"h": hold},
        )


async def _signal(sessions: Sessions, signal_id: uuid.UUID, received_at: datetime) -> None:
    async with sessions() as s, s.begin():
        await s.execute(
            text(
                "INSERT INTO signals (id, source_id, external_id, kind, severity, title, "
                "observed_at, received_at, disposition, classification) VALUES "
                "(:id, 'sentinel', :ext, 'alert', 'low', 't', :at, :at, 'new', 'internal')"
            ),
            {"id": signal_id, "ext": str(signal_id), "at": received_at},
        )


async def _signals(sessions: Sessions, ids: list[uuid.UUID]) -> set[uuid.UUID]:
    async with sessions() as s, s.begin():
        rows = await s.scalars(text("SELECT id FROM signals WHERE id = ANY(:ids)"), {"ids": ids})
        return set(rows)


async def test_the_signal_purge_never_takes_a_held_signal(
    owner: Sessions, sessions: Sessions
) -> None:
    """The signal is held though no work item links it (as if it had been unlinked after
    the order). The delete guard refuses it even when a path forgets to ask."""
    await _people(owner)
    await _ticket(owner, "SEC-INC-0941")
    now = datetime.now(UTC)
    old = now - timedelta(days=120)
    held, free = uuid.uuid4(), uuid.uuid4()
    await _signal(sessions, held, old)
    await _signal(sessions, free, old)
    hold = await _hold(owner, [("signal", str(held), "SEC-INC-0941")])
    settings = RetentionSettings(retention_days=90, purge_batch=100)
    report = await purge_unlinked(sessions, now=now, settings=settings)
    assert report.signals == 1
    assert await _signals(sessions, [held, free]) == {held}
    with pytest.raises(DBAPIError, match="legal_hold"):
        async with sessions() as s, s.begin():
            await s.execute(text("DELETE FROM signals WHERE id = :id"), {"id": held})
    await _release(owner, hold)
    again = await purge_unlinked(sessions, now=now, settings=settings)
    assert again.signals == 1
    assert await _signals(sessions, [held]) == set()


async def test_the_bronze_purge_keeps_a_held_row_as_evidence(
    owner: Sessions, sessions: Sessions
) -> None:
    await _people(owner)
    await _ticket(owner, "SEC-INC-0942")
    day = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=20)
    held, free = uuid.uuid4(), uuid.uuid4()
    payload = '{"alertId":"da637f0c1e2b"}'
    async with sessions() as s, s.begin():
        await s.execute(text("SELECT bronze_ensure_partitions(:d, 1)"), {"d": day.date()})
        for item in (held, free):
            await s.execute(
                text(
                    "INSERT INTO bronze_events (received_at, id, source_id, transport_id, "
                    "event_kind, occurred_at, payload, payload_bytes, payload_sha256, "
                    "classification, outcome, step) VALUES (:at, :id, 'defender-xdr', 't1', "
                    "'alert', :at, :p, :n, :h, 'confidential', 'emitted', 'builtin')"
                ),
                {
                    "at": day + timedelta(hours=12),
                    "id": item,
                    "p": payload,
                    "n": len(payload),
                    "h": HASH,
                },
            )
    await _hold(owner, [("bronze_row", str(held), "SEC-INC-0942")])
    report = await purge_bronze(sessions, settings=BronzeSettings(retention_days=14))
    assert report.purged >= 2
    async with sessions() as s, s.begin():
        rows = await s.execute(
            text("SELECT id, ticket_id FROM bronze_evidence WHERE id = ANY(:i)"),
            {"i": [held, free]},
        )
        kept = {row[0]: row[1] for row in rows.all()}
    assert kept == {held: "SEC-INC-0942"}


async def test_the_retention_seams_leave_held_cases_and_breaches_out(
    owner: Sessions, sessions: Sessions
) -> None:
    await _people(owner)
    case, other_case, breach, other_breach = (
        "SEC-ITP-0943",
        "SEC-ITP-0944",
        "SEC-PDB-0943",
        "SEC-PDB-0944",
    )
    for ticket_id, kind in (
        (case, "insider_case"),
        (other_case, "insider_case"),
        (breach, "data_breach"),
        (other_breach, "data_breach"),
    ):
        await _ticket(owner, ticket_id, kind)
    async with sessions() as s, s.begin():
        await s.execute(
            text("SELECT * FROM insider_subject_assign(:c, 'user:u0943', :k)"),
            {"c": case, "k": "c" * 64},
        )
    hold = await _hold(owner, [("ticket", case, case), ("ticket", breach, breach)])
    async with sessions() as s, s.begin():
        due = await may_delete_tickets(s, [case, other_case, breach, other_breach])
        assert due == (other_case, other_breach)
        with pytest.raises(LegalHoldError) as raised:
            await refuse_if_held(s, LegalHoldObjectKind.TICKET, [case, other_case])
        assert raised.value.held_ids == frozenset({case})
        assert raised.value.code == "legal_hold"
        assert case not in str(raised.value)
    with pytest.raises(DBAPIError, match="legal_hold"):
        async with sessions() as s, s.begin():
            await s.execute(text("SELECT insider_subject_forget(:c)"), {"c": case})
    await _release(owner, hold)
    async with sessions() as s, s.begin():
        assert await may_delete_tickets(s, [case, breach]) == (case, breach)
