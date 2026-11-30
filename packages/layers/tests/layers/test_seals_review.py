"""Seals after the LY-040 security review: an hour is found by its rows, not by its
counters, so a row written past the writer (plain SQL as ``app_rw``, no counter) is still
sealed, and ``verify`` fails an hour with rows and no seal once the seal task is due."""

import hashlib
import uuid
from datetime import datetime, timedelta

from sqlalchemy import text

from vibesoar_contracts.layers import AUDIT_BRONZE_INTEGRITY_FAILED
from vibesoar_layers.bronze import IntegrityCheck, hour_of
from vibesoar_layers.seals import HourStatus, hours_to_seal, seal_hour, sources_to_seal, verify

from .conftest import Sessions, hours_ago
from .test_store import events

INSERT = text(
    "INSERT INTO bronze_events (received_at, id, source_id, transport_id, event_kind, "
    "occurred_at, payload, payload_bytes, payload_sha256, classification, testing, outcome, "
    "step) VALUES (:at, :id, :src, 't', 'alert', :at, :p, :n, :h, 'cid', :testing, "
    "'emitted', 'builtin')"
)


async def plain_row(
    sessions: Sessions, source: str, at: datetime, *, testing: bool = False
) -> uuid.UUID:
    """One row written past the writer: no ``bronze_counters``, as ``app_rw``."""
    item_id = uuid.uuid4()
    body = '{"plain":true}'
    async with sessions() as session, session.begin():
        await session.execute(
            INSERT,
            {
                "at": at,
                "id": item_id,
                "src": source,
                "p": body,
                "n": len(body),
                "h": hashlib.sha256(body.encode()).hexdigest(),
                "testing": testing,
            },
        )
    return item_id


async def test_sources_to_seal_finds_an_hour_without_counters(
    sessions: Sessions, source: str
) -> None:
    at = hours_ago(5)
    await plain_row(sessions, source, at)
    canary_only = f"{source}-c"
    await plain_row(sessions, canary_only, at, testing=True)
    hour = hour_of(at)
    async with sessions() as session, session.begin():
        assert source in await sources_to_seal(session, hour)
        assert canary_only not in await sources_to_seal(session, hour)
        due = await hours_to_seal(session, hour, hour + timedelta(hours=1))
        assert (source, hour) in due
        result = await seal_hour(session, source, hour)
    assert (result.created, result.row_count) == (True, 1)
    async with sessions() as session, session.begin():
        assert source not in await sources_to_seal(session, hour)


async def test_verify_fails_an_hour_with_rows_and_no_seal(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    """Canary rows get no seal. The hour before last (``fresh``) is not due yet: the seal task seals
    it next. Another source's unsealed hour is not reported when verify names its sources."""
    old, due, fresh = hours_ago(5), hours_ago(3), hours_ago(2)
    for moment in (old, due, fresh):
        await plain_row(sessions, source, moment)
    await plain_row(sessions, source, hours_ago(4), testing=True)
    async with sessions() as session, session.begin():
        await seal_hour(session, source, hour_of(old))
    window = (hour_of(old), hour_of(fresh) + timedelta(hours=1))
    async with sessions() as session, session.begin():
        report = await verify(session, *window, sources=[source])
    assert not report.ok
    assert [(h.hour, h.status, h.check) for h in report.hours] == [
        (hour_of(old), HourStatus.INTACT, None),
        (hour_of(due), HourStatus.FAILED, IntegrityCheck.UNSEALED_HOUR),
    ]
    assert await events(owner, AUDIT_BRONZE_INTEGRITY_FAILED, source) == [
        {"sourceId": source, "hour": hour_of(due).isoformat(), "check": "unsealed_hour"}
    ]
    async with sessions() as session, session.begin():
        other = await verify(session, *window, sources=[f"{source}-x"], record=False)
    assert other.hours == ()
