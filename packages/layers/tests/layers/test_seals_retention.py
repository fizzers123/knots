"""Seals, verification, partitions and the purge with the evidence copy (as ``app_rw``)."""

import hashlib
import secrets
import uuid
from collections.abc import MutableMapping
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from vibesoar_contracts.layers import (
    AUDIT_BRONZE_INTEGRITY_FAILED,
    AUDIT_BRONZE_PURGED,
    AUDIT_BRONZE_SEALED,
)
from vibesoar_layers import retention
from vibesoar_layers.backend import LayerBackend, Window
from vibesoar_layers.bronze import BronzeWriter, IntegrityCheck, canonical, hour_of, root_hash
from vibesoar_layers.builtin import BuiltinBackend
from vibesoar_layers.seals import HourStatus, seal_hour, sources_to_seal, verify
from vibesoar_layers.settings import BronzeSettings

from .conftest import Sessions, hours_ago, item, payload
from .test_store import events, tamper, write


async def seal(sessions: Sessions, source: str, hour: datetime) -> tuple[bool, uuid.UUID, int]:
    async with sessions() as session, session.begin():
        result = await seal_hour(session, source, hour)
    return result.created, result.audit_event_id, result.row_count


async def test_seal_hour_writes_one_seal_and_one_audit_event_idempotently(
    owner: Sessions,
    sessions: Sessions,
    source: str,
    logs: list[MutableMapping[str, object]],
) -> None:
    """The expected root leaves out the canary rows: they are not sealed."""
    at = hours_ago(2)
    items = [item(source, received_at=at) for _ in range(3)]
    await write(sessions, [*items, item(source, received_at=at, testing=True)])
    hour = hour_of(at)
    async with sessions() as session, session.begin():
        assert source in await sources_to_seal(session, hour)
    created, event_id, count = await seal(sessions, source, hour)
    assert (created, count) == (True, 3)
    again = await seal(sessions, source, hour)
    assert again == (False, event_id, 3)
    async with sessions() as session, session.begin():
        assert source not in await sources_to_seal(session, hour)

    sha = hashlib.sha256(canonical(payload())).hexdigest()
    expected = root_hash((i.id, sha) for i in items)
    async with owner() as session:
        rows = (
            await session.execute(
                text(
                    "SELECT s.row_count, s.root_sha256, o.event_type FROM bronze_seals s "
                    "JOIN outbox o ON o.event_id = s.audit_event_id WHERE s.source_id = :s"
                ),
                {"s": source},
            )
        ).all()
    assert rows == [(3, expected, AUDIT_BRONZE_SEALED)]
    (event,) = await events(owner, AUDIT_BRONZE_SEALED, source)
    assert event == {
        "sourceId": source,
        "hour": hour.isoformat(),
        "rowCount": 3,
        "rootSha256": expected,
    }
    assert any(e["event"] == "bronze hour sealed" for e in logs)


async def test_an_hour_is_sealed_whole_and_after_it_ended(sessions: Sessions, source: str) -> None:
    now = datetime.now(UTC)
    async with sessions() as session, session.begin():
        with pytest.raises(ValueError, match="ended"):
            await seal_hour(session, source, hour_of(now))
        with pytest.raises(ValueError, match="whole"):
            await seal_hour(session, source, hours_ago(2))
        with pytest.raises(ValueError, match="aware"):
            await seal_hour(session, source, hour_of(now).replace(tzinfo=None))


async def test_an_empty_hour_seals_zero_rows(sessions: Sessions, source: str) -> None:
    created, _event, count = await seal(sessions, source, hour_of(hours_ago(5)))
    assert (created, count) == (True, 0)


async def test_verify_reports_intact_and_failed_hours_and_records_failures(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    good, bad = hours_ago(3), hours_ago(2)
    victim = item(source, received_at=bad)
    await write(sessions, [item(source, received_at=good), victim])
    for moment in (good, bad):
        await seal(sessions, source, hour_of(moment))
    window = (hour_of(good), hour_of(bad) + timedelta(hours=1))
    async with sessions() as session, session.begin():
        report = await verify(session, *window, sources=[source])
    assert (report.intact, report.failed, report.ok) == (2, 0, True)

    forged = canonical(payload()).decode().replace("87", "12")
    await tamper(
        owner, "UPDATE bronze_events SET payload = :p WHERE id = :i", {"p": forged, "i": victim.id}
    )
    async with sessions() as session, session.begin():
        report = await verify(session, *window, sources=[source])
    assert not report.ok
    assert [(h.hour, h.status, h.check) for h in report.hours] == [
        (hour_of(good), HourStatus.INTACT, None),
        (hour_of(bad), HourStatus.FAILED, IntegrityCheck.PAYLOAD_HASH),
    ]
    assert await events(owner, AUDIT_BRONZE_INTEGRITY_FAILED, source) == [
        {"sourceId": source, "hour": hour_of(bad).isoformat(), "check": "payload_hash"}
    ]


async def test_partitions_are_kept_seven_days_ahead(sessions: Sessions) -> None:
    async with sessions() as session, session.begin():
        await retention.ensure_partitions(session)
        assert await retention.ensure_partitions(session) == 0
        days = await retention.partition_days(session)
        with pytest.raises(ValueError, match="ahead"):
            await retention.ensure_partitions(session, ahead=8)
    today = datetime.now(UTC).date()
    assert {today + timedelta(days=d) for d in range(8)} <= days


async def _linked_signal(owner: Sessions, signal_id: uuid.UUID, source: str) -> str:
    """A work item and a signal linked to it, written as the bootstrap login."""
    ticket = f"SEC-INC-{secrets.randbelow(900_000) + 100_000}"
    async with owner() as session, session.begin():
        await session.execute(
            text(
                "INSERT INTO assignment_groups VALUES ('soc-ly10', 'SOC', 'detection') "
                "ON CONFLICT DO NOTHING"
            )
        )
        await session.execute(
            text(
                "INSERT INTO tickets (id, type, title, state, priority, classification, "
                "cid_fields, assignment_group_id) VALUES "
                "(:t, 'incident', 'x', 'new', 'high', 'confidential', '{}', 'soc-ly10')"
            ),
            {"t": ticket},
        )
        await session.execute(
            text(
                "INSERT INTO signals (id, source_id, external_id, kind, severity, title, "
                "observed_at, received_at, ticket_id, disposition, classification) VALUES "
                "(:i, :s, :e, 'alert', 'high', 't', now(), now(), :t, 'correlated', "
                "'confidential')"
            ),
            {"i": signal_id, "s": source, "e": secrets.token_hex(4), "t": ticket},
        )
    return ticket


async def test_the_purge_copies_linked_rows_and_drops_the_partition(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    """The sealed hour of a purged day is "purged", not a failure."""
    old = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0) - timedelta(days=20)
    linked, unlinked = item(source, received_at=old), item(source, received_at=old)
    await write(sessions, [linked, unlinked])
    ticket = await _linked_signal(owner, linked.id, source)
    await seal(sessions, source, hour_of(old))

    async with sessions() as session, session.begin():
        report = await retention.purge(session, settings=BronzeSettings())
    mine = [d for d in report.days if d.source_id == source]
    assert [(d.day, d.purged, d.evidence, d.testing) for d in mine] == [(old.date(), 2, 1, 0)]
    async with owner() as session:
        gone = await session.scalar(
            text("SELECT to_regclass(:n) IS NULL"), {"n": f"bronze_events_p{old:%Y%m%d}"}
        )
        kept = (
            await session.execute(
                text(
                    "SELECT id, ticket_id, payload_sha256 FROM bronze_evidence WHERE source_id = :s"
                ),
                {"s": source},
            )
        ).all()
    assert gone is True
    assert kept == [(linked.id, ticket, hashlib.sha256(canonical(linked.payload)).hexdigest())]
    assert await events(owner, AUDIT_BRONZE_PURGED, source) == [
        {
            "sourceId": source,
            "day": old.date().isoformat(),
            "purged": 2,
            "evidence": 1,
            "testing": 0,
        }
    ]

    async with sessions() as session, session.begin():
        verified = await verify(
            session, hour_of(old), hour_of(old) + timedelta(hours=1), sources=[source]
        )
    assert [(h.status, h.check) for h in verified.hours] == [(HourStatus.PURGED, None)]


async def test_testing_rows_go_after_two_days(
    owner: Sessions, sessions: Sessions, source: str
) -> None:
    now = datetime.now(UTC)
    three = now - timedelta(days=3)
    one = now - timedelta(days=1)
    canary_old, canary_new = (
        item(source, received_at=three, testing=True),
        item(source, received_at=one, testing=True),
    )
    real = item(source, received_at=three)
    await write(sessions, [canary_old, canary_new, real])
    async with sessions() as session, session.begin():
        report = await retention.purge(session, settings=BronzeSettings())
    mine = [d for d in report.days if d.source_id == source]
    assert [(d.day, d.purged, d.testing) for d in mine] == [(three.date(), 0, 1)]
    async with owner() as session:
        left = set(
            await session.scalars(
                text("SELECT id FROM bronze_events WHERE source_id = :s"), {"s": source}
            )
        )
    assert left == {canary_new.id, real.id}


async def test_the_purge_refuses_less_than_a_day(sessions: Sessions) -> None:
    async with sessions() as session:
        await session.begin()
        with pytest.raises(DBAPIError, match="at least 1 day"):
            await retention.purge(session, before=datetime.now(UTC))
        await session.rollback()
    with pytest.raises(ValueError, match="aware"):
        async with sessions() as session, session.begin():
            await retention.purge(session, before=datetime(2026, 1, 1))


async def test_the_builtin_backend_is_the_reference(sessions: Sessions, source: str) -> None:
    backend: LayerBackend = BuiltinBackend(sessions, BronzeSettings())
    assert (backend.id, backend.version) == ("builtin", "0.1.0")
    assert {c.value for c in backend.capabilities()} == {"bronze_read"}
    at = hours_ago(6)
    await write(sessions, [item(source, received_at=at) for _ in range(2)])
    assert (await backend.ship([])).rows == 0
    assert (await backend.export_silver(at)).rows == 0

    unsealed = await backend.reconcile(source, hour_of(at))
    assert (unsealed.seal_count, unsealed.backend_count, unsealed.matches) == (None, 2, False)
    await seal(sessions, source, hour_of(at))
    reconciled = await backend.reconcile(source, hour_of(at))
    assert reconciled.matches
    assert reconciled.backend_count == 2

    window = Window(at - timedelta(minutes=1), at + timedelta(minutes=1))
    batches = [b async for b in backend.read_batches(source, window, 10)]
    assert [len(b.rows) for b in batches] == [2]
    health = await backend.health()
    assert (health.healthy, health.code) == (True, None)
    purged = await backend.purge(datetime.now(UTC) - timedelta(days=60))
    assert purged.backend_id == "builtin"


def test_writer_settings_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_BRONZE_MAX_BYTES_PER_SOURCE_DAY", str(2 * 1024**2))
    assert BronzeWriter().budget == 2 * 1024**2
