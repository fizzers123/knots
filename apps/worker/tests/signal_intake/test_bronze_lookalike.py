"""Real data never poses as canary in Bronze (LY-T15, LV-013, LY-040): a canary look-alike
without a registration of a canary run is stored in Bronze with ``testing`` false, like its
signal, however canary-like its host, transport id and payload look. ``testing`` is set
only by the intake's registration check (``vibesoar_policy.testing.classify_signal``),
never by content. A fresh database, as ``app_rw``."""

from collections.abc import AsyncIterator, Iterator
from datetime import timedelta

import pytest
from sqlalchemy import select, text

from vibesoar_connectors_mock.sources.mock import DefenderXdrSource
from vibesoar_db import models as db
from vibesoar_policy.testing import canary_lookalike
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.store import CANARY_IMPERSONATION_EVENT

from .bronze_support import (
    ON,
    Clock,
    Database,
    bronze_rows,
    fresh_database,
    make_intake,
    near_now,
    open_database,
    publish,
    system_scope,
    xdr_alert,
)

XDR = "defender-xdr"
HOST = "canary-xdr-09.canary-corp.example"


@pytest.fixture
async def database() -> AsyncIterator[Database]:
    with fresh_database() as url:
        async for opened in open_database(url):
            yield opened


@pytest.fixture
def clock() -> Clock:
    return near_now()


@pytest.fixture(autouse=True)
def builtin_normalisers() -> Iterator[None]:
    normalisers.reset()
    yield
    normalisers.reset()


async def test_a_canary_lookalike_without_registration_is_real_in_bronze(
    database: Database, clock: Clock
) -> None:
    """The lookalike uses the canary's transport id format. As a real item it is in the
    counts, where canary items never are (``bronze_stats()``)."""
    source = DefenderXdrSource(now=clock, generate=False, scheduled_outages=False)
    at = clock.advance(seconds=-30)
    alert = xdr_alert("canary-da-lookalike-1", at, canary=True, testing=True)
    alert["evidence"] = [
        {"@odata.type": "#microsoft.graph.security.deviceEvidence", "deviceDnsName": HOST}
    ]
    publish(source, alert, at, "canary-lookalike-1")
    clock.advance(seconds=30)
    async with database.owner() as session:
        runs = await session.scalar(text("SELECT count(*) FROM canary_runs"))
    assert runs == 0, "no canary run registered anything"

    [report] = await make_intake(database.sessions, {XDR: source}, clock, ON).poll_once()

    assert report.stored == 1
    [row] = await bronze_rows(database.owner, XDR)
    assert row.transport_id == "canary-lookalike-1"
    assert row.testing is False, "content never makes a Bronze item testing"
    async with database.owner() as session, session.begin():
        await system_scope(session)
        signal = await session.get(db.Signal, row.id)
        assert signal is not None, "the signal and its Bronze item share the id"
        assert signal.testing is False
        assert signal.integrity_reason == "canary_impersonation"
        assert any(canary_lookalike(ref) for ref in signal.entity_refs)
        flagged = list(
            await session.scalars(
                select(db.OutboxEvent.event_type).where(
                    db.OutboxEvent.event_type == CANARY_IMPERSONATION_EVENT
                )
            )
        )
    assert flagged == [CANARY_IMPERSONATION_EVENT]
    async with database.owner() as session, session.begin():
        await system_scope(session)
        counted = await session.scalar(
            text("SELECT sum(items) FROM bronze_stats(:start, :end) WHERE source_id = :source"),
            {"start": at - timedelta(hours=1), "end": clock.at + timedelta(hours=1), "source": XDR},
        )
    assert counted == 1
