"""The canary step ``bronze_shipped`` (LY-031): the canary's items are shipped within the
ship interval plus 2 minutes while an external backend is active; a failure marks the
backend degraded, never a flow."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
from prometheus_client import REGISTRY
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.content_tests import CanaryStepStatus
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.bronze import BronzeItem, BronzeWriter
from vibesoar_layers.builtin import BuiltinBackend
from vibesoar_layers.conformance.adapters import BuiltinAdapter
from vibesoar_layers.conformance.builtin import rolled_back
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.canary.shipped import DEGRADED, bronze_shipped
from vibesoar_worker.layers.loader import Activation, LoadState, Unavailable

Sessions = async_sessionmaker[AsyncSession]
SOURCE = "defender-xdr"
ACTIVATION = Activation("lakehouse", "1.0.0", "0" * 64, "layers-lakehouse")


class ConfidentialAdapter(BuiltinAdapter):
    """An external backend's adapter as the loader holds it (cap ``confidential``)."""

    @property
    def id(self) -> str:
        return "lakehouse"

    @property
    def classification_cap(self) -> Classification:
        return Classification.CONFIDENTIAL


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[Sessions]:
    engine = async_engine(database_url)
    async with rolled_back(engine) as created:
        yield created
    await engine.dispose()


def loaded(sessions: Sessions) -> LoadState:
    return LoadState(ACTIVATION, adapter=ConfidentialAdapter(), backend=BuiltinBackend(sessions))


async def canary_items(sessions: Sessions, source: str, at: datetime) -> list[uuid.UUID]:
    items = [
        BronzeItem(
            id=uuid.uuid4(),
            source_id=source,
            event_kind="alert",
            occurred_at=at,
            received_at=at,
            outcome=BronzeOutcome.EMITTED,
            step=BronzeStep.BUILTIN,
            transport_id=f"canary-{n}",
            payload={"canary": n},
            testing=True,
        )
        for n in range(2)
    ]
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        await BronzeWriter(BronzeSettings()).write(session, items)
    return [i.id for i in items]


async def ship(sessions: Sessions, ids: list[uuid.UUID], at: datetime) -> None:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        await session.execute(
            update(db.BronzeEvent).where(db.BronzeEvent.id.in_(ids)).values(shipped_at=at)
        )


async def check(
    sessions: Sessions, ids: list[uuid.UUID], state: LoadState, now: datetime, source: str = SOURCE
) -> tuple[CanaryStepStatus | None, str | None, str | None]:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        found = await bronze_shipped(session, ids, source, state, now=now)
    return found.status, found.message, found.degraded


def gauge() -> float | None:
    return REGISTRY.get_sample_value("knots_layers_backend_degraded", {"backend": "lakehouse"})


async def test_skipped_without_an_external_backend(sessions: Sessions) -> None:
    at = datetime.now(UTC) - timedelta(minutes=1)
    ids = await canary_items(sessions, SOURCE, at)
    status, message, degraded = await check(sessions, ids, LoadState(), at)
    assert (status, message, degraded) == (CanaryStepStatus.SKIPPED, "no external backend", None)


async def test_shipped_in_time_passes_and_clears_the_degradation(sessions: Sessions) -> None:
    at = datetime.now(UTC) - timedelta(minutes=2)
    ids = await canary_items(sessions, SOURCE, at)
    DEGRADED.labels(backend="lakehouse").set(1)
    await ship(sessions, ids, at + timedelta(seconds=45))
    status, message, degraded = await check(
        sessions, ids, loaded(sessions), at + timedelta(minutes=1)
    )
    assert status is CanaryStepStatus.PASSED
    assert message == "2 item(s) shipped, lag 45 s"
    assert degraded is None
    assert gauge() == 0


async def test_waits_until_the_deadline_then_fails_and_degrades_the_backend(
    sessions: Sessions,
) -> None:
    at = datetime.now(UTC) - timedelta(minutes=10)
    ids = await canary_items(sessions, SOURCE, at)
    state = loaded(sessions)
    waiting = await check(sessions, ids, state, at + timedelta(minutes=2))
    assert waiting[0] is None
    status, message, degraded = await check(
        sessions, ids, state, at + timedelta(minutes=3, seconds=1)
    )
    assert status is CanaryStepStatus.FAILED
    assert message == "2 item(s) not shipped within 180 s"
    assert degraded == "lakehouse"
    assert gauge() == 1


async def test_shipped_late_fails(sessions: Sessions) -> None:
    at = datetime.now(UTC) - timedelta(minutes=10)
    ids = await canary_items(sessions, SOURCE, at)
    await ship(sessions, ids, at + timedelta(minutes=4))
    status, message, _ = await check(sessions, ids, loaded(sessions), at + timedelta(minutes=5))
    assert status is CanaryStepStatus.FAILED
    assert message == "2 item(s) shipped after 180 s"


async def test_an_active_backend_that_is_not_loaded_fails_closed(sessions: Sessions) -> None:
    at = datetime.now(UTC) - timedelta(minutes=1)
    ids = await canary_items(sessions, SOURCE, at)
    state = LoadState(ACTIVATION, unavailable=Unavailable.VERSION_MISMATCH)
    status, message, degraded = await check(sessions, ids, state, at)
    assert (status, message, degraded) == (
        CanaryStepStatus.FAILED,
        "backend active but not loaded",
        "lakehouse",
    )


async def test_a_source_above_the_cap_is_never_shipped(sessions: Sessions) -> None:
    at = datetime.now(UTC) - timedelta(minutes=10)
    source_with_a_cid_ceiling = "dlp-gateway"
    ids = await canary_items(sessions, source_with_a_cid_ceiling, at)
    status, message, _ = await check(
        sessions, ids, loaded(sessions), at, source=source_with_a_cid_ceiling
    )
    assert (status, message) == (CanaryStepStatus.SKIPPED, "source above the backend's cap")
