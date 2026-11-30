"""The canary step ``bronze_recorded`` (LY-011): the canary's injected item is in Bronze
with the hash of what was injected, and a scheduled canary checks that an earlier
canary's hour was sealed by the seal task. Real intake, canary runner and seal task on a
fresh database, as ``app_rw``."""

import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest

import vibesoar_worker.canary  # noqa: F401 - imports the flows package; normalisers reset below
from vibesoar_connector_sdk import Connector
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.content_tests import (
    CanaryStep,
    CanaryStepName,
    CanaryStepStatus,
    CanaryTrigger,
)
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.canary.definitions import CanaryDefinition, default_catalog
from vibesoar_worker.canary.injector import SourceInjector
from vibesoar_worker.canary.runner import CanaryRunner, CanarySettings
from vibesoar_worker.signals import normalisers, retention
from vibesoar_worker.signals.intake import SignalIntake

from .bronze_support import (
    OFF,
    ON,
    Clock,
    Database,
    bronze_rows,
    fresh_database,
    make_intake,
    open_database,
)
from .test_bronze import add_flow_version

XDR = "defender-xdr"


@pytest.fixture(autouse=True)
def builtin_normalisers() -> Iterator[None]:
    normalisers.reset()
    yield
    normalisers.reset()


@pytest.fixture
async def database() -> AsyncIterator[Database]:
    with fresh_database() as url:
        async for opened in open_database(url):
            await add_flow_version(opened, XDR, 1)
            yield opened


@dataclass
class World:
    clock: Clock
    intake: SignalIntake
    runner: CanaryRunner
    definition: CanaryDefinition

    async def bronze_step(self, trigger: CanaryTrigger) -> CanaryStep:
        """Start a canary and drive PROD until ``bronze_recorded`` is decided."""
        run_id = await self.runner.start(self.definition, trigger, version=1)
        for _ in range(20):
            await self.intake.poll_once()
            run = await self.runner.advance(run_id)
            assert run is not None
            step = next(s for s in run.steps if s.name is CanaryStepName.BRONZE_RECORDED)
            if step.status is not CanaryStepStatus.PENDING:
                return step
            self.clock.advance(seconds=2)
        msg = "bronze_recorded was never decided"
        raise AssertionError(msg)


def world(database: Database, at: datetime, bronze: BronzeSettings) -> World:
    clock = Clock(at)
    suite = build_sources(now=clock, generate=False, scheduled_outages=False)
    connectors: dict[str, Connector] = {s.connector_id: s for s in suite.all()}
    definition = default_catalog().for_flow(XDR)
    assert definition is not None
    return World(
        clock,
        make_intake(database.sessions, connectors, clock, bronze),
        CanaryRunner(
            database.sessions,
            SourceInjector(connectors),
            settings=CanarySettings(timeout_seconds=600),
            now=clock,
            bronze=bronze,
        ),
        definition,
    )


def now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=1)


async def test_the_canary_item_is_in_bronze_with_the_hash_of_what_was_injected(
    database: Database,
) -> None:
    """The item is ``testing``: registered by the run, kept 2 days, never sealed."""
    canary = world(database, now(), ON)

    step = await canary.bronze_step(CanaryTrigger.PROMOTION)

    assert (step.status, step.message) == (CanaryStepStatus.PASSED, "1 item(s), hash ok")
    [row] = await bronze_rows(database.owner)
    assert row.testing is True
    assert row.transport_id.startswith("canary-")


async def test_the_step_is_skipped_while_bronze_is_off(database: Database) -> None:
    canary = world(database, now(), OFF)

    step = await canary.bronze_step(CanaryTrigger.SCHEDULE)

    assert (step.status, step.message) == (CanaryStepStatus.SKIPPED, "Bronze off")


async def test_a_missing_bronze_item_fails_the_step(database: Database) -> None:
    """The intake lost Bronze while the runner still expects it."""
    canary = world(database, now(), ON)
    canary.intake.bronze = None

    step = await canary.bronze_step(CanaryTrigger.SCHEDULE)

    assert step.status is CanaryStepStatus.FAILED
    assert step.message == "not in Bronze (0 of 1 item(s))"


async def test_a_scheduled_canary_checks_that_an_earlier_canary_hour_was_sealed(
    database: Database,
) -> None:
    """The first canary has nothing earlier to check yet. A promotion canary checks its
    own item only."""
    current = now()
    early = world(database, current - timedelta(hours=3), ON)
    first = await early.bronze_step(CanaryTrigger.SCHEDULE)
    assert first.status is CanaryStepStatus.PASSED

    later = world(database, current, ON)
    unsealed = await later.bronze_step(CanaryTrigger.SCHEDULE)
    assert unsealed.status is CanaryStepStatus.FAILED
    assert unsealed.message == "1 item(s), hash ok; an earlier canary's hour is not sealed"

    await retention.seal_due(database.sessions, now=current)
    again = world(database, current + timedelta(minutes=1), ON)
    sealed = await again.bronze_step(CanaryTrigger.SCHEDULE)
    assert (sealed.status, sealed.message) == (
        CanaryStepStatus.PASSED,
        "1 item(s), hash ok; earlier hour sealed",
    )
    promoted = await world(database, current + timedelta(minutes=2), ON).bronze_step(
        CanaryTrigger.PROMOTION
    )
    assert promoted.message == "1 item(s), hash ok"
    assert len({r.id for r in await bronze_rows(database.owner)}) == 4
    assert all(isinstance(r.id, uuid.UUID) for r in await bronze_rows(database.owner))
