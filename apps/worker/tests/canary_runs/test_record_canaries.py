"""NB-037: the canaries of Silver record notebooks and Gold notebooks, end to end on a
scratch database, as ``app_rw``, with the shipped notebooks in the real sandbox.

- a Silver canary whose event the source's caller sealed: PROD's Silver version makes the
  expected records, kept in ``canary_records`` only (nothing in ``silver_records``,
  ``gold_records``, signals or tickets);
- a Gold canary on a synthetic batch: no product call, no Bronze row, the PROD Gold
  version's records in ``canary_records`` only;
- a canary whose events a testing tick reads: the tick's seals are ``testing``;
- a Silver version that makes no record fails the canary and is degraded after its
  promotion; a canary that cannot run (Silver off, no lease) is ``error`` and degrades
  nothing;
- a notebook switch (``notebook.promoted_to_prod``, ``notebook.rolled_back``) of a Silver
  record or Gold notebook starts its canary (the round after a promotion or rollback);
- the canary records never reach a consumer: no ``DatasetReader`` (every consumer's Gold
  and Silver read) and no capability freshness reads them.
"""

import json
import platform
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest
from knots.sandbox import landlock_abi
from sqlalchemy import func, select, text

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connector_sdk.broker.seal import SealCandidate, SealContext
from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.content_tests import (
    CanaryRun,
    CanaryRunStatus,
    CanaryStepName,
    CanaryStepStatus,
    CanaryTrigger,
)
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import FlowStage, FlowVersionStatus
from vibesoar_contracts.layers import BronzeStep
from vibesoar_contracts.notebooks import DatasetInput, NotebookKind
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope, system_sessions
from vibesoar_layers.bronze import payload_sha256
from vibesoar_layers.datasets import DatasetReader
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.canary import store
from vibesoar_worker.canary.definitions import CanaryDefinition, default_catalog
from vibesoar_worker.canary.records import RecordProducer
from vibesoar_worker.canary.runner import CanaryRunner, CanarySettings
from vibesoar_worker.canary.service import CanaryService
from vibesoar_worker.capability_data.catalog import GoldNotebook
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.silver_records.catalog import RecordNotebook

from .conftest import Sessions, add_flow_version, version_row

ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
CATALOG: Final = default_catalog()
S = CanaryStepName
EVENTS_REQUESTS: Final = {
    "defender-endpoint": "alerts",
    "anyrun": "history",
    "threat-intel": "feeds",
    "servicenow-cmdb": "table_sys_audit",
    "tenable": "audit_log_v1_events",
    "active-directory": "changes",
    "entra-id": "audit_logs_sign_ins",
    "citrix": "sessions_events",
    "fortigate": "log_traffic",
    "fortinac": "event",
    "exabeam": "search_alerts",
    "taxii-cti": "feed",
}
"""The intake request that reads each source's events (its Bronze notebook)."""


def sandbox_available() -> bool:
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        return False
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


needs_sandbox = pytest.mark.skipif(
    not sandbox_available(), reason="the sandbox needs Linux x86-64 with Landlock ABI 6"
)


def definition(canary_id: str) -> CanaryDefinition:
    found = next(c for c in CATALOG.canaries if c.id == canary_id)
    assert found.is_record
    return found


def record_notebook(source: str, version: int = 1, data: bytes | None = None) -> RecordNotebook:
    [path] = CAPABILITIES.glob(f"*/silver/silver-{source}.ipynb")
    notebook_id = f"{path.parents[1].name}/{path.stem}"
    return RecordNotebook.load(
        notebook_id, notebook_id.replace("/", "--"), version, data or path.read_bytes()
    )


def gold_notebook(capability: str, version: int = 1) -> GoldNotebook:
    data = (CAPABILITIES / capability / "gold/gold.ipynb").read_bytes()
    return GoldNotebook.load(f"{capability}/gold", version, data)


def emits_nothing(source: str) -> bytes:
    """The source's Silver notebook with one code cell that skips every item."""
    [path] = CAPABILITIES.glob(f"*/silver/silver-{source}.ipynb")
    document = json.loads(path.read_text(encoding="utf-8"))
    code = f'for item in knots.read("bronze.{source}"):\n    knots.skip(item.id)\n'
    document["cells"] = [
        {
            "cell_type": "code",
            "id": "c0",
            "metadata": {},
            "outputs": [],
            "execution_count": None,
            "source": "import knots\n",
        },
        {
            "cell_type": "code",
            "id": "c1",
            "metadata": {},
            "outputs": [],
            "execution_count": None,
            "source": code,
        },
    ]
    return json.dumps(document, indent=1).encode()


@dataclass
class StaticSources:
    """PROD's versions as a test sets them; the testing tick seals what was injected."""

    sessions: Sessions
    silvers: dict[str, RecordNotebook | str] = field(default_factory=dict)
    golds: dict[Capability, GoldNotebook] = field(default_factory=dict)
    injected: dict[str, list[ConnectorEvent]] = field(default_factory=dict)
    tick_code: str | None = None
    ticks: list[str] = field(default_factory=list)

    async def silver(self, source: str) -> RecordNotebook | str | None:
        return self.silvers.get(source)

    async def gold(self, capability: Capability) -> GoldNotebook | None:
        return self.golds.get(capability)

    async def events_tick(self, source: str, since: datetime) -> str | None:
        del since
        self.ticks.append(source)
        if self.tick_code is not None:
            return self.tick_code
        await seal(self.sessions, source, self.injected.get(source, []), testing=True)
        return None


async def seal(
    sessions: Sessions, source: str, events: Sequence[ConnectorEvent], *, testing: bool
) -> None:
    """``events`` sealed as the broker seals an ``events`` tick (step ``intake``)."""
    writer = BronzeSealWriter(sessions, item_id=signal_id, settings=BronzeSettings(enabled=True))
    candidates = [
        SealCandidate(
            event_kind=e.kind,
            occurred_at=e.occurred_at,
            size=len(json.dumps(e.payload)),
            transport_id=e.id,
            entity_ids=tuple(e.entity_ids),
            payload=e.payload,
        )
        for e in events
    ]
    context = SealContext(source, EVENTS_REQUESTS[source], BronzeStep.INTAKE, testing=testing)
    await writer.seal(context, candidates)


@dataclass
class CallerInjector:
    """Publishes into PROD's source; with ``read``, the source's caller (detection's poll
    on notebooks) reads and seals it at once."""

    sessions: Sessions
    sources: StaticSources
    read: bool = True
    calls: int = 0

    async def inject(self, source_id: str, events: Sequence[ConnectorEvent]) -> None:
        self.calls += 1
        self.sources.injected.setdefault(source_id, []).extend(events)
        if self.read:
            await seal(self.sessions, source_id, events, testing=False)


@dataclass
class World:
    runner: CanaryRunner
    sources: StaticSources
    injector: CallerInjector
    system: Sessions


@pytest.fixture
def world(sessions: Sessions) -> World:
    system = system_sessions(sessions.kw["bind"])
    sources = StaticSources(system)
    injector = CallerInjector(system, sources)
    runner = CanaryRunner(
        sessions,
        injector,
        catalog=CATALOG,
        settings=CanarySettings(timeout_seconds=60),
        connector_source="notebooks",
        records=RecordProducer(system, sources),
    )
    return World(runner, sources, injector, system)


def steps(run: CanaryRun) -> dict[str, str]:
    return {s.name.value: s.status.value for s in run.steps}


async def count(owner: Sessions, table: str) -> int:
    async with owner() as session:
        found = await session.scalar(text(f"SELECT count(*) FROM {table}"))  # noqa: S608 - the tests' own table names
        return int(found or 0)


async def canary_rows(owner: Sessions, run_id: str) -> list[tuple[str, str, str, int]]:
    async with owner() as session:
        rows = await session.execute(
            select(
                db.CanaryRecord.layer,
                db.CanaryRecord.dataset,
                db.CanaryRecord.notebook_id,
                db.CanaryRecord.notebook_version,
            ).where(db.CanaryRecord.canary_run_id == uuid.UUID(run_id))
        )
        return sorted((str(a), str(b), str(c), int(d)) for a, b, c, d in rows)


@needs_sandbox
async def test_a_silver_canary_passes_with_canary_records_only(
    world: World, owner: Sessions
) -> None:
    found = definition("silver-defender-endpoint")
    await add_flow_version(
        owner,
        found.flow_id or "",
        3,
        status=FlowVersionStatus.IN_PROD,
        source_id="defender-endpoint",
    )
    world.sources.silvers["defender-endpoint"] = record_notebook("defender-endpoint", 3)

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=3)

    assert run.status is CanaryRunStatus.PASSED, run.steps
    shown = steps(run)
    assert shown[S.BRONZE_SEALED.value] == "passed"
    assert shown[S.SILVER_RECORDED.value] == "passed"
    assert shown[S.GOLD_RECORDED.value] == "skipped"
    assert shown[S.SIGNAL_STORED.value] == "skipped"
    rows = await canary_rows(owner, run.id)
    assert {(layer, dataset) for layer, dataset, _, _ in rows} >= {
        ("silver", "endpoint_alerts"),
        ("silver", "events"),
    }
    assert {(nb, v) for _, _, nb, v in rows} == {("detection/silver-defender-endpoint", 3)}
    for table in ("silver_records", "gold_records", "signals", "tickets"):
        assert await count(owner, table) == 0, table
    assert (await version_row(owner, found.flow_id or "", 3)).status is FlowVersionStatus.IN_PROD


@needs_sandbox
async def test_a_silver_version_that_makes_no_record_fails_and_is_degraded(
    world: World, owner: Sessions
) -> None:
    found = definition("silver-defender-endpoint")
    await add_flow_version(
        owner,
        found.flow_id or "",
        2,
        status=FlowVersionStatus.IN_PROD,
        source_id="defender-endpoint",
    )
    world.sources.silvers["defender-endpoint"] = record_notebook(
        "defender-endpoint", 2, emits_nothing("defender-endpoint")
    )

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=2)

    assert run.status is CanaryRunStatus.FAILED
    [failed] = [s for s in run.steps if s.status is CanaryStepStatus.FAILED]
    assert failed.name is S.SILVER_RECORDED
    assert "no record of the PROD version" in (failed.message or "")
    row = await version_row(owner, found.flow_id or "", 2)
    assert row.status is FlowVersionStatus.DEGRADED
    assert str(row.degraded_canary_run_id) == run.id
    assert await canary_rows(owner, run.id) == []


async def test_a_canary_that_cannot_run_is_an_error_and_degrades_nothing(
    world: World, owner: Sessions
) -> None:
    found = definition("silver-defender-endpoint")
    await add_flow_version(
        owner,
        found.flow_id or "",
        1,
        status=FlowVersionStatus.IN_PROD,
        source_id="defender-endpoint",
    )
    world.sources.silvers["defender-endpoint"] = "silver_off"

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=1)

    assert run.status is CanaryRunStatus.ERROR
    assert "silver not run (silver_off)" in (run.error_summary or "")
    assert (await version_row(owner, found.flow_id or "", 1)).status is FlowVersionStatus.IN_PROD


@dataclass
class LateSources(StaticSources):
    """PROD's Silver version is not visible for the first ``hidden`` looks: the flow is
    enabled after its promotion and the Silver catalog caches its versions 10 s."""

    hidden: int = 0
    looks: int = 0

    async def silver(self, source: str) -> RecordNotebook | str | None:
        self.looks += 1
        if self.looks <= self.hidden:
            return None
        return await super().silver(source)


def late_world(world: World, hidden: int, *, timeout_seconds: float = 60) -> LateSources:
    late = LateSources(world.sources.sessions, hidden=hidden)
    world.injector.sources = late
    world.runner.records = RecordProducer(late.sessions, late)
    world.runner.settings = CanarySettings(timeout_seconds=timeout_seconds)
    return late


@needs_sandbox
async def test_a_promotion_canary_waits_for_the_version_the_switch_makes_visible(
    world: World, owner: Sessions
) -> None:
    found = definition("silver-defender-endpoint")
    await add_flow_version(
        owner,
        found.flow_id or "",
        4,
        status=FlowVersionStatus.IN_PROD,
        source_id="defender-endpoint",
    )
    late = late_world(world, hidden=3)
    late.silvers["defender-endpoint"] = record_notebook("defender-endpoint", 4)

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=4)

    assert run.status is CanaryRunStatus.PASSED, run.steps
    assert steps(run)[S.SILVER_RECORDED.value] == "passed"
    assert late.looks > 3, "looked again until the version was visible"
    assert (await version_row(owner, found.flow_id or "", 4)).status is FlowVersionStatus.IN_PROD


async def test_a_promotion_canary_whose_version_never_appears_is_an_error_after_its_bound(
    world: World, owner: Sessions
) -> None:
    found = definition("silver-defender-endpoint")
    await add_flow_version(
        owner,
        found.flow_id or "",
        5,
        status=FlowVersionStatus.IN_PROD,
        source_id="defender-endpoint",
    )
    late = late_world(world, hidden=10**6, timeout_seconds=1)

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=5)

    assert run.status is CanaryRunStatus.ERROR, run.steps
    assert "silver not run (no_prod_version)" in (run.error_summary or "")
    assert late.looks > 1, "waited within its bound"
    assert not [s for s in run.steps if s.status is CanaryStepStatus.FAILED]
    assert (await version_row(owner, found.flow_id or "", 5)).status is FlowVersionStatus.IN_PROD


async def test_a_scheduled_canary_without_a_prod_version_is_an_error_at_once(
    world: World, owner: Sessions
) -> None:
    found = definition("silver-defender-endpoint")
    await add_flow_version(
        owner,
        found.flow_id or "",
        6,
        status=FlowVersionStatus.IN_PROD,
        source_id="defender-endpoint",
    )
    late = late_world(world, hidden=10**6)

    run = await world.runner.run(found, CanaryTrigger.SCHEDULE, version=6)

    assert run.status is CanaryRunStatus.ERROR, run.steps
    assert "silver not run (no_prod_version)" in (run.error_summary or "")
    assert late.looks == 1, "a scheduled canary never waits"
    assert (await version_row(owner, found.flow_id or "", 6)).status is FlowVersionStatus.IN_PROD


@needs_sandbox
async def test_a_testing_tick_reads_the_canarys_events_with_testing_seals(
    world: World, owner: Sessions
) -> None:
    """No PROD caller reads anyrun's events: only the testing tick seals them."""
    found = definition("silver-anyrun")
    await add_flow_version(
        owner, found.flow_id or "", 1, status=FlowVersionStatus.IN_PROD, source_id="anyrun"
    )
    world.sources.silvers["anyrun"] = record_notebook("anyrun")
    world.injector.read = False

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=1)

    assert run.status is CanaryRunStatus.PASSED, run.steps
    assert world.sources.ticks == ["anyrun"]
    async with owner() as session:
        flags = set(
            await session.scalars(
                select(db.BronzeEvent.testing).where(db.BronzeEvent.source_id == "anyrun")
            )
        )
    assert flags == {True}
    assert ("silver", "sandbox_analyses") in {
        (a, b) for a, b, _, _ in await canary_rows(owner, run.id)
    }


async def test_a_testing_tick_that_cannot_run_is_an_error(world: World, owner: Sessions) -> None:
    found = definition("silver-anyrun")
    await add_flow_version(
        owner, found.flow_id or "", 1, status=FlowVersionStatus.IN_PROD, source_id="anyrun"
    )
    world.sources.silvers["anyrun"] = record_notebook("anyrun")
    world.injector.read = False
    world.sources.tick_code = "kernel_elsewhere"

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=1)

    assert run.status is CanaryRunStatus.ERROR
    assert "kernel_elsewhere" in (run.error_summary or "")
    ids = [uuid.UUID(i) for i in found.signal_ids(uuid.UUID(run.id))]
    async with owner() as session:
        sealed = await session.scalar(
            select(func.count()).select_from(db.BronzeEvent).where(db.BronzeEvent.id.in_(ids))
        )
    assert sealed == 0, "the tick did not run, nothing was read"
    assert (await version_row(owner, found.flow_id or "", 1)).status is FlowVersionStatus.IN_PROD


TICK_CANARIES: Final = sorted(c.id for c in CATALOG.canaries if c.is_record and c.tick)
"""The ``tick: true`` canaries. A scheduled read seals the canary's item first (NB-037b).

Since NB-041 a source of a ``tick: true`` canary has a PROD caller after all: the scheduled
read of ``capability_data.runtime`` (open once a reading capability is ``gold`` or opted in
by ``VIBESOAR_SILVER_SCHEDULE_SHADOW``). It may read the canary's item before the canary's
testing tick and seal it as PROD's (step ``intake``, not ``testing``). In these tests the
caller's read at injection (``world.injector.read``) stands in for that scheduled read.

- With today's Bronze writer the tick then writes its own ``testing`` row (the writer
  de-duplicates per ``testing`` flag, NB-037b's [CONTRACT] change of ``sealing.py``).
- Before it, the tick's seal was a duplicate of the PROD row, so no ``testing`` row existed
  and the canary failed with "not sealed". ``DuplicateTickSources`` keeps that writer's
  behaviour, as a worker of the previous release would during a rolling update: the canary
  then takes the PROD read's seal of this run's item, its hash checked."""


async def bronze_flags(owner: Sessions, definition: CanaryDefinition, run_id: str) -> list[bool]:
    ids = [uuid.UUID(i) for i in definition.signal_ids(uuid.UUID(run_id))]
    async with owner() as session:
        return list(
            await session.scalars(
                select(db.BronzeEvent.testing)
                .where(db.BronzeEvent.id.in_(ids))
                .order_by(db.BronzeEvent.received_at)
            )
        )


@dataclass
class DuplicateTickSources(StaticSources):
    """A testing tick whose seal of an item a PROD read sealed before (same id and hash) is
    a duplicate of that row, as the Bronze writer before NB-037b made it: no ``testing``
    row for it."""

    async def events_tick(self, source: str, since: datetime) -> str | None:
        del since
        self.ticks.append(source)
        events = self.injected.get(source, [])
        ids = [signal_id(source, e.id) for e in events]
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            real = set(
                await session.execute(
                    select(db.BronzeEvent.id, db.BronzeEvent.payload_sha256).where(
                        db.BronzeEvent.id.in_(ids), db.BronzeEvent.testing.is_(False)
                    )
                )
            )
        fresh = [
            e
            for e, i in zip(events, ids, strict=True)
            if (i, payload_sha256(e.payload)) not in {(r[0], r[1]) for r in real}
        ]
        await seal(self.sessions, source, fresh, testing=True)
        return None


def duplicate_ticks(world: World) -> DuplicateTickSources:
    sources = DuplicateTickSources(world.sources.sessions, silvers=world.sources.silvers)
    world.injector.sources = sources
    world.runner.records = RecordProducer(sources.sessions, sources)
    return sources


def test_the_tick_canaries_are_the_ones_the_readme_lists() -> None:
    assert TICK_CANARIES == [
        "gold-sandbox",
        "gold-ueba",
        "silver-active-directory",
        "silver-anyrun",
        "silver-citrix",
        "silver-entra-id",
        "silver-exabeam",
        "silver-fortigate",
        "silver-fortinac",
        "silver-servicenow-cmdb",
        "silver-taxii-cti",
        "silver-tenable",
        "silver-threat-intel",
    ]


@needs_sandbox
async def test_a_scheduled_read_that_seals_the_canary_item_before_the_testing_tick_passes(
    world: World, owner: Sessions
) -> None:
    """The order of NB-060's slot proof: ``identity--silver-entra-id`` v1, the source's
    first scheduled read committing while the promotion canary ran. The scheduled read
    seals the item first."""
    found = definition("silver-entra-id")
    await add_flow_version(
        owner, found.flow_id or "", 1, status=FlowVersionStatus.IN_PROD, source_id="entra-id"
    )
    world.sources.silvers["entra-id"] = record_notebook("entra-id")
    world.injector.read = True

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=1)

    assert run.status is CanaryRunStatus.PASSED, run.steps
    assert world.sources.ticks == ["entra-id"], "the testing tick still ran"
    [sealed] = [s for s in run.steps if s.name is S.BRONZE_SEALED]
    assert sealed.message == "1 item(s) sealed by testing tick, hash ok"
    assert await bronze_flags(owner, found, run.id) == [False, True], "the read's, the tick's"
    assert {(a, b) for a, b, _, _ in await canary_rows(owner, run.id)} >= {
        ("silver", "events"),
        ("silver", "cloud_sign_ins"),
    }
    for table in ("silver_records", "gold_records", "signals", "tickets"):
        assert await count(owner, table) == 0, table
    assert (await version_row(owner, found.flow_id or "", 1)).status is FlowVersionStatus.IN_PROD


@pytest.mark.parametrize("canary_id", TICK_CANARIES)
async def test_every_tick_canary_passes_after_a_read_before_its_tick(
    world: World, owner: Sessions, canary_id: str
) -> None:
    """With Silver off the run stops after bronze_sealed, and nothing degrades."""
    found = definition(canary_id)
    source = found.source_id or ""
    await add_flow_version(
        owner, found.flow_id or "", 1, status=FlowVersionStatus.IN_PROD, source_id=source
    )
    world.sources.silvers[source] = "silver_off"
    world.injector.read = True

    run = await world.runner.run(found, CanaryTrigger.SCHEDULE, version=1)

    [sealed] = [s for s in run.steps if s.name is S.BRONZE_SEALED]
    assert (sealed.status, sealed.message) == (
        CanaryStepStatus.PASSED,
        f"{len(found.events)} item(s) sealed by testing tick, hash ok",
    )
    assert world.sources.ticks == [source]
    assert sorted(await bronze_flags(owner, found, run.id)) == sorted(
        [False, True] * len(found.events)
    )
    assert run.status is CanaryRunStatus.ERROR
    assert "silver not run (silver_off)" in (run.error_summary or "")


@pytest.mark.parametrize("canary_id", TICK_CANARIES)
async def test_every_tick_canary_takes_the_reads_seal_when_its_ticks_was_a_duplicate(
    world: World, owner: Sessions, canary_id: str
) -> None:
    found = definition(canary_id)
    source = found.source_id or ""
    await add_flow_version(
        owner, found.flow_id or "", 1, status=FlowVersionStatus.IN_PROD, source_id=source
    )
    world.sources.silvers[source] = "silver_off"
    sources = duplicate_ticks(world)
    world.injector.read = True

    run = await world.runner.run(found, CanaryTrigger.SCHEDULE, version=1)

    [sealed] = [s for s in run.steps if s.name is S.BRONZE_SEALED]
    assert (sealed.status, sealed.message) == (
        CanaryStepStatus.PASSED,
        f"{len(found.events)} item(s) sealed by the source's read, hash ok",
    )
    assert sources.ticks == [source]
    assert await bronze_flags(owner, found, run.id) == [False] * len(found.events)
    assert run.status is CanaryRunStatus.ERROR
    assert "silver not run (silver_off)" in (run.error_summary or "")


@needs_sandbox
async def test_prods_silver_version_runs_on_the_reads_seal(world: World, owner: Sessions) -> None:
    found = definition("silver-entra-id")
    await add_flow_version(
        owner, found.flow_id or "", 1, status=FlowVersionStatus.IN_PROD, source_id="entra-id"
    )
    world.sources.silvers["entra-id"] = record_notebook("entra-id")
    duplicate_ticks(world)
    world.injector.read = True

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=1)

    assert run.status is CanaryRunStatus.PASSED, run.steps
    assert await bronze_flags(owner, found, run.id) == [False]
    assert {(a, b) for a, b, _, _ in await canary_rows(owner, run.id)} >= {
        ("silver", "events"),
        ("silver", "cloud_sign_ins"),
    }
    for table in ("silver_records", "gold_records", "signals", "tickets"):
        assert await count(owner, table) == 0, table


@needs_sandbox
async def test_a_testing_ticks_own_seal_is_named_as_such(world: World, owner: Sessions) -> None:
    """Without a read before it, the testing tick's own seal (``testing``) is the one the
    check names, as before NB-037b."""
    found = definition("silver-anyrun")
    await add_flow_version(
        owner, found.flow_id or "", 1, status=FlowVersionStatus.IN_PROD, source_id="anyrun"
    )
    world.sources.silvers["anyrun"] = record_notebook("anyrun")
    world.injector.read = False

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=1)

    assert run.status is CanaryRunStatus.PASSED, run.steps
    [sealed] = [s for s in run.steps if s.name is S.BRONZE_SEALED]
    assert sealed.message == "1 item(s) sealed by testing tick, hash ok"


@dataclass
class LosingSources(StaticSources):
    """The testing tick runs but seals nothing: the product never returned the item."""

    async def events_tick(self, source: str, since: datetime) -> str | None:
        del since
        self.ticks.append(source)
        return None


@dataclass
class ChangingInjector(CallerInjector):
    """The product keeps another payload than the canary published: every read (the
    scheduled one and the testing tick) gets that one."""

    async def inject(self, source_id: str, events: Sequence[ConnectorEvent]) -> None:
        changed = [e.model_copy(update={"payload": {**e.payload, "changed": True}}) for e in events]
        await super().inject(source_id, changed)


async def test_a_tick_canary_item_nobody_sealed_still_fails(world: World, owner: Sessions) -> None:
    found = definition("silver-entra-id")
    await add_flow_version(
        owner, found.flow_id or "", 1, status=FlowVersionStatus.IN_PROD, source_id="entra-id"
    )
    losing = LosingSources(world.sources.sessions, silvers={"entra-id": "silver_off"})
    world.injector.sources = losing
    world.injector.read = False
    world.runner.records = RecordProducer(losing.sessions, losing)

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=1)

    assert run.status is CanaryRunStatus.FAILED
    [failed] = [s for s in run.steps if s.status is CanaryStepStatus.FAILED]
    assert (failed.name, failed.message) == (S.BRONZE_SEALED, "not sealed (0 of 1 item(s))")
    assert losing.ticks == ["entra-id"]


async def test_a_real_seal_of_another_runs_item_is_never_this_runs(
    world: World, owner: Sessions
) -> None:
    """A non-testing seal counts only for this run's own item ids."""
    found = definition("silver-entra-id")
    await add_flow_version(
        owner, found.flow_id or "", 1, status=FlowVersionStatus.IN_PROD, source_id="entra-id"
    )
    other = found.render(uuid.uuid4(), datetime.now(UTC))
    await seal(world.system, "entra-id", other, testing=False)
    losing = LosingSources(world.sources.sessions, silvers={"entra-id": "silver_off"})
    world.injector.sources = losing
    world.injector.read = False
    world.runner.records = RecordProducer(losing.sessions, losing)

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=1)

    assert run.status is CanaryRunStatus.FAILED
    [failed] = [s for s in run.steps if s.status is CanaryStepStatus.FAILED]
    assert (failed.name, failed.message) == (S.BRONZE_SEALED, "not sealed (0 of 1 item(s))")


@pytest.mark.parametrize("duplicate", [False, True], ids=["own-testing-seal", "reads-seal"])
async def test_a_seal_with_another_hash_still_fails(
    world: World, owner: Sessions, duplicate: bool
) -> None:
    found = definition("silver-entra-id")
    await add_flow_version(
        owner, found.flow_id or "", 1, status=FlowVersionStatus.IN_PROD, source_id="entra-id"
    )
    world.sources.silvers["entra-id"] = "silver_off"
    sources = duplicate_ticks(world) if duplicate else world.sources
    world.runner.injector = ChangingInjector(world.system, sources, read=True)

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=1)

    assert run.status is CanaryRunStatus.FAILED
    [failed] = [s for s in run.steps if s.status is CanaryStepStatus.FAILED]
    assert (failed.name, failed.message) == (
        S.BRONZE_SEALED,
        "seal hash differs (1 item(s), fields: payload)",
    )
    expected = [False] if duplicate else [False, True]
    assert await bronze_flags(owner, found, run.id) == expected


@needs_sandbox
async def test_a_gold_canary_on_a_synthetic_batch_sends_nothing_and_stores_canary_records(
    world: World, owner: Sessions
) -> None:
    found = definition("gold-firewall-policy")
    await add_flow_version(
        owner,
        found.flow_id or "",
        4,
        status=FlowVersionStatus.IN_PROD,
        source_id=None,
        stage=FlowStage.NORMALISE,
    )
    world.sources.silvers["fortigate"] = record_notebook("fortigate", 7)
    world.sources.golds[Capability.FIREWALL_POLICY] = gold_notebook("firewall_policy", 4)
    bronze = await count(owner, "bronze_events")

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=4)

    assert run.status is CanaryRunStatus.PASSED, run.steps
    shown = steps(run)
    assert shown[S.BRONZE_SEALED.value] == "skipped"
    assert shown[S.GOLD_RECORDED.value] == "passed"
    assert world.injector.calls == 0, "no product call"
    assert await count(owner, "bronze_events") == bronze, "nothing in Bronze"
    rows = await canary_rows(owner, run.id)
    assert ("gold", "firewall_rules", "firewall_policy/gold", 4) in rows
    assert ("silver", "firewall_policies", "firewall_policy/silver-fortigate", 7) in rows
    for table in ("silver_records", "gold_records"):
        assert await count(owner, table) == 0, table


@needs_sandbox
async def test_a_gold_canary_of_another_gold_version_fails_and_degrades(
    world: World, owner: Sessions
) -> None:
    found = definition("gold-detection")
    await add_flow_version(
        owner, found.flow_id or "", 2, status=FlowVersionStatus.IN_PROD, source_id=None
    )
    world.sources.silvers["defender-endpoint"] = record_notebook("defender-endpoint", 1)
    not_the_promoted_v2 = gold_notebook("detection", 1)
    world.sources.golds[Capability.DETECTION] = not_the_promoted_v2
    world.runner.settings = CanarySettings(timeout_seconds=2)

    run = await world.runner.run(found, CanaryTrigger.PROMOTION, version=2)

    assert run.status is CanaryRunStatus.FAILED
    [failed] = [s for s in run.steps if s.status is CanaryStepStatus.FAILED]
    assert failed.name is S.GOLD_RECORDED
    assert (await version_row(owner, found.flow_id or "", 2)).status is FlowVersionStatus.DEGRADED


async def test_a_record_notebooks_switch_starts_its_canary(world: World, owner: Sessions) -> None:
    """A Bronze notebook's switch is notebooks.py's round, never a flow canary."""
    flow_id = "detection--silver-defender-endpoint"
    await add_flow_version(
        owner, flow_id, 5, status=FlowVersionStatus.IN_PROD, source_id="defender-endpoint"
    )
    await as_notebook(owner, flow_id, "detection/silver-defender-endpoint")
    async with owner() as session, session.begin():
        session.add(
            db.OutboxEvent(
                event_type="notebook.promoted_to_prod",
                aggregate_type="notebook_version",
                aggregate_id="detection/silver-defender-endpoint:5",
                actor_id="admin2",
                payload={
                    "notebookId": "detection/silver-defender-endpoint",
                    "kind": "silver",
                    "version": 5,
                },
            )
        )
        session.add(
            db.OutboxEvent(
                event_type="notebook.promoted_to_prod",
                aggregate_type="notebook_version",
                aggregate_id="detection/bronze-sentinel:2",
                actor_id="admin2",
                payload={
                    "notebookId": "detection/bronze-sentinel",
                    "kind": "bronze_intake",
                    "version": 2,
                    "activationId": str(uuid.uuid4()),
                },
            )
        )
    service = CanaryService(world.runner.sessions, world.runner)

    started = await service.on_prod_changes()
    assert len(started) == 1
    assert await service.on_prod_changes() == [], "one canary per switch"
    async with owner() as session:
        run = await session.get(db.CanaryRun, uuid.UUID(started[0]))
    assert run is not None
    assert (run.flow_id, run.version, run.trigger) == (flow_id, 5, CanaryTrigger.PROMOTION)

    async with owner() as session, session.begin():
        session.add(
            db.OutboxEvent(
                event_type="notebook.rolled_back",
                aggregate_type="notebook",
                aggregate_id="detection/silver-defender-endpoint",
                actor_id="admin1",
                payload={
                    "notebookId": "detection/silver-defender-endpoint",
                    "kind": "silver",
                    "fromVersion": 6,
                    "toVersion": 5,
                    "flowId": flow_id,
                },
            )
        )
    [rollback] = await service.on_prod_changes()
    async with owner() as session:
        again = await session.get(db.CanaryRun, uuid.UUID(rollback))
    assert again is not None
    assert again.trigger is CanaryTrigger.ROLLBACK


async def test_no_consumer_read_and_no_freshness_sees_a_canary_record(
    world: World, owner: Sessions
) -> None:
    from vibesoar_api.firewall.gateway import GOLD_READER
    from vibesoar_worker.capability_data.equivalence import StoredGold
    from vibesoar_worker.detection.service import GOLD_INPUTS
    from vibesoar_worker.inventory.service import READER as INVENTORY_READER

    await add_flow_version(
        owner, "identity--gold", 1, status=FlowVersionStatus.IN_PROD, source_id=None
    )
    run_id = uuid.uuid4()
    async with owner() as session, session.begin():
        session.add(
            db.CanaryRun(
                id=run_id,
                flow_id="identity--gold",
                version=1,
                trigger=CanaryTrigger.SCHEDULE,
                status=CanaryRunStatus.RUNNING,
                started_at=datetime.now(UTC),
                steps=[{"name": "event_injected", "status": "pending"}],
                registered_signal_ids=[],
                canary_entity_ids=[],
            )
        )
        for capability, contract in CAPABILITY_CONTRACTS.items():
            for dataset in contract.datasets:
                session.add(canary_row(run_id, "gold", None, capability, dataset.name))
            for source in contract.home_sources:
                session.add(canary_row(run_id, "silver", source, None, "inventory"))
    assert await count(owner, "canary_records") > 10

    readers = [
        DatasetReader(Capability.DETECTION, GOLD_INPUTS),
        GOLD_READER,
        INVENTORY_READER,
        *(
            DatasetReader(c, [DatasetInput(dataset=f"gold.{c.value}.{d.name}")])
            for c, contract in CAPABILITY_CONTRACTS.items()
            for d in contract.datasets
        ),
    ]
    async with world.system() as session, session.begin():
        for reader in readers:
            for declared in reader.inputs:
                if declared.dataset.startswith("silver."):
                    page = await reader.read(session, declared.dataset, source=declared.source)
                else:
                    page = await reader.read(session, declared.dataset)
                assert not page.records, declared.dataset
        newest = await session.scalar(select(func.max(db.GoldRecord.observed_at)))
        assert newest is None, "the capability page's freshness reads gold_records only"
    for capability, contract in CAPABILITY_CONTRACTS.items():
        for dataset in contract.datasets:
            assert await StoredGold(capability, world.system).records(dataset.name) == []


def canary_row(
    run_id: uuid.UUID, layer: str, source: str | None, capability: Capability | None, dataset: str
) -> db.CanaryRecord:
    return db.CanaryRecord(
        canary_run_id=run_id,
        layer=layer,
        source_id=source,
        capability=capability,
        dataset=dataset,
        record_key=f"canary-{dataset}-{source or capability}",
        record={"sourceId": source or "canary"},
        record_sha256="c" * 64,
        classification="internal",
        notebook_id=f"{(capability or Capability.DETECTION).value}/gold",
        notebook_version=1,
        observed_at=datetime.now(UTC),
    )


async def as_notebook(
    owner: Sessions, flow_id: str, notebook_id: str, *, moved: bool = False
) -> None:
    """The flow row of a notebook, as NB-015 registers it (``capability_id``, ``notebook_kind``,
    ``notebook_stem``); a moved one keeps its legacy id (ND13)."""
    capability, _, stem = notebook_id.partition("/")
    async with owner() as session, session.begin():
        flow = await session.get(db.Flow, flow_id)
        assert flow is not None
        flow.capability_id = Capability(capability)
        flow.notebook_kind = NotebookKind.GOLD if stem == "gold" else NotebookKind.SILVER
        flow.notebook_stem = stem
        flow.moved_from_path = f"flows/{flow_id}/" if moved else None
        flow.repository_path = f"capabilities/{notebook_id}.ipynb"


async def moved_sentinel(owner: Sessions, version: int) -> None:
    """``detection/silver-sentinel``: the moved notebook of the ``sentinel`` flow (NB-030),
    ``version`` in PROD."""
    await add_flow_version(owner, "sentinel", version, status=FlowVersionStatus.IN_PROD)
    await as_notebook(owner, "sentinel", "detection/silver-sentinel", moved=True)


def switch_event(event_type: str, payload: dict[str, object], at: datetime) -> db.OutboxEvent:
    return db.OutboxEvent(
        event_type=event_type,
        aggregate_type="notebook_version",
        aggregate_id=str(payload.get("notebookId") or payload.get("flowId")),
        actor_id="admin2",
        payload=payload,
        occurred_at=at,
    )


async def runs_of(owner: Sessions, flow_id: str) -> list[tuple[int | None, CanaryTrigger]]:
    async with owner() as session:
        rows = await session.execute(
            select(db.CanaryRun.version, db.CanaryRun.trigger)
            .where(db.CanaryRun.flow_id == flow_id)
            .order_by(db.CanaryRun.started_at)
        )
        return [(v, t) for v, t in rows]


async def test_a_moved_notebooks_promotion_and_rollback_start_its_flow_canary(
    world: World, owner: Sessions
) -> None:
    world.injector.read = False
    await moved_sentinel(owner, 2)
    service = CanaryService(world.runner.sessions, world.runner)
    async with owner() as session, session.begin():
        session.add(
            switch_event(
                "notebook.promoted_to_prod",
                {"notebookId": "detection/silver-sentinel", "kind": "silver", "version": 2},
                datetime.now(UTC),
            )
        )
    assert len(await service.on_prod_changes()) == 1
    assert await service.on_prod_changes() == [], "one canary per promotion"
    assert await runs_of(owner, "sentinel") == [(2, CanaryTrigger.PROMOTION)]

    async with owner() as session, session.begin():
        session.add(
            switch_event(
                "notebook.rolled_back",
                {
                    "notebookId": "detection/silver-sentinel",
                    "kind": "silver",
                    "fromVersion": 3,
                    "toVersion": 2,
                    "flowId": "sentinel",
                },
                datetime.now(UTC),
            )
        )
    assert len(await service.on_prod_changes()) == 1
    assert await service.on_prod_changes() == [], "one canary per rollback"
    assert await runs_of(owner, "sentinel") == [
        (2, CanaryTrigger.PROMOTION),
        (2, CanaryTrigger.ROLLBACK),
    ]


async def test_a_change_told_by_a_flow_and_a_notebook_event_gets_one_canary(
    world: World, owner: Sessions
) -> None:
    world.injector.read = False
    await moved_sentinel(owner, 4)
    service = CanaryService(world.runner.sessions, world.runner)
    at = datetime.now(UTC)
    async with owner() as session, session.begin():
        session.add(switch_event("flow.promoted_to_prod", {"flowId": "sentinel", "version": 4}, at))
        session.add(
            switch_event(
                "notebook.promoted_to_prod",
                {"notebookId": "detection/silver-sentinel", "kind": "silver", "version": 4},
                at + timedelta(seconds=2),
            )
        )
    assert len(await service.on_prod_changes()) == 1
    assert await service.on_prod_changes() == []
    assert await runs_of(owner, "sentinel") == [(4, CanaryTrigger.PROMOTION)]


async def _disabled(owner: Sessions, flow_id: str) -> None:
    async with owner() as session, session.begin():
        flow = await session.get(db.Flow, flow_id)
        assert flow is not None
        flow.enabled = False


async def _live(owner: Sessions) -> list[str]:
    async with owner() as session, session.begin():
        return [f.flow_id for f in await store.flows_in_prod(session)]


async def _gold_in_prod(owner: Sessions) -> str:
    """``detection--gold`` v1 in PROD, its flow disabled as NB-015 leaves a Gold notebook."""
    flow_id = "detection--gold"
    await add_flow_version(
        owner, flow_id, 1, status=FlowVersionStatus.IN_PROD, stage=FlowStage.CORRELATE
    )
    await as_notebook(owner, flow_id, "detection/gold")
    await _disabled(owner, flow_id)
    return flow_id


async def test_a_prod_gold_version_has_its_periodic_canary(world: World, owner: Sessions) -> None:
    """No switch row (``legacy``): the Gold runtime computes PROD's Gold all the same."""
    flow_id = await _gold_in_prod(owner)
    assert flow_id in await _live(owner)
    service = CanaryService(world.runner.sessions, world.runner)
    await service.schedule()
    assert await runs_of(owner, flow_id) == [(1, CanaryTrigger.SCHEDULE)]


async def test_a_just_promoted_gold_version_gets_its_promotion_canary(
    world: World, owner: Sessions
) -> None:
    flow_id = await _gold_in_prod(owner)
    async with owner() as session, session.begin():
        session.add(
            switch_event(
                "notebook.promoted_to_prod",
                {"notebookId": "detection/gold", "kind": "gold", "version": 1},
                datetime.now(UTC),
            )
        )
    service = CanaryService(world.runner.sessions, world.runner)
    assert len(await service.on_prod_changes()) == 1
    assert await service.on_prod_changes() == [], "one canary per promotion"
    assert await runs_of(owner, flow_id) == [(1, CanaryTrigger.PROMOTION)]


async def test_a_disabled_flow_that_is_not_gold_is_still_not_live(
    world: World, owner: Sessions
) -> None:
    flow_id = "detection--silver-defender-endpoint"
    await add_flow_version(
        owner, flow_id, 3, status=FlowVersionStatus.IN_PROD, source_id="defender-endpoint"
    )
    await as_notebook(owner, flow_id, "detection/silver-defender-endpoint")
    await _disabled(owner, flow_id)
    assert flow_id not in await _live(owner)
    service = CanaryService(world.runner.sessions, world.runner)
    await service.schedule()
    assert await runs_of(owner, flow_id) == []
