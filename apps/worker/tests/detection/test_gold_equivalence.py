"""NB-040's proof (ND11, ND12): with Detection's capability switch on ``legacy`` and on
``gold``, the detection poll opens the same incidents, writes the same outbox events,
resolves the same entities, routes the same way and leaves the same Bronze lineage, **row
for row**, in the style of ``test_bronze_tap_equivalence.py``.

Both modes run the same story on a fresh database each, through the notebook runtime as
``notebooks-baseline`` runs it (the shipped ``capabilities/detection`` and
``capabilities/identity``): every fetched item is sealed by the broker, the Silver runtime
(``VIBESOAR_SILVER_RECORDS_ENABLED``) runs ``silver-defender-endpoint.ipynb`` on it in the
flow sandbox, and Detection's Gold kernel runs ``gold.ipynb`` on the Silver commit, with
real kernels, the database's leases and its Silver notifications. ``legacy`` parses the
product's payloads as today (Silver and Gold run beside it, unread); ``gold`` reads every
alert, and the rules' events, from Detection's Gold.

- **The simulator story** (``sec-inc-48213``): the provider poll (the Defender alert opens
  the incident, the device events are ignored), a second alert on the laptop that joins
  it, an alert on another laptop with its own case, a malformed alert, an alert a work item
  already holds, re-polls and a restarted worker; then KNOTS Simple Detection on the same
  story: the poll requests the decisions, the KNOTS default decides, a poll ingests the
  detections, a re-poll.
- **The seeded world** (``build_demo_suite``): the demo seed's SEC-INC-48213 at its seeded
  time, held by the seeded ticket: every poll finds the alert a duplicate.

Then the registered equivalence consumer (``detection-alerts``) compares both reads on the
story's Gold and passes, as the evidence of a switch would.

Compared: every row of the tables detection writes (``test_bronze_tap_equivalence.dump``),
every poll report, and the Bronze lineage (each sealed item with its outcome, step and
reason). All data is the mock world's fictional demo.
"""

import asyncio
import shutil
import uuid
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Final

import httpx
import pytest
from knots.notebook import sha256
from knots.sandbox import landlock_abi
from pydantic import JsonValue
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorEvent, ConnectorRegistry, DevFileSecretsProvider
from vibesoar_connector_sdk.broker import EgressPolicy
from vibesoar_connector_sdk.broker.seal import SealState
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connectors_mock import (
    SEEDED_ALERTS,
    build_demo_suite,
    build_suite,
    demo,
    ensure_dev_secrets,
)
from vibesoar_connectors_mock.scenario import DEFENDER_ALERT_ID, SEC_INC_48213, run_scenario
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.decisions import DetectionRecord
from vibesoar_contracts.enums import Capability, Role
from vibesoar_contracts.flows import (
    DecisionPoint,
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.notebooks import (
    AUDIT_CAPABILITY_SWITCHED,
    CapabilitySwitchMode,
    EquivalenceRunStatus,
    NotebookKind,
)
from vibesoar_contracts.signals import SignalSeverity
from vibesoar_contracts.silver import SilverEvent
from vibesoar_db import capability_switches as switches
from vibesoar_db import models as db
from vibesoar_db.rls import system_sessions
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_layers.settings import BronzeSettings
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker import connectors
from vibesoar_worker.capability_data.catalog import GoldNotebook
from vibesoar_worker.capability_data.equivalence import EquivalenceJob, evaluate, unregister
from vibesoar_worker.capability_data.runtime import SwitchGate, consumers_of
from vibesoar_worker.connectors.notebooks import NotebookRuntime, SealedRef, start_host
from vibesoar_worker.detection import (
    DetectionService,
    DetectionSettings,
    IngestAction,
    PollReport,
    runtime,
)
from vibesoar_worker.detection.normalize import known_entities
from vibesoar_worker.detection.service import (
    EQUIVALENCE_CONSUMER,
    GOLD_ITEMS,
    GoldFound,
    GoldItem,
    GoldVerdict,
    register_equivalence,
)
from vibesoar_worker.detection.simple import alert_of, context_of, gold_event
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.silver_records import runtime as silver

from .support import decision_runner
from .tap_support import (
    Clock,
    Database,
    app_rw_engine,
    fresh_database,
    open_database,
    registry_of,
    system_scope,
    use_builtin,
)
from .test_bronze_tap_equivalence import differences, dump
from .test_seeded_world import ALERT_AT
from .test_service import alert as stand_in_alert


def _sandbox() -> bool:
    import platform
    import sys

    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        return False
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _sandbox(), reason="kernels need Linux x86-64 with Landlock ABI 6"
)

ROOT: Final = Path(__file__).resolve().parents[4]
CONNECTORS: Final = ROOT / "connectors"
WORLD_URL: Final = "http://mock-world"
MDE: Final = "defender-endpoint"
ENTRA: Final = "entra-id"
RECORD_NOTEBOOKS: Final = (
    ("detection", "silver-defender-endpoint", MDE),
    ("detection", "silver-threat-intel", "threat-intel"),
    ("identity", "silver-entra-id", ENTRA),
    ("identity", "silver-active-directory", "active-directory"),
    ("identity", "silver-citrix", "citrix"),
)
"""The shipped record notebooks the stack loads: each has its flow row (a Silver run's
``flow_runs`` row names it), as the life cycle leaves a version in PROD."""
SETTINGS: Final = DetectionSettings(gold_wait_seconds=30)
"""The poll waits for Gold as in production, with room for a loaded test machine."""
LINEAGE: Final = (
    "SELECT e.id, e.source_id, e.connector_version, e.request_name, e.transport_id, "
    "e.event_kind, e.occurred_at, e.entity_ids, e.payload_bytes, e.payload_sha256, "
    "e.classification, e.testing, e.outcome AS sealed_outcome, e.step, o.outcome, o.reason, "
    "o.step AS decider FROM bronze_events e LEFT JOIN bronze_outcomes o "
    "ON o.received_at = e.received_at AND o.item_id = e.id ORDER BY e.id, o.step, o.outcome"
)
"""Every sealed item with its outcomes: the lineage a work item's alert resolves to."""

type Rows = list[dict[str, JsonValue]]
type Dump = dict[str, list[dict[str, object]]]


@dataclass
class Run:
    reports: list[PollReport]
    tables: Dump
    lineage: Rows
    gold: Rows


def capabilities(tmp_path: Path) -> Path:
    """The shipped Detection and Identity folders (Defender for Endpoint, Entra ID)."""
    root = tmp_path / "capabilities"
    ignore = shutil.ignore_patterns("__pycache__", ".pytest_cache")
    for name in ("detection", "identity"):
        shutil.copytree(ROOT / "capabilities" / name, root / name, ignore=ignore)
    return root


def world(secrets_file: Path, tmp_path: Path, suite: MockSuite) -> httpx.ASGITransport:
    """The mock world's PROD tenant in process, holding ``suite``, without its own traffic."""
    admin = tmp_path / f"admin-{uuid.uuid4().hex[:6]}.json"
    ensure_world_secrets(secrets_file, admin)
    sources = build_sources(generate=False, scheduled_outages=False)
    app = create_app(
        MockWorldSettings(),
        secrets_provider=DevFileSecretsProvider(secrets_file),
        admin_secrets=DevFileSecretsProvider(admin),
        worlds=Worlds(World("prod", suite, sources, "inventory", "off")),
    )
    return httpx.ASGITransport(app=app)


@asynccontextmanager
async def stack(
    database: Database, tmp_path: Path, suite: MockSuite
) -> AsyncIterator[ConnectorRegistry]:
    """The registry of Defender for Endpoint and Entra ID on the notebook runtime of this
    database: kernels in this process with the database's leases (and so its Silver
    notifications), the Silver runtime and Detection's Gold runtime."""
    secrets_file = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(secrets_file)
    transport = world(secrets_file, tmp_path, suite)
    root = capabilities(tmp_path)
    engine = app_rw_engine(database.url)
    sessions = system_sessions(engine)
    holder: list[connectors.ConnectorLoader] = []

    async def host(notebooks: NotebookRuntime) -> KernelHost:
        return await start_host(notebooks, engine)

    notebooks = NotebookRuntime(
        mode="baseline",
        brokers=lambda compiled: holder[0].notebook_broker(compiled),
        sink=lambda: BronzeSealWriter(
            sessions, item_id=signal_id, settings=BronzeSettings(enabled=True)
        ),
        host=host,
        notebooks_dir=root,
        sessions=sessions,
    )
    loader = connectors.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=connectors.ConnectorSource.NOTEBOOKS_BASELINE,
        base_url=WORLD_URL,
        baseline_dir=CONNECTORS,
        egress=EgressPolicy(["mock-world"]),
        transport=transport,
        notebooks_dir=root,
        notebooks=notebooks,
    )
    holder.append(loader)
    silver.install(None)
    registry = ConnectorRegistry()
    try:
        for connector in loader.suite():
            if getattr(connector, "connector_id", None) in (MDE, ENTRA):
                await registry.register(connector)
        yield registry
    finally:
        running = silver.current()
        if running is not None:
            await running.aclose()
        silver.install(None)
        await notebooks.aclose()
        await engine.dispose()


async def prepare(database: Database, mode: CapabilitySwitchMode) -> None:
    """The flow rows of the record notebooks and of Detection's Gold (version 1 in PROD,
    as sync, tests, a deployment by admin1 and a promotion by admin2 leave them) and, for
    ``gold``, the switch: a passing equivalence run requested by admin1, switched by admin2
    (the database's own rule checks it)."""
    at = datetime.now(UTC) - timedelta(hours=1)
    async with database.owner() as session, session.begin():
        await session.execute(text("SELECT setval('ticket_number_seq', 48213, false)"))
        for login in ("admin1", "admin2", "admin3"):
            await session.merge(
                db.User(id=login, display_name=login, roles=[Role.PLATFORM_ADMIN.value])
            )
        flows: list[tuple[str, str, str | None, NotebookKind, FlowStage]] = [
            (capability, stem, source, NotebookKind.SILVER, FlowStage.NORMALISE)
            for capability, stem, source in RECORD_NOTEBOOKS
        ]
        flows.append(("detection", "gold", None, NotebookKind.GOLD, FlowStage.CORRELATE))
        for capability, stem, source, kind, stage in flows:
            flow_id = f"{capability}-{stem}"
            path = ROOT / "capabilities" / capability / file_of(stem)
            session.add(
                db.Flow(
                    id=flow_id,
                    name=flow_id,
                    stage=stage,
                    source_id=source,
                    repository_path=f"capabilities/{capability}/{file_of(stem)}",
                    enabled=True,
                    capability_id=Capability(capability),
                    notebook_kind=kind,
                    notebook_stem=stem,
                )
            )
            await session.flush()
            session.add(
                db.FlowVersion(
                    flow_id=flow_id,
                    version=1,
                    commit_sha=f"{1:040x}",
                    branch="main",
                    notebook_sha256=sha256(path.read_bytes()),
                    test_sha256="0" * 64,
                    author_id="admin3",
                    committed_at=at,
                    test_passed=True,
                    tests_run=1,
                    tests_failed=0,
                    coverage_percent=Decimal(100),
                    test_ran_at=at,
                    environment=FlowEnvironment.TEST,
                    deployed_by="admin1",
                    deployed_at=at,
                    status=FlowVersionStatus.IN_TEST,
                )
            )
            await session.flush()
            session.add(
                db.FlowRun(
                    flow_id=flow_id,
                    version=1,
                    environment=RunEnvironment.TEST,
                    started_at=at,
                    ended_at=at,
                    status=FlowRunStatus.SUCCEEDED,
                    input_count=1,
                    output_count=1,
                    rejected_count=0,
                )
            )
            await session.flush()
            await session.execute(
                update(db.FlowVersion)
                .where(db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == 1)
                .values(
                    status=FlowVersionStatus.IN_PROD,
                    environment=FlowEnvironment.PROD,
                    promoted_by="admin2",
                    promoted_at=at,
                )
            )
        if mode is CapabilitySwitchMode.GOLD:
            run_id = uuid.uuid4()
            session.add(
                db.GoldEquivalenceRunRow(
                    id=run_id,
                    capability=Capability.DETECTION,
                    gold_version=1,
                    requested_by="admin1",
                    justification="NB-040 test: Detection's consumers read Gold alike.",
                    started_at=at,
                    ended_at=at,
                    status=EquivalenceRunStatus.PASSED,
                    consumers=[EQUIVALENCE_CONSUMER],
                    compared=1,
                    differing=0,
                    differing_consumers=[],
                )
            )
            await session.flush()
            await switches.add_recorded(
                session,
                db.CapabilitySwitchRow(
                    id=uuid.uuid4(),
                    capability=Capability.DETECTION,
                    mode=CapabilitySwitchMode.GOLD,
                    gold_version=1,
                    equivalence_run_id=run_id,
                    justification="NB-040 test: Detection reads its Gold alerts.",
                    switched_by="admin2",
                    switched_at=datetime.now(UTC),
                ),
            )


def detection(
    database: Database,
    registry: ConnectorRegistry,
    clock: Callable[[], datetime],
    known: Mapping[str, str],
) -> DetectionService:
    return DetectionService(
        database.sessions,
        registry,
        settings=SETTINGS,
        now=clock,
        bronze=BronzeSettings(enabled=True),
        known_alerts=known,
    )


async def rows(database: Database, query: str) -> Rows:
    async with database.owner() as session, session.begin():
        await system_scope(session)
        found = await session.execute(text(query))
        return [{k: _json(v) for k, v in r._mapping.items()} for r in found]


def _json(value: object) -> JsonValue:
    if value is None or isinstance(value, str | int | float | bool):
        return value
    if isinstance(value, list):
        return [_json(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _json(v) for k, v in value.items()}
    return str(value)


async def snapshot(database: Database, reports: list[PollReport]) -> Run:
    """What the run's polls wrote. The switch's own record (NB-080) is written by the setup
    of the gold run, not by a poll, so it is left out."""
    gold = await rows(
        database,
        "SELECT dataset, record_key, record FROM gold_records ORDER BY dataset, record_key",
    )
    tables = await dump(database)
    tables["outbox"] = [e for e in tables["outbox"] if e["event_type"] != AUDIT_CAPABILITY_SWITCHED]
    tables["outbox_order"] = [
        e for e in tables["outbox_order"] if e["type"] != AUDIT_CAPABILITY_SWITCHED
    ]
    return Run(reports, tables, await rows(database, LINEAGE), gold)


async def settle(database: Database, seconds: float = 30.0) -> None:
    """Wait until the Silver runtime ran every queued batch (a poll never waits for it)."""
    running = silver.current()
    if running is not None:
        await asyncio.wait_for(running.drain(), seconds)


def start_time() -> datetime:
    return datetime.now(UTC).replace(microsecond=0) - timedelta(minutes=2)


async def simulator_story(
    database: Database, mode: CapabilitySwitchMode, at: datetime, tmp_path: Path
) -> Run:
    """The simulator story, then the product sending an alert id again with other content
    (the first stays), a restarted worker and KNOTS Simple Detection."""
    await prepare(database, mode)
    clock = Clock(at)
    suite = build_suite(now=lambda: at)
    reports: list[PollReport] = []
    async with stack(database, tmp_path, suite) as registry:
        result = await run_scenario("sec-inc-48213", suite=suite, start=at - timedelta(minutes=25))
        assert result.alert is not None
        alert_at = result.alert.occurred_at
        known = {f"{MDE}:da-gq-known": "SEC-INC-48213"}

        polling = detection(database, registry, clock, known)
        assert await polling.switch() is mode
        reports.append(await polling.poll_once())
        clock.advance(seconds=2)
        for alert_id, device, payload in (
            ("da-gq-second", demo.LAPTOP, {}),
            ("da-gq-other", demo.LAPTOP_2, {}),
            ("da-gq-broken", demo.LAPTOP, {"severity": "Bogus"}),
            ("da-gq-known", demo.LAPTOP, {}),
        ):
            suite.defender_endpoint.raise_alert(
                f"evt-{alert_id}",
                device,
                alert_at + timedelta(minutes=5),
                [],
                {
                    "id": alert_id,
                    "title": "Suspicious PowerShell command line",
                    "severity": "Medium",
                    "category": "Execution",
                    "mitreTechniques": ["T1059.001"],
                    **payload,
                },
            )
        reports.append(await polling.poll_once())
        clock.advance(seconds=2)
        suite.defender_endpoint.raise_alert(
            "evt-da-gq-second-again",
            demo.LAPTOP,
            alert_at + timedelta(minutes=6),
            [],
            {
                "id": "da-gq-second",
                "title": "Suspicious PowerShell command line, updated",
                "severity": "High",
                "category": "Execution",
                "mitreTechniques": ["T1059.001"],
            },
        )
        reports.append(await polling.poll_once())
        restarted = detection(database, registry, clock, known)
        clock.advance(seconds=2)
        reports.append(await restarted.poll_once())

        await use_builtin(database.owner)
        builtin = detection(database, registry, clock, known)
        clock.advance(seconds=2)
        reports.append(await builtin.poll_once())
        decided = await decision_runner(database.sessions, tmp_path).decide_pending(
            DecisionPoint.DETECTION_RULES
        )
        assert decided > 0
        clock.advance(seconds=2)
        reports.append(await builtin.poll_once())
        clock.advance(seconds=2)
        reports.append(await builtin.poll_once())
        await settle(database)
        run = await snapshot(database, reports)
        if mode is CapabilitySwitchMode.GOLD:
            await shadow(database, builtin, clock)
        return run


async def seeded_story(database: Database, mode: CapabilitySwitchMode, tmp_path: Path) -> Run:
    """The seeded world: the seeded incident exists (here created from another alert,
    numbered 48213)."""
    await prepare(database, mode)
    async with database.owner() as session, session.begin():
        await session.execute(text("SELECT setval('ticket_number_seq', 48213, false)"))
    clock = Clock(ALERT_AT + timedelta(minutes=10))
    reports: list[PollReport] = []
    async with stack(database, tmp_path, build_demo_suite()) as registry:
        polling = detection(database, registry, clock, SEEDED_ALERTS)
        seeded = await polling.ingest(stand_in_alert("da-seed-stand-in", ALERT_AT, ["user:x"]))
        assert seeded.ticket_id == SEC_INC_48213.ticket_id
        for _ in range(2):
            report = await polling.poll_once()
            reports.append(report)
            key = f"{MDE}:{DEFENDER_ALERT_ID}"
            outcome = next(o for o in report.outcomes if o.alert_key == key)
            assert outcome.action is IngestAction.DUPLICATE
            clock.advance(seconds=2)
        await settle(database)
        return await snapshot(database, reports)


async def no_candidate(notebook_id: str, version: int, commit: str, digest: str) -> None:
    """The run names the PROD version: its stored Gold, no candidate is loaded."""
    del notebook_id, version, commit, digest


async def shadow(database: Database, service: DetectionService, clock: Clock) -> None:
    """The registered consumer on the story's stored Gold: the evidence a switch needs."""
    previous = vars(runtime).get("_service")
    runtime.configure(service)
    register_equivalence()
    try:
        job = EquivalenceJob(
            run_id=str(uuid.uuid4()),
            capability=Capability.DETECTION,
            gold_version=1,
            requested_by="admin1",
            started_at=clock(),
            justification="NB-040 test: the consumer's evidence.",
        )
        engine = app_rw_engine(database.url)
        try:
            result = await evaluate(job, system_sessions(engine), no_candidate, now=clock)
        finally:
            await engine.dispose()
    finally:
        runtime.configure(previous if isinstance(previous, DetectionService) else None)
        unregister(EQUIVALENCE_CONSUMER)
    assert result.consumers == (EQUIVALENCE_CONSUMER,)
    assert result.differing == 0, result.differing_consumers
    assert result.compared > 0
    assert result.status is EquivalenceRunStatus.PASSED


@pytest.fixture(autouse=True)
def silver_on(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("VIBESOAR_SILVER_RECORDS_ENABLED", "true")
    yield
    silver.install(None)


def gold_counts(source: str = MDE) -> dict[str, float]:
    return {
        outcome: GOLD_ITEMS.labels(source, outcome)._value.get()
        for outcome in ("gold", "rejected", "pending", "fallback_unsealed", "fallback_late")
    }


def assert_equal(legacy: Run, gold: Run) -> None:
    assert differences(legacy.tables, gold.tables) == []
    assert legacy.tables == gold.tables
    assert legacy.reports == gold.reports
    assert legacy.lineage == gold.lineage
    assert legacy.gold == gold.gold, "Silver and Gold run alike in both modes"


async def test_the_simulator_story_is_the_same_with_legacy_and_gold(tmp_path: Path) -> None:
    at = start_time()
    found: dict[CapabilitySwitchMode, Run] = {}
    before = gold_counts()
    entra_before = gold_counts(ENTRA)
    for mode in (CapabilitySwitchMode.LEGACY, CapabilitySwitchMode.GOLD):
        with fresh_database() as url:
            async for database in open_database(url):
                folder = tmp_path / mode.value
                folder.mkdir()
                found[mode] = await simulator_story(database, mode, at, folder)
    legacy, gold = found[CapabilitySwitchMode.LEGACY], found[CapabilitySwitchMode.GOLD]
    assert_equal(legacy, gold)

    after = gold_counts()
    read = {k: after[k] - before[k] for k in after}
    assert read["gold"] > 0, "the gold run read its alerts from Gold"
    assert read["rejected"] > 0, "the malformed alert was rejected by its Silver run"
    assert read["fallback_unsealed"] == read["fallback_late"] == 0, read
    entra = {k: v - entra_before[k] for k, v in gold_counts(ENTRA).items()}
    assert entra["gold"] > 0, "the rules read Identity's Entra ID events from Gold"
    assert entra["fallback_unsealed"] == entra["fallback_late"] == 0, entra
    _assert_the_story_is_not_empty(legacy)
    _assert_an_alert_id_sent_again_keeps_its_first_content(legacy)


def _assert_the_story_is_not_empty(legacy: Run) -> None:
    """Incidents created, joined, duplicates, a reject, builtin."""
    tables = legacy.tables
    assert {"SEC-INC-48213", "SEC-INC-48214"} <= {t["id"] for t in tables["tickets"]}
    types = [e["event_type"] for e in tables["outbox"]]
    assert types.count("ticket.created") == 2
    assert types.count("detection.alert_attached") >= 3
    assert tables["decisions"], "KNOTS Simple Detection decided the story's events"
    assert any(r.provider == "builtin" and r.outcomes for r in legacy.reports)
    assert sum(r.rejected for r in legacy.reports) >= 1
    outcomes = {(r["outcome"], r["decider"]) for r in legacy.lineage if r["outcome"]}
    assert {o for o, _ in outcomes} >= {"emitted", "ignored", "rejected", "duplicate"}
    assert {d for _, d in outcomes} == {"builtin:detection"}
    datasets = {str(r["dataset"]) for r in legacy.gold}
    assert {"alerts", "detection_events"} <= datasets


def _assert_an_alert_id_sent_again_keeps_its_first_content(legacy: Run) -> None:
    """Gold keeps the first record of the key, as the poll keeps the first event; the second
    raises nothing (the rules' polls later call an alert they do not read ignored), in both
    modes."""
    [again] = [
        r
        for r in legacy.gold
        if r["dataset"] == "alerts" and "da-gq-second" in str(r["record_key"])
    ]
    record = again["record"]
    assert isinstance(record, dict)
    assert record["title"] == "Suspicious PowerShell command line on LAPTOP-ZH-0412"
    again_seal = [r for r in legacy.lineage if r["transport_id"] == "evt-da-gq-second-again"]
    assert again_seal
    assert "emitted" not in {r["outcome"] for r in again_seal}


async def test_the_seeded_world_is_the_same_with_legacy_and_gold(tmp_path: Path) -> None:
    found: dict[CapabilitySwitchMode, Run] = {}
    for mode in (CapabilitySwitchMode.LEGACY, CapabilitySwitchMode.GOLD):
        with fresh_database() as url:
            async for database in open_database(url):
                folder = tmp_path / mode.value
                folder.mkdir()
                found[mode] = await seeded_story(database, mode, folder)
    legacy, gold = found[CapabilitySwitchMode.LEGACY], found[CapabilitySwitchMode.GOLD]
    assert_equal(legacy, gold)
    tickets = {str(t["id"]) for t in legacy.tables["tickets"]}
    assert SEC_INC_48213.ticket_id in tickets
    assert "SEC-INC-48214" not in tickets, "the seeded alert opened no second incident"
    sealed = [r for r in legacy.lineage if r["transport_id"] and r["outcome"] == "duplicate"]
    assert sealed, "the seeded alert's seal is a duplicate of the seeded incident"


async def test_without_seals_the_gold_read_parses_as_legacy(tmp_path: Path) -> None:
    """A source not read through a Bronze notebook has no Silver: with ``gold`` its alerts
    are parsed as with ``legacy`` (``fallback_unsealed``), never lost."""
    del tmp_path
    at = start_time()
    before = gold_counts()
    with fresh_database() as url:
        async for database in open_database(url):
            await prepare(database, CapabilitySwitchMode.GOLD)
            suite, registry = await registry_of()
            await run_scenario("sec-inc-48213", suite=suite, start=at - timedelta(minutes=25))
            polling = detection(database, registry, Clock(at), {})
            report = await polling.poll_once()
    created = [o for o in report.outcomes if o.action is IngestAction.CREATED]
    assert [o.ticket_id for o in created] == [SEC_INC_48213.ticket_id]
    after = gold_counts()
    assert after["fallback_unsealed"] > before["fallback_unsealed"]
    assert after["gold"] == before["gold"]


async def test_an_alert_without_gold_waits_for_the_next_poll_then_falls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Silver off: the sealed alert has no Gold record. The poll waits, leaves it for the
    next poll (nothing written, not even its Bronze outcome) and, once it is late, parses
    it as with ``legacy`` (``fallback_late``): detection never goes blind (NFR-12)."""
    monkeypatch.setenv("VIBESOAR_SILVER_RECORDS_ENABLED", "false")
    at = start_time()
    late = DetectionSettings(gold_wait_seconds=0.3, gold_fallback_seconds=1)
    before = gold_counts()
    with fresh_database() as url:
        async for database in open_database(url):
            await prepare(database, CapabilitySwitchMode.GOLD)
            suite = build_suite(now=lambda: at)
            async with stack(database, tmp_path, suite) as registry:
                await run_scenario("sec-inc-48213", suite=suite, start=at - timedelta(minutes=25))
                polling = DetectionService(
                    database.sessions,
                    registry,
                    settings=late,
                    now=Clock(at),
                    bronze=BronzeSettings(enabled=True),
                )
                first = await polling.poll_once()
                decided = await rows(
                    database,
                    "SELECT o.outcome FROM bronze_outcomes o JOIN bronze_events e ON "
                    "o.received_at = e.received_at AND o.item_id = e.id "
                    "WHERE e.event_kind = 'alert'",
                )
                await asyncio.sleep(1.1)
                second = await polling.poll_once()
                tickets = await rows(database, "SELECT id FROM tickets ORDER BY id")
    key = f"{MDE}:{DEFENDER_ALERT_ID}"
    assert key not in {o.alert_key for o in first.outcomes}, "left for the next poll"
    assert decided == [], "nothing written for a pending alert, its Bronze outcome included"
    [outcome] = [o for o in second.outcomes if o.alert_key == key]
    assert outcome.action is IngestAction.CREATED
    assert {"id": SEC_INC_48213.ticket_id} in tickets
    after = gold_counts()
    assert after["pending"] > before["pending"]
    assert after["fallback_late"] > before["fallback_late"]


def crowded_event(count: int) -> ConnectorEvent:
    """A rules' event on ``count`` fictional devices (documentation names only)."""
    return ConnectorEvent(
        id="mde-crowded",
        kind="device_event",
        occurred_at=start_time(),
        entity_ids=[f"device:laptop-zh-{n:04d}" for n in range(count)],
        payload={"actionType": "FileCreated"},
    )


def test_legacy_caps_the_rules_context_at_50_entities_but_not_its_own_check() -> None:
    """Legacy: the rules see the first 50 entities of an event (``context_of``), but the
    poll's check of a detection's entities (``alert_of``) reads all of them. Silver keeps
    the first 50 (``silver.events``), so a Gold copy would drop the 55th entity legacy
    keeps: the Gold read takes such an event as fetched (``fallback_entities``)."""
    event = crowded_event(60)
    refs = context_of(MDE, event)["entityRefs"]
    assert isinstance(refs, list)
    assert len(refs) == 50
    named = "device:laptop-zh-0054"
    detection = DetectionRecord(
        rule_id="vs-builtin-0002",
        subject="signal:defender-endpoint:mde-crowded",
        severity=SignalSeverity.HIGH,
        title="Browser credential store read",
        entity_refs=[named],
    )
    legacy = alert_of(detection, MDE, event)
    assert legacy is not None
    assert legacy.entity_ids == [named]
    capped = gold_event(
        SilverEvent(
            source_id=MDE,
            kind=event.kind,
            event_id=event.id,
            occurred_at=event.occurred_at,
            entity_refs=known_entities(event.entity_ids)[:50],
            payload=dict(event.payload),
        )
    )
    from_gold = alert_of(detection, MDE, capped)
    assert from_gold is not None
    assert from_gold.entity_ids == [], "a Gold copy would drop it"


def test_the_gold_read_takes_a_crowded_event_as_fetched() -> None:
    service = DetectionService(
        async_sessionmaker(),
        ConnectorRegistry(),
        settings=SETTINGS,
        bronze=BronzeSettings(enabled=False),
    )
    sealed = SealedRef(received_at=start_time(), item_id=uuid.uuid4(), state=SealState.STORED)
    crowded = GoldItem(MDE, crowded_event(51), sealed)
    fits = GoldItem(MDE, crowded_event(50).model_copy(update={"id": "mde-fits"}), sealed)
    found = GoldFound(
        events={
            fits.ident: SilverEvent(
                source_id=MDE,
                kind="device_event",
                event_id="mde-fits",
                occurred_at=start_time(),
                entity_refs=known_entities(fits.event.entity_ids),
                payload={"actionType": "FileCreated"},
            )
        }
    )
    verdicts = service._verdicts([], [crowded, fits], found)
    assert verdicts[crowded.ident] is GoldVerdict.FALLBACK_ENTITIES
    assert verdicts[fits.ident] is GoldVerdict.GOLD


def shipped_gold(capability: str) -> GoldNotebook:
    path = ROOT / "capabilities" / capability / "gold/gold.ipynb"
    return GoldNotebook.load(f"{capability}/gold", 1, path.read_bytes())


def test_detection_is_a_consumer_of_entra_id_s_silver() -> None:
    """Detection's Gold reads Identity's Entra ID events (its contract's Silver input), so
    the scheduled read of ``entra-id`` counts Detection among its consumers, as the Gold
    runtime asks (``consumers_of`` over its Gold notebooks)."""
    shipped = [shipped_gold(c) for c in ("detection", "identity", "ueba")]
    assert consumers_of(ENTRA, [shipped_gold("detection")]) == {Capability.DETECTION}
    assert Capability.DETECTION in consumers_of(ENTRA, shipped)
    assert Capability.DETECTION in consumers_of(MDE, shipped)


async def test_detection_alone_on_gold_opens_the_entra_id_read() -> None:
    """With every consumer on ``legacy`` the scheduled Entra ID read stays closed (nothing
    on the wire); with Detection alone switched to ``gold`` (Identity and UEBA ``legacy``)
    the gate opens it, so the rules' sign-in risk events reach Detection's Gold. ``prepare``
    switches Detection only."""
    consumers = consumers_of(ENTRA, [shipped_gold(c) for c in ("detection", "identity", "ueba")])
    with fresh_database() as url:
        async for database in open_database(url):
            engine = app_rw_engine(database.url)
            try:
                gate = SwitchGate(system_sessions(engine))
                assert not await gate.open(consumers), "every consumer legacy: closed"
                await prepare(database, CapabilitySwitchMode.GOLD)
                async with database.owner() as session:
                    switched = list(
                        await session.scalars(select(db.CapabilitySwitchRow.capability))
                    )
                assert switched == [Capability.DETECTION]
                assert await gate.open(consumers)
                assert not await gate.open(frozenset({Capability.IDENTITY, Capability.UEBA}))
            finally:
                await engine.dispose()


async def test_the_legacy_side_leaves_a_registered_canary_alert_out_as_the_poll_does(
    sessions: async_sessionmaker[AsyncSession], owner: async_sessionmaker[AsyncSession]
) -> None:
    """A Silver or Gold canary publishes its alert into Defender for Endpoint; the poll and
    the Silver runtime leave it out (NB-037, LR-1), so the equivalence's legacy side must
    too, or every canary run is an alert Gold "misses". A look-alike stays on both."""
    from .test_canary_items import canary_alert, register

    suite = build_suite()
    registry = ConnectorRegistry()
    await suite.register(registry)
    result = await run_scenario("sec-inc-48213", suite=suite)
    assert result.alert is not None
    detection = DetectionService(sessions, registry, settings=DetectionSettings())
    at = result.alert.occurred_at + timedelta(minutes=5)
    await register(owner, "canary-dddd00000040-0")
    canary_alert(suite, at, "canary-dddd00000040-0")
    unregistered_lookalike = "canary-eeee00000040-0"
    canary_alert(suite, at + timedelta(minutes=1), unregistered_lookalike)
    outputs = await detection.legacy_outputs(at + timedelta(minutes=2))
    assert not [k for k in outputs if "canary-dddd00000040" in k]
    assert [k for k in outputs if "canary-eeee00000040" in k]
