"""NB-092: the ``sandbox`` and ``vulnerabilities`` sections on Gold against today's reads, on
the demo world.

One mock world (``apps/mockworld`` over ASGI, a fixed clock, ``SEC-INC-48213`` replayed)
answers both sides through today's ANY.RUN and Tenable connectors (``connect_suite``):

- **legacy:** ``fetch_sandbox`` and ``fetch_vulnerabilities`` asking the products
  (``analysis``, ``asset_vulnerabilities``);
- **gold:** the same connectors' intake reads (what the scheduled reads send), sealed by
  ``bronze-anyrun`` and ``bronze-tenable`` (``knots.testing.BronzeReplay``), run through
  ``silver-anyrun`` and ``silver-tenable`` and each capability's ``gold.ipynb``
  (``knots.testing.Flow``, every record validated against its contract), and the same
  parts reading those records.

Compared: each section as its readers read it (``enrichment.gold.sandbox_outputs`` and
``vulnerability_outputs``: ``None`` fields left out, a device's findings in plugin order).
Gold's section equals today's section: the sandbox report (verdict, score, threat, the
analysed object, techniques, dropped files, network, indicators) and each finding (with its
path and CISA KEV flag) as the contracts carry them since NB-092. The degraded cases (a
product down, its scheduled read failed) and an empty Gold answer change nothing compared
with today. On a scratch database: the parts
read the stored Gold only once the capability is switched to ``gold`` with evidence that
compared them, and never ask the product for a subject Gold answered.

Everything is fictional: documentation addresses, ``.example`` names, synthetic items.
"""

import json
import uuid
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import httpx
import pytest
from knots import SealedItem
from knots.testing import BronzeReplay, Flow
from pydantic import JsonValue
from sqlalchemy import event
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ConnectorRegistry,
    ConnectorRunner,
    DevFileSecretsProvider,
    fetch_context_section,
)
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connectors_mock import ScenarioEngine, build_suite, demo, ensure_dev_secrets
from vibesoar_connectors_mock.remote import PROD_TENANT, connect_suite, world_transport
from vibesoar_connectors_mock.scenario import SEC_INC_48213
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.context import ContextSection
from vibesoar_contracts.enums import Capability, ContextSectionKind, ContextStatus, EntityKind
from vibesoar_contracts.notebooks import (
    CapabilitySwitchMode,
    EquivalenceRunStatus,
    NotebookMeta,
)
from vibesoar_contracts.silver import (
    InventoryObservation,
    SampleVerdictRecord,
    VulnerabilityRecord,
    VulnerabilitySeverity,
    silver_dataset,
)
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_layers.datasets import RecordWrite, RecordWriter
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker.enrichment import gold, sections
from vibesoar_worker.enrichment.subjects import Subjects

Json = dict[str, JsonValue]
Sessions = async_sessionmaker[AsyncSession]
ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
WORLD_URL: Final = "http://mock-world"
NOW: Final = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
SINCE: Final = NOW - timedelta(days=3)
SANDBOX: Final = "anyrun"
SCANNER: Final = "tenable"
HOMES: Final = {SANDBOX: "sandbox", SCANNER: "ticketing"}
BASES: Final = {SANDBOX: "/anyrun/v1", SCANNER: "/tenable"}
UNKNOWN_DEVICE: Final = "device:nb092-not-scanned"
UNKNOWN_FILE: Final = "0" * 64
DEVICES: Final = (demo.LAPTOP, "device:laptop-zh-0388", "device:fs-zh01", UNKNOWN_DEVICE)
FILES: Final = (demo.FILE_ZIP, demo.FILE_EXE, f"file:{UNKNOWN_FILE}")
JUSTIFICATION: Final = "Evidence for switching the enrichment to Gold (CHG-2026-192)"


def _clock() -> datetime:
    return NOW


@dataclass
class Tamper(httpx.AsyncBaseTransport):
    """Keeps each answer's body under the current label; answers 503 for paths that start
    with one of ``down``."""

    inner: httpx.AsyncBaseTransport
    down: set[str] = field(default_factory=set)
    label: str = ""
    bodies: dict[str, list[JsonValue]] = field(default_factory=dict)
    queries: list[str] = field(default_factory=list)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if any(request.url.path.startswith(p) for p in self.down):
            return httpx.Response(503, json={"error": "unavailable"})
        if "/query/" in request.url.path:
            self.queries.append(request.url.path.rsplit("/", 1)[1])
        response = await self.inner.handle_async_request(request)
        raw = await response.aread()
        if self.label:
            self.bodies.setdefault(self.label, []).append(json.loads(raw) if raw else None)
        headers = {k: v for k, v in response.headers.items() if k.lower() != "content-length"}
        return httpx.Response(response.status_code, headers=headers, content=raw)


@dataclass
class DemoWorld:
    registry: ConnectorRegistry
    tamper: Tamper

    def runner(self, source: str) -> ConnectorRunner:
        return self.registry.runner(source)


async def demo_world(tmp_path: Path) -> DemoWorld:
    secrets_file, admin_file = tmp_path / "dev-secrets.json", tmp_path / "admin.json"
    ensure_dev_secrets(secrets_file)
    ensure_world_secrets(secrets_file, admin_file)
    suite = build_suite(now=_clock)
    await ScenarioEngine(suite, now=_clock).replay(SEC_INC_48213)
    sources = build_sources(now=_clock, generate=False, scheduled_outages=False)
    provider = DevFileSecretsProvider(secrets_file)
    app = create_app(
        MockWorldSettings(),
        secrets_provider=provider,
        admin_secrets=DevFileSecretsProvider(admin_file),
        worlds=Worlds(World(PROD_TENANT, suite, sources, "demo", "off")),
        load_planters=False,
    )
    tamper = Tamper(httpx.ASGITransport(app=app))
    registry = ConnectorRegistry()
    for connector in connect_suite(world_transport(WORLD_URL, provider, transport=tamper)).all():
        if connector.connector_id in HOMES:
            await registry.register(connector)
    return DemoWorld(registry, tamper)


def _intake_request(source: str, read: str) -> str:
    meta = BronzeReplay.load(
        CAPABILITIES / HOMES[source] / "bronze" / f"bronze-{source}.ipynb"
    ).meta
    assert meta is not None
    key = "id" if read == "events" else "entityId"
    for name, declared in meta.requests.items():
        mapped = declared.get("record")
        if isinstance(mapped, dict) and key in mapped:
            return name
    raise AssertionError(read)


async def sealed(world: DemoWorld, source: str) -> list[SealedItem]:
    """Today's ``fetch_events`` and ``fetch_inventory`` of ``source``, sealed by its intake
    notebook (the scheduled reads)."""
    runner = world.runner(source)
    world.tamper.bodies.clear()
    world.tamper.label = "events"
    await runner.fetch_events(SINCE)
    world.tamper.label = "inventory"
    await runner.fetch_inventory()
    world.tamper.label = ""
    replay = BronzeReplay.load(CAPABILITIES / HOMES[source] / "bronze" / f"bronze-{source}.ipynb")
    for read in ("events", "inventory"):
        for body in world.tamper.bodies.get(read, []):
            replay.answer(_intake_request(source, read), body)
    return [
        *replay.tick(operation="events", since=SINCE.isoformat()).items,
        *replay.tick(operation="inventory").items,
    ]


@dataclass
class Layers:
    silver: dict[str, list[Json]]
    """Silver records by dataset name, as stored (validated, JSON names)."""
    gold: list[Json]


async def layers(world: DemoWorld, source: str, at: datetime = NOW) -> Layers:
    """The source's sealed reads through its Silver notebook and its capability's Gold."""
    capability = CAPABILITIES / HOMES[source]
    silver = Flow.load(capability / "silver" / f"silver-{source}.ipynb").run(
        inputs={f"bronze.{source}": await sealed(world, source)},
        parameters={"observed_at": at.isoformat()},
    )
    records: dict[str, list[Json]] = {}
    for written in silver.written:
        name = written.dataset.removeprefix("silver.")
        model = silver_dataset(name).record
        stored = model.model_validate(written.record).model_dump(mode="json", by_alias=True)
        records.setdefault(name, []).append(stored)
    if source == SANDBOX:
        inputs = {"silver.sandbox_analyses@anyrun": records.get("sandbox_analyses", [])}
        output = "gold.sandbox.sample_verdicts"
    else:
        inputs = {
            "silver.cmdb_services@servicenow-cmdb": [],
            "silver.vulnerability_findings@tenable": records.get("vulnerability_findings", []),
        }
        output = "gold.ticketing.vulnerabilities"
    found = Flow.load(capability / "gold/gold.ipynb").run(inputs=inputs)
    assert found.refused == []
    return Layers(records, [dict(r) for r in found.records(output)])


def verdicts_of(found: Layers) -> list[SampleVerdictRecord]:
    return [SampleVerdictRecord.model_validate(r) for r in found.gold]


def findings_of(found: Layers) -> list[VulnerabilityRecord]:
    return [VulnerabilityRecord.model_validate(r) for r in found.gold]


def inventory_of(found: Layers) -> list[InventoryObservation]:
    return [InventoryObservation.model_validate(r) for r in found.silver.get("inventory", [])]


async def sandbox_section(
    world: DemoWorld, verdicts: gold.Verdicts | None = None
) -> ContextSection:
    async def fetch(runner: ConnectorRunner) -> sections.Item:
        return await sections.fetch_sandbox(runner, Subjects(FILES), verdicts)

    return await fetch_context_section(
        ContextSectionKind.SANDBOX, world.runner(SANDBOX), fetch, now=_clock
    )


async def vulnerability_section(
    world: DemoWorld, findings: gold.Findings | None = None
) -> ContextSection:
    async def fetch(runner: ConnectorRunner) -> sections.Item:
        return await sections.fetch_vulnerabilities(runner, Subjects(DEVICES), findings)

    return await fetch_context_section(
        ContextSectionKind.VULNERABILITIES, world.runner(SCANNER), fetch, now=_clock
    )


async def today_verdicts(_source: str, _shas: Sequence[str]) -> None:
    return None


async def today_findings(_source: str, _devices: Sequence[str]) -> None:
    return None


def gold_verdicts(records: Sequence[SampleVerdictRecord]) -> gold.Verdicts:
    async def verdicts(source: str, shas: Sequence[str]) -> dict[str, SampleVerdictRecord]:
        wanted = set(shas)
        return {
            gold.sha_of(r.file_id): r
            for r in records
            if r.source_id == source and gold.sha_of(r.file_id) in wanted
        }

    return verdicts


def gold_findings(found: Layers) -> gold.Findings:
    read = gold.newest_read(inventory_of(found))
    records = findings_of(found)

    async def scanner(_source: str, devices: Sequence[str]) -> gold.ScannerGold:
        return gold.scanner_gold(read, records, devices)

    return scanner


def dicts_or_strings(value: JsonValue) -> list[JsonValue]:
    assert isinstance(value, list)
    return value


def dicts(value: JsonValue) -> list[Json]:
    assert isinstance(value, list)
    return [v for v in value if isinstance(v, dict)]


async def test_the_sandbox_section_on_gold_is_todays_for_what_gold_carries(
    tmp_path: Path,
) -> None:
    """The analysed file comes from Gold; the two files Gold knows nothing of are asked as
    today. The report holds every field of today's report, as the sandbox listed it."""
    world = await demo_world(tmp_path)
    today = await sandbox_section(world, today_verdicts)
    found = await layers(world, SANDBOX)
    records = verdicts_of(found)
    assert [r.file_id for r in records] == [demo.FILE_ZIP]
    world.tamper.queries.clear()
    on_gold = await sandbox_section(world, gold_verdicts(records))
    assert (
        (on_gold.status, on_gold.source)
        == (today.status, today.source)
        == (
            ContextStatus.OK,
            SANDBOX,
        )
    )
    assert on_gold.data["verdict"] == today.data["verdict"] == "malicious"
    assert on_gold.data["notAnalysed"] == today.data["notAnalysed"]
    assert set(map(str, dicts_or_strings(on_gold.data["notAnalysed"]))) == {
        demo.EXE_SHA256,
        UNKNOWN_FILE,
    }
    assert world.tamper.queries == ["analysis", "analysis"]
    [report] = dicts(on_gold.data["reports"])
    [legacy] = dicts(today.data["reports"])
    assert (report["fileId"], report["sha256"]) == (legacy["fileId"], legacy["sha256"])
    report_json, legacy_json = report["report"], legacy["report"]
    assert isinstance(report_json, dict)
    assert isinstance(legacy_json, dict)
    assert report_json == {k: v for k, v in legacy_json.items() if v is not None}
    assert {"mainObject", "mitre", "droppedFiles", "network", "iocs"} <= set(report_json)


async def test_the_sandbox_section_on_gold_is_identical(tmp_path: Path) -> None:
    world = await demo_world(tmp_path)
    today = await sandbox_section(world, today_verdicts)
    on_gold = await sandbox_section(world, gold_verdicts(verdicts_of(await layers(world, SANDBOX))))
    assert gold.sandbox_outputs(on_gold.data) == gold.sandbox_outputs(today.data)


async def test_the_vulnerability_section_on_gold_is_todays_for_what_gold_carries(
    tmp_path: Path,
) -> None:
    world = await demo_world(tmp_path)
    today = await vulnerability_section(world, today_findings)
    found = await layers(world, SCANNER)
    assert len(findings_of(found)) == 2
    world.tamper.queries.clear()
    on_gold = await vulnerability_section(world, gold_findings(found))
    assert (
        (on_gold.status, on_gold.source)
        == (today.status, today.source)
        == (
            ContextStatus.OK,
            SCANNER,
        )
    )
    only_the_device_the_scanner_does_not_list = ["asset_vulnerabilities"]
    assert world.tamper.queries == only_the_device_the_scanner_does_not_list
    assert on_gold.data["notFound"] == today.data["notFound"] == [UNKNOWN_DEVICE]
    assert on_gold.data["summary"] == today.data["summary"]
    assert on_gold.data["exploitable"] == today.data["exploitable"] == 1
    assert gold.vulnerability_outputs(on_gold.data) == gold.vulnerability_outputs(today.data)
    laptop = {str(d["deviceId"]): d for d in dicts(on_gold.data["devices"])}[demo.LAPTOP]
    [finding] = dicts(laptop["findings"])
    assert (finding["entityId"], finding["cve"], finding["exploitAvailable"]) == (
        demo.CVE_7ZIP,
        ["CVE-2025-0411"],
        True,
    )
    assert isinstance(finding["assetUuid"], str)
    assert isinstance(finding["path"], str)


async def test_the_vulnerability_section_on_gold_is_identical(tmp_path: Path) -> None:
    world = await demo_world(tmp_path)
    today = await vulnerability_section(world, today_findings)
    on_gold = await vulnerability_section(world, gold_findings(await layers(world, SCANNER)))
    assert gold.vulnerability_outputs(on_gold.data) == gold.vulnerability_outputs(today.data)


async def test_a_finding_the_newest_read_no_longer_lists_is_gone(tmp_path: Path) -> None:
    """Gold never deletes: the scanner's newest read decides which findings are current."""
    world = await demo_world(tmp_path)
    first = await layers(world, SCANNER)
    records = findings_of(first)
    stale = records[0].model_copy(update={"vulnerability_id": "vulnerability:tenable-nb092"})
    read = gold.newest_read(
        [
            *inventory_of(first),
            InventoryObservation(
                source_id=SCANNER,
                entity_id="vulnerability:tenable-nb092",
                kind=EntityKind.VULNERABILITY,
                display_name="NB-092 synthetic finding of an older read",
                observed_at=NOW - timedelta(hours=6),
            ),
        ]
    )
    found = gold.scanner_gold(read, [*records, stale], [stale.device_id])
    assert [r.vulnerability_id for r in found.findings[stale.device_id]] == [
        records[0].vulnerability_id
    ]


async def test_a_product_down_degrades_both_sections_alike(tmp_path: Path) -> None:
    """Gold keeps the products' last state, but for a subject it lacks it asks the product."""
    world = await demo_world(tmp_path)
    sandbox, scanner = await layers(world, SANDBOX), await layers(world, SCANNER)
    world.tamper.down.update(BASES.values())
    pairs = (
        (await sandbox_section(world, today_verdicts), await sandbox_section(world)),
        (await vulnerability_section(world, today_findings), await vulnerability_section(world)),
    )
    pairs_gold = (
        await sandbox_section(world, gold_verdicts(verdicts_of(sandbox))),
        await vulnerability_section(world, gold_findings(scanner)),
    )
    for (today, default), on_gold in zip(pairs, pairs_gold, strict=True):
        assert today.status is ContextStatus.DEGRADED
        assert default.model_dump(mode="json") == today.model_dump(mode="json")
        assert (on_gold.status, on_gold.source, on_gold.data) == (
            today.status,
            today.source,
            today.data,
        )


async def test_a_failed_scheduled_read_degrades_the_part_as_a_failed_answer_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vibesoar_worker.enrichment import gold as module

    world = await demo_world(tmp_path)
    world.tamper.down.update(BASES.values())
    today = (
        await sandbox_section(world, today_verdicts),
        await vulnerability_section(world, today_findings),
    )
    world.tamper.down.clear()

    async def gold_sessions(_capability: Capability, _consumer: str) -> object:
        return object()

    async def degraded(_sessions: object, _source: str, _now: datetime) -> bool:
        return True

    monkeypatch.setattr(module, "_gold_sessions", gold_sessions)
    monkeypatch.setattr(module, "source_degraded", degraded)
    world.tamper.queries.clear()
    found = (await sandbox_section(world), await vulnerability_section(world))
    assert world.tamper.queries == []
    for got, legacy in zip(found, today, strict=True):
        assert (got.status, got.source, got.data) == (legacy.status, legacy.source, {})
        assert got.status is ContextStatus.DEGRADED
        assert got.message is not None
        assert "scheduled read" in got.message


async def test_an_empty_gold_answer_is_todays_answer(tmp_path: Path) -> None:
    world = await demo_world(tmp_path)
    today = (
        await sandbox_section(world, today_verdicts),
        await vulnerability_section(world, today_findings),
    )

    async def no_verdicts(_source: str, _shas: Sequence[str]) -> dict[str, SampleVerdictRecord]:
        return {}

    async def no_findings(_source: str, _devices: Sequence[str]) -> gold.ScannerGold:
        return gold.ScannerGold()

    found = (
        await sandbox_section(world, no_verdicts),
        await vulnerability_section(world, no_findings),
    )
    for got, legacy in zip(found, today, strict=True):
        assert got.status is ContextStatus.OK
        assert got.model_dump(mode="json") == legacy.model_dump(mode="json")


async def test_without_a_gold_runtime_the_parts_ask_nothing_but_the_products(
    tmp_path: Path,
) -> None:
    world = await demo_world(tmp_path)
    today = await vulnerability_section(world, today_findings)
    assert (await vulnerability_section(world)).model_dump(mode="json") == today.model_dump(
        mode="json"
    )
    today_sandbox = await sandbox_section(world, today_verdicts)
    assert (await sandbox_section(world)).model_dump(mode="json") == today_sandbox.model_dump(
        mode="json"
    )


def test_a_verdict_is_a_report_in_the_products_names() -> None:
    record = SampleVerdictRecord(
        source_id=SANDBOX,
        file_id=demo.FILE_ZIP,
        task_id="6a1f3c9e-2b7d-4e8a-9c41-5d0e7f2b8a63",
        verdict=None,
        score=12,
        techniques=["T1566.001"],
        contacted_ids=["ip:203.0.113.47"],
    )
    assert gold.report_item(record) == {
        "taskId": "6a1f3c9e-2b7d-4e8a-9c41-5d0e7f2b8a63",
        "score": 12,
    }


def test_a_finding_is_todays_finding_in_the_products_names() -> None:
    record = VulnerabilityRecord(
        source_id=SCANNER,
        device_id=demo.LAPTOP,
        vulnerability_id=demo.CVE_7ZIP,
        plugin_id=214185,
        name="7-Zip < 24.09 Mark-of-the-Web Bypass (CVE-2025-0411)",
        cves=["CVE-2025-0411"],
        severity=VulnerabilitySeverity.HIGH,
        cvss_v3=7.0,
        exploit_available=True,
    )
    assert gold.finding_item(record, "asset-1") == {
        "entityId": demo.CVE_7ZIP,
        "pluginId": 214185,
        "pluginName": "7-Zip < 24.09 Mark-of-the-Web Bypass (CVE-2025-0411)",
        "cve": ["CVE-2025-0411"],
        "severity": "high",
        "cvssV3BaseScore": 7.0,
        "exploitAvailable": True,
        "assetUuid": "asset-1",
    }
    assert "assetUuid" not in gold.finding_item(record, None)


def test_the_outputs_read_null_and_absent_alike_and_findings_in_plugin_order() -> None:
    first: Json = {"pluginId": 2, "entityId": "vulnerability:b", "vpr": None}
    second: Json = {"pluginId": 1, "entityId": "vulnerability:a"}
    section: Json = {
        "summary": {"high": 2},
        "exploitable": 0,
        "devices": [{"deviceId": demo.LAPTOP, "findings": [first, second]}],
        "notFound": [UNKNOWN_DEVICE],
    }
    assert gold.vulnerability_outputs(section) == {
        "summary": {"summary": {"high": 2}, "exploitable": 0},
        demo.LAPTOP: {"findings": [second, {"pluginId": 2, "entityId": "vulnerability:b"}]},
        UNKNOWN_DEVICE: {"notFound": True},
    }
    assert gold.sandbox_outputs(
        {
            "verdict": None,
            "reports": [{"fileId": demo.FILE_ZIP, "report": {"verdict": None, "score": 1}}],
            "notAnalysed": [UNKNOWN_FILE],
        }
    ) == {
        "verdict": {"verdict": None},
        demo.FILE_ZIP: {"report": {"score": 1}},
        f"file:{UNKNOWN_FILE}": {"notAnalysed": True},
    }


def test_both_consumers_register_for_their_capabilities() -> None:
    """The registry is the process's: the test unregisters both, since other modules' runs
    count their own consumers."""
    from vibesoar_worker.capability_data.equivalence import consumers_of, unregister

    gold.register_consumers()
    try:
        assert gold.SANDBOX_CONSUMER in [c.name for c in consumers_of(Capability.SANDBOX)]
        assert gold.VULNERABILITIES_CONSUMER in [c.name for c in consumers_of(Capability.TICKETING)]
    finally:
        unregister(gold.SANDBOX_CONSUMER)
        unregister(gold.VULNERABILITIES_CONSUMER)


def test_an_equivalence_run_registers_both_consumers_first() -> None:
    from vibesoar_worker.capability_data.equivalence import consumers_of, unregister
    from vibesoar_worker.capability_data.tasks import register_consumers

    register_consumers()
    try:
        assert gold.SANDBOX_CONSUMER in [c.name for c in consumers_of(Capability.SANDBOX)]
        assert gold.VULNERABILITIES_CONSUMER in [c.name for c in consumers_of(Capability.TICKETING)]
    finally:
        for name in (gold.SANDBOX_CONSUMER, gold.VULNERABILITIES_CONSUMER, "inventory-sync"):
            unregister(name)


@pytest.fixture
async def system(database_url: str) -> AsyncIterator[Sessions]:
    """System scope as ``app_rw``: the worker's sessions."""
    engine = async_engine(database_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _set_role(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    yield system_sessions(engine)
    await engine.dispose()


def _writer(notebook: str) -> RecordWriter:
    capability, stem = notebook.split("/")
    data = json.loads((CAPABILITIES / capability / file_of(stem)).read_text())
    return RecordWriter.for_notebook(
        notebook, 1, NotebookMeta.model_validate(data["metadata"]["knots"])
    )


async def store(system: Sessions, notebook: str, dataset: str, records: Sequence[Json]) -> None:
    """``records`` of ``dataset`` as the Silver or Gold runtime commits them."""
    writer = _writer(notebook)
    prepared, refused = writer.prepare_all(
        RecordWrite(dataset, r, observed_at=NOW) for r in records
    )
    assert refused == []
    async with system() as session, session.begin():
        await writer.write(session, prepared, latest_wins=dataset.startswith("gold."))


async def scheduled_read(system: Sessions, source: str, every: int) -> None:
    from vibesoar_worker.capability_data import runtime
    from vibesoar_worker.capability_data.catalog import SilverSchedule

    schedule = SilverSchedule(f"{HOMES[source]}/silver-{source}", 1, source, every)
    started = datetime.now(UTC)
    await runtime.record_read(system, schedule, started, None, started)


async def switch(
    sessions: Sessions, capability: Capability, mode: CapabilitySwitchMode, consumers: list[str]
) -> None:
    """A switch (with a passing run that compared ``consumers`` when it is ``gold``)."""
    run: uuid.UUID | None = None
    if mode is CapabilitySwitchMode.GOLD:
        run = uuid.uuid4()
        async with sessions() as session, session.begin():
            session.add(
                db.GoldEquivalenceRunRow(
                    id=run,
                    capability=capability,
                    gold_version=1,
                    requested_by="admin1",
                    justification=JUSTIFICATION,
                    started_at=datetime.now(UTC) - timedelta(seconds=5),
                    ended_at=datetime.now(UTC) - timedelta(seconds=1),
                    status=EquivalenceRunStatus.PASSED,
                    consumers=consumers,
                    compared=1,
                )
            )
    async with sessions() as session, session.begin():
        session.add(
            db.CapabilitySwitchRow(
                capability=capability,
                mode=mode,
                gold_version=None if run is None else 1,
                equivalence_run_id=run,
                justification=JUSTIFICATION,
                switched_by="admin2",
            )
        )


async def roll_back(sessions: Sessions, capability: Capability) -> None:
    await switch(sessions, capability, CapabilitySwitchMode.LEGACY, [])


@pytest.fixture
async def stored(
    tmp_path: Path, system: Sessions, sessions: Sessions, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[tuple[DemoWorld, Layers, Layers]]:
    """The demo world's Silver and Gold of both sources in the stores, their scheduled reads
    current, this process running a Gold runtime; both capabilities ``legacy`` after."""
    from vibesoar_worker.capability_data import runtime

    world = await demo_world(tmp_path)
    sandbox, scanner = await layers(world, SANDBOX), await layers(world, SCANNER)
    await store(system, "sandbox/gold", "gold.sandbox.sample_verdicts", sandbox.gold)
    await store(system, "ticketing/gold", "gold.ticketing.vulnerabilities", scanner.gold)
    await store(system, "ticketing/silver-tenable", "silver.inventory", scanner.silver["inventory"])
    await scheduled_read(system, SANDBOX, 300)
    await scheduled_read(system, SCANNER, 21600)
    monkeypatch.setattr(runtime, "consumer_sessions", lambda: system)
    yield world, sandbox, scanner
    for capability in (Capability.SANDBOX, Capability.TICKETING):
        await switch(sessions, capability, CapabilitySwitchMode.LEGACY, [])


async def test_the_sandbox_part_reads_the_stored_gold_once_switched_with_its_evidence(
    stored: tuple[DemoWorld, Layers, Layers], sessions: Sessions
) -> None:
    world, sandbox, _ = stored
    today = await sandbox_section(world, today_verdicts)
    evidence_without_this_consumer = ["another-consumer"]
    await switch(
        sessions, Capability.SANDBOX, CapabilitySwitchMode.GOLD, evidence_without_this_consumer
    )
    world.tamper.queries.clear()
    assert (await sandbox_section(world)).model_dump(mode="json") == today.model_dump(mode="json")
    assert world.tamper.queries == ["analysis"] * len(FILES)
    evidence_with_this_consumer = [gold.SANDBOX_CONSUMER]
    await switch(
        sessions, Capability.SANDBOX, CapabilitySwitchMode.GOLD, evidence_with_this_consumer
    )
    world.tamper.queries.clear()
    found = await sandbox_section(world)
    assert world.tamper.queries == ["analysis"] * (len(FILES) - 1)
    expected = await sandbox_section(world, gold_verdicts(verdicts_of(sandbox)))
    assert found.model_dump(mode="json") == expected.model_dump(mode="json")
    [report] = dicts(found.data["reports"])
    assert report["fileId"] == demo.FILE_ZIP
    await roll_back(sessions, Capability.SANDBOX)
    world.tamper.queries.clear()
    assert (await sandbox_section(world)).model_dump(mode="json") == today.model_dump(mode="json")
    assert world.tamper.queries == ["analysis"] * len(FILES)


async def test_the_vulnerability_part_reads_the_stored_gold_once_switched_with_its_evidence(
    stored: tuple[DemoWorld, Layers, Layers], sessions: Sessions
) -> None:
    world, _, scanner = stored
    today = await vulnerability_section(world, today_findings)
    await switch(sessions, Capability.TICKETING, CapabilitySwitchMode.GOLD, ["inventory-sync"])
    world.tamper.queries.clear()
    assert (await vulnerability_section(world)).model_dump(mode="json") == today.model_dump(
        mode="json"
    )
    assert world.tamper.queries == ["asset_vulnerabilities"] * len(DEVICES)
    await switch(
        sessions,
        Capability.TICKETING,
        CapabilitySwitchMode.GOLD,
        ["inventory-sync", gold.VULNERABILITIES_CONSUMER],
    )
    world.tamper.queries.clear()
    found = await vulnerability_section(world)
    the_device_tenable_does_not_list = ["asset_vulnerabilities"]
    assert world.tamper.queries == the_device_tenable_does_not_list
    expected = await vulnerability_section(world, gold_findings(scanner))
    assert found.model_dump(mode="json") == expected.model_dump(mode="json")
    assert gold.vulnerability_outputs(found.data) == gold.vulnerability_outputs(today.data)
    await switch(sessions, Capability.TICKETING, CapabilitySwitchMode.LEGACY, [])
    world.tamper.queries.clear()
    assert (await vulnerability_section(world)).model_dump(mode="json") == today.model_dump(
        mode="json"
    )


async def test_a_part_reads_only_its_subjects_records(
    stored: tuple[DemoWorld, Layers, Layers], sessions: Sessions
) -> None:
    """A device's findings by key: another device's finding never reaches the part, and a
    file's verdict is read for that file only."""
    await switch(
        sessions, Capability.TICKETING, CapabilitySwitchMode.GOLD, [gold.VULNERABILITIES_CONSUMER]
    )
    await switch(sessions, Capability.SANDBOX, CapabilitySwitchMode.GOLD, [gold.SANDBOX_CONSUMER])
    found = await gold.stored_findings(SCANNER, ["device:fs-zh01"])
    assert found is not None
    assert list(found.assets) == ["device:fs-zh01"]
    assert [r.device_id for r in found.findings["device:fs-zh01"]] == ["device:fs-zh01"]
    assert await gold.stored_verdicts(SANDBOX, [demo.EXE_SHA256]) == {}


async def test_a_store_that_cannot_be_read_degrades_the_part(
    stored: tuple[DemoWorld, Layers, Layers],
    sessions: Sessions,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sqlalchemy.exc import OperationalError

    world, _, _ = stored
    await switch(
        sessions, Capability.TICKETING, CapabilitySwitchMode.GOLD, [gold.VULNERABILITIES_CONSUMER]
    )

    async def broken(*_args: object, **_kwargs: object) -> list[InventoryObservation]:
        raise OperationalError("SELECT", {}, Exception("down"))

    monkeypatch.setattr(gold, "read_inventory", broken)
    found = await vulnerability_section(world)
    assert (found.status, found.source, found.data) == (ContextStatus.DEGRADED, SCANNER, {})
    assert found.message is not None
    assert "Gold unavailable" in found.message


async def test_an_unreadable_switch_is_todays_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy.exc import OperationalError

    from vibesoar_worker.capability_data import runtime

    world = await demo_world(tmp_path)
    today = await vulnerability_section(world, today_findings)

    async def broken(*_args: object) -> bool:
        raise OperationalError("SELECT", {}, Exception("down"))

    monkeypatch.setattr(runtime, "consumer_sessions", object)
    monkeypatch.setattr(gold, "evidenced", broken)
    assert (await vulnerability_section(world)).model_dump(mode="json") == today.model_dump(
        mode="json"
    )


async def test_the_equivalence_consumers_compare_equal_on_the_demo_world(
    stored: tuple[DemoWorld, Layers, Layers], system: Sessions
) -> None:
    """Both consumers on PROD data, legacy against the stored Gold, as an equivalence run
    computes them: every output compared, none differs."""
    from vibesoar_worker.capability_data.equivalence import (
        EquivalenceContext,
        StoredGold,
        compare,
    )
    from vibesoar_worker.enrichment import EnrichmentService, runtime

    world, _, _ = stored
    runtime.configure(EnrichmentService(system, world.registry))
    try:
        for capability, legacy, on_gold, name in (
            (
                Capability.SANDBOX,
                gold.legacy_sandbox,
                gold.gold_sandbox,
                gold.SANDBOX_CONSUMER,
            ),
            (
                Capability.TICKETING,
                gold.legacy_vulnerabilities,
                gold.gold_vulnerabilities,
                gold.VULNERABILITIES_CONSUMER,
            ),
        ):
            context = EquivalenceContext(
                capability, system, StoredGold(capability, system), datetime.now(UTC)
            )
            left, right = await legacy(context), await on_gold(context)
            assert len(left) > 1
            result = compare(name, left, right)
            assert (result.compared, result.differing) == (len(left), 0)
            assert left == right
    finally:
        runtime.configure(None)
