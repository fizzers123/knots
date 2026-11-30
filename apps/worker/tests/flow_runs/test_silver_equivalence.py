"""NB-030 (ADR 0021 section 9 step 2): the 8 normalise flows and the CMDB enrich flow moved
into their capabilities, as ``capabilities/detection/silver-<source>.ipynb`` and
``capabilities/ticketing/enrich-service-context.ipynb`` (ND13, ND14), with their tests and
scenarios; the automation rules' scenarios moved to ``capabilities/orchestration/
automations/``. Nothing KNOTS sends or stores changes:

1. **Byte for byte:** every cell of a moved notebook is its flow's cell, and the file is its
   flow's file with only ``metadata.knots`` replaced by the kind's declaration
   (``NotebookMeta``); the tests move with only the notebook's path changed, the scenarios
   unchanged.
2. **Per item** (``test_equivalence.py`` check 1, over the moved notebooks): each Silver
   notebook gives the outcome of the KN-013 Python normaliser on simulated items of its
   source, malformed ones included.
3. **Native records** (``test_equivalence.py`` check 3): ``silver-defender-xdr`` gives the
   same signals from the alerts as Graph lists them as from the annotated events.
4. **The real life cycle and the shadow**, on this module's scratch database: today's flows
   of ``flows/`` in PROD; the content repository commits the moved notebooks; the API's
   notebook sync registers each as **the next version of its flow** (the ``flows`` row
   moves, one flow per source stays); the worker's notebook jobs test it at 100 %, the API
   deploys it to TEST, the worker runs its TEST pipeline and its scenarios; a second admin
   starts a shadow run against the PROD flow, fed by PROD's own batches (the intake's
   ``FlowNormaliser``, the enrichment's ``FlowServiceLinker``): **100 % same**, then the
   four-eyes promotion with the reviewed shadow run.
5. **End to end** (``test_equivalence.py`` check 2): with the moved notebooks in PROD, the
   intake stores the same signals and the same dashboard numbers (``signal_stats()``) as
   the built-in normalisers; with the moved enrich notebook in PROD a work item links the
   same services.

``test_equivalence.py`` itself stays as it is: it proves the same of ``flows/``.
"""

import asyncio
import copy
import json
import uuid
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest
from knots.testing import Flow
from pydantic import JsonValue
from sqlalchemy import select, text

from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_api.flows import service as flow_api
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.notebooks import lifecycle
from vibesoar_api.notebooks import sync as notebook_sync
from vibesoar_api.notebooks.settings import NotebookSettings
from vibesoar_connector_sdk import ConnectorEvent, ConnectorRegistry
from vibesoar_connector_sdk.broker.mapping import map_event
from vibesoar_connector_sdk.content import read_directory
from vibesoar_connector_sdk.content.capability import read_capability_directory
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.config import RestorePrevious
from vibesoar_contracts.content_tests import ScenarioRunStatus, ShadowRunCreate, ShadowRunStatus
from vibesoar_contracts.enums import Capability, Classification, EntityKind, Role
from vibesoar_contracts.flows import FlowRunStatus, FlowStage, FlowVersionStatus, RunEnvironment
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_contracts.notebooks import (
    DatasetInput,
    NotebookDeploy,
    NotebookKind,
    NotebookMeta,
    NotebookPromote,
)
from vibesoar_db import models as db
from vibesoar_mockworld.native import graph_alerts
from vibesoar_worker.enrichment.pipeline import EnrichmentService
from vibesoar_worker.enrichment.subjects import Subjects
from vibesoar_worker.flows.enrichment import CMDB_SOURCE, FlowServiceLinker
from vibesoar_worker.flows.normaliser import SyncRuntime, directory_parameters, install
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.shadow import TAP
from vibesoar_worker.notebooks import jobs
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.intake import IntakeSettings, SignalIntake
from vibesoar_worker.signals.normalisers import Outcome, Status
from vibesoar_worker.signals.runtime import FLOORS

from .conftest import FLOWS, ROOT, Repo, Sessions, _server_url, app_rw_sessions, register
from .test_equivalence import (
    HOURS,
    SOURCES,
    START,
    XDR_V2,
    batch_of,
    comparable,
    dashboard,
    fresh_database,
    ingest_all,
)

CAPABILITIES: Final = ROOT / "capabilities"
CMDB_FLOW: Final = "cmdb-service-context"
MOVED: Final[dict[str, tuple[Capability, str]]] = {
    **{source: (Capability.DETECTION, f"silver-{source}") for source in SOURCES},
    CMDB_FLOW: (Capability.TICKETING, "enrich-service-context"),
}
"""Each moved flow of ``flows/`` and the notebook that continues it (ND13, ND14)."""
OLD_PATH: Final = 'Path(__file__).with_name("flow.ipynb")'
FICTIONAL: Final[dict[str, tuple[tuple[str, str], ...]]] = {
    "fortianalyzer": (("10.20.30.40", "192.0.2.40"),),
}
"""The one change of a moved test besides its path: ``capabilities/`` holds documentation
addresses only (``test_notebook_equivalence.py``, the bank's fictional data rule), so the
FortiAnalyzer test's private source address became one of TEST-NET-1. The notebook treats
every address alike (``ip_ref``)."""
SHADOW_BATCHES: Final = 3
"""Reviewed batches a flow kind's promotion needs (the flows' ``shadowBatches``, L8)."""
JUSTIFICATION: Final = "NB-030: the normalise flows become Silver notebooks, bank change CHG-60030."
TICKET: Final = "SEC-INC-0001"
HOSTS: Final = ("device:srv-pay-01", "device:srv-pay-t01", "device:laptop-zh-0412")


def admin(login: str) -> Principal:
    return Principal(
        user_id=login,
        display_name=login,
        roles=frozenset({Role.PLATFORM_ADMIN}),
        max_classification=Classification.CONFIDENTIAL,
    )


ADMIN1, ADMIN2 = admin("admin1"), admin("admin2")


def now() -> datetime:
    return datetime.now(UTC)


def notebook_id(flow_id: str) -> str:
    capability, stem = MOVED[flow_id]
    return f"{capability.value}/{stem}"


def folder_of(flow_id: str) -> Path:
    return CAPABILITIES / MOVED[flow_id][0].value


def notebook_file(flow_id: str) -> Path:
    return folder_of(flow_id) / file_of(MOVED[flow_id][1])


def notebook_test(flow_id: str) -> Path:
    return folder_of(flow_id) / "tests" / f"test_{MOVED[flow_id][1].replace('-', '_')}.py"


def scenario_folder(flow_id: str) -> Path:
    return folder_of(flow_id) / "scenarios" / MOVED[flow_id][1]


def files_below(folder: Path) -> dict[str, bytes]:
    return {
        p.relative_to(folder).as_posix(): p.read_bytes()
        for p in sorted(folder.rglob("*"))
        if p.is_file()
    }


def written(document: object) -> bytes:
    """A notebook as the flows and the moved notebooks are written (nbformat's layout)."""
    return (json.dumps(document, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def code_cells(document: dict[str, JsonValue]) -> list[JsonValue]:
    cells = document["cells"]
    assert isinstance(cells, list)
    return [c["source"] for c in cells if isinstance(c, dict) and c["cell_type"] == "code"]


def code_bytes(source: JsonValue) -> bytes:
    text_ = "".join(str(s) for s in source) if isinstance(source, list) else str(source)
    return text_.encode("utf-8")


@pytest.mark.parametrize("flow_id", sorted(MOVED))
def test_every_code_cell_is_its_flows_cell_byte_for_byte(flow_id: str) -> None:
    """The cells stay whole (markdown, ids, tags and outputs too); only ``metadata.knots``
    changes, so the flow's file with the moved declaration is the file."""
    source_bytes = (FLOWS / flow_id / "flow.ipynb").read_bytes()
    moved_bytes = notebook_file(flow_id).read_bytes()
    source, moved = json.loads(source_bytes), json.loads(moved_bytes)
    assert len(code_cells(source)) >= 3
    assert code_cells(moved) == code_cells(source)
    assert [code_bytes(c) for c in code_cells(moved)] == [code_bytes(c) for c in code_cells(source)]
    assert moved["cells"] == source["cells"]
    assert written(source) == source_bytes
    expected = copy.deepcopy(source)
    expected["metadata"]["knots"] = moved["metadata"]["knots"]
    assert written(expected) == moved_bytes
    assert moved["metadata"]["knots"] != source["metadata"]["knots"]
    assert {k: v for k, v in moved.items() if k != "metadata"} == {
        k: v for k, v in source.items() if k != "metadata"
    }


def expected_meta(flow_id: str) -> NotebookMeta:
    """The kind's declaration; the portal is KNOTS itself, so it reads no Bronze (LAYERS L4,
    ND14)."""
    if flow_id == CMDB_FLOW:
        return NotebookMeta.model_validate(
            {
                "kind": "enrich",
                "capability": "ticketing",
                "source": CMDB_SOURCE,
                "maxClassification": "confidential",
            }
        )
    inputs = [] if flow_id == "portal" else [DatasetInput(dataset=f"bronze.{flow_id}")]
    return NotebookMeta(
        kind=NotebookKind.SILVER,
        capability=Capability.DETECTION,
        source=flow_id,
        inputs=inputs,
        outputs=["silver.signals"],
    )


@pytest.mark.parametrize("flow_id", sorted(MOVED))
def test_metadata_knots_is_the_kinds_declaration(flow_id: str) -> None:
    """The declaration compiles in its capability and passes the SDK's lint, with the
    file name's prefix."""
    raw = json.loads(notebook_file(flow_id).read_bytes())["metadata"]["knots"]
    assert NotebookMeta.model_validate(raw) == expected_meta(flow_id)
    compiled = read_capability_directory(folder_of(flow_id)).compile()
    assert MOVED[flow_id][1] in compiled.notebooks
    assert not [r for r in compiled.refused if r.file == f"capabilities/{notebook_id(flow_id)}"]
    Flow.load(notebook_file(flow_id))


@pytest.mark.parametrize("flow_id", sorted(MOVED))
def test_the_test_and_the_scenarios_move_with_their_content(flow_id: str) -> None:
    source = (FLOWS / flow_id / "test_flow.py").read_text(encoding="utf-8")
    stem = MOVED[flow_id][1]
    assert source.count(OLD_PATH) == 1
    expected = source.replace(OLD_PATH, f'Path(__file__).resolve().parents[1] / "{stem}.ipynb"')
    for before, after in FICTIONAL.get(flow_id, ()):
        assert before in expected
        expected = expected.replace(before, after)
    assert notebook_test(flow_id).read_text(encoding="utf-8") == expected
    scenarios = files_below(FLOWS / flow_id / "scenarios")
    assert len([p for p in scenarios if p.endswith(".yaml")]) >= 2
    assert files_below(scenario_folder(flow_id)) == scenarios


def test_the_automation_rules_scenarios_move_unchanged() -> None:
    rules = sorted(p.name for p in (FLOWS / "automations").iterdir() if p.is_dir())
    moved = CAPABILITIES / "orchestration" / "automations"
    assert sorted(p.name for p in moved.iterdir()) == rules
    for rule in rules:
        source = files_below(FLOWS / "automations" / rule / "scenarios")
        assert source
        assert files_below(moved / rule / "scenarios") == source, rule


def notebook_outcomes(flow_id: str, events: list[ConnectorEvent]) -> list[Outcome]:
    flow = Flow.load(notebook_file(flow_id))
    items = [e.model_dump(mode="json", by_alias=True) for e in events]
    result = flow.run(items, parameters=directory_parameters())
    found: dict[str, Outcome] = {}
    for emitted in result.emitted:
        assert emitted.item is not None
        found[emitted.item] = Outcome(emitted.item, Status.EMITTED, record=emitted.record)
    for skipped in result.skipped:
        status = Status.IGNORED if skipped.reason is None else Status.REJECTED
        found[skipped.item] = Outcome(skipped.item, status, reason=skipped.reason)
    return [found[e.id] for e in events]


@pytest.mark.parametrize("source_id", SOURCES)
def test_each_moved_notebook_gives_the_outcomes_of_the_builtin_normaliser(source_id: str) -> None:
    normalisers.reset()
    builtin = normalisers.normaliser_for(source_id)
    assert builtin is not None
    events = batch_of(source_id)
    assert len(events) >= 5
    expected = [comparable(o) for o in builtin.normalise(events)]
    assert [comparable(o) for o in notebook_outcomes(source_id, events)] == expected
    statuses = {status for status, _, _ in expected}
    assert Status.EMITTED.value in statuses


def test_the_moved_defender_xdr_notebook_gives_the_same_signals_from_native_records() -> None:
    normalisers.reset()
    builtin = normalisers.normaliser_for("defender-xdr")
    assert builtin is not None
    events = batch_of("defender-xdr")
    plan = read_directory(XDR_V2).compile().compiled.source
    assert plan is not None
    assert plan.events is not None
    native = [map_event(plan.events.record, alert.record) for alert in graph_alerts(events)]
    assert len(native) >= 5
    assert all(e.entity_ids == [] and e.kind == "alert" for e in native)
    by_alert = notebook_outcomes("defender-xdr", native)
    assert [comparable(o) for o in by_alert] == [comparable(o) for o in builtin.normalise(native)]
    before = {e.id: o for e, o in zip(events, builtin.normalise(events), strict=True)}
    mine = {e.id: o for e, o in zip(native, by_alert, strict=True)}
    first: dict[str, ConnectorEvent] = {}
    for event in events:
        if isinstance(event.payload.get("id"), str) and isinstance(
            event.payload.get("createdDateTime"), str
        ):
            first.setdefault(str(event.payload["id"]), event)
    assert len(first) >= 5
    for alert_id, event in first.items():
        assert comparable(mine[alert_id]) == comparable(before[event.id]), alert_id
    assert [o for o in mine.values() if o.status is Status.EMITTED]


@dataclass
class World:
    owner: Sessions
    sessions: Sessions
    repo: Repo
    settings: FlowApiSettings
    content: ConnectorContentSettings
    ctx: jobs.JobContext


@pytest.fixture
def world(owner: Sessions, sessions: Sessions, repo: Repo) -> World:
    return World(
        owner=owner,
        sessions=sessions,
        repo=repo,
        settings=FlowApiSettings(repository=repo.path, shadow_batches=SHADOW_BATCHES),
        content=ConnectorContentSettings(),
        ctx=jobs.JobContext(
            sessions,
            repo.repository(),
            SandboxSettings(),
            scenario_server=_server_url(),
            flow_child=False,
        ),
    )


def stage_of(flow_id: str) -> FlowStage:
    return FlowStage.ENRICH if flow_id == CMDB_FLOW else FlowStage.NORMALISE


def source_of(flow_id: str) -> str:
    return CMDB_SOURCE if flow_id == CMDB_FLOW else flow_id


def write_moved(repo: Repo, flow_ids: Sequence[str]) -> None:
    """The moved notebooks as the content repository receives them: each folder's
    ``capability.yaml``, the notebook, its test and its scenarios."""
    for flow_id in flow_ids:
        folder = folder_of(flow_id)
        files = {
            "capability.yaml": (folder / "capability.yaml").read_bytes(),
            file_of(MOVED[flow_id][1]): notebook_file(flow_id).read_bytes(),
            notebook_test(flow_id).relative_to(folder).as_posix(): notebook_test(
                flow_id
            ).read_bytes(),
        }
        for relative, data in files_below(scenario_folder(flow_id)).items():
            files[f"scenarios/{MOVED[flow_id][1]}/{relative}"] = data
        for relative, data in files.items():
            target = repo.path / "capabilities" / folder.name / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)


async def version_row(owner: Sessions, flow_id: str, number: int) -> db.FlowVersion:
    async with owner() as session:
        row = await session.get(db.FlowVersion, (flow_id, number), populate_existing=True)
        assert row is not None
        return row


async def today_and_moved(world: World, flow_ids: Sequence[str]) -> None:
    """Today's flows in PROD (version 1, from ``flows/``), then the moved notebooks
    committed and synced by the API: each the next version (2) of its flow, one flow per
    source and slot (LR-3)."""
    for flow_id in flow_ids:
        world.repo.copy_flow(flow_id)
    today = world.repo.commit("Today's flows")
    for flow_id in flow_ids:
        await register(
            world.owner,
            world.repo,
            flow_id,
            today,
            stage=stage_of(flow_id),
            source_id=source_of(flow_id),
        )
    write_moved(world.repo, flow_ids)
    world.repo.commit("NB-030: the flows move into their capabilities")
    async with world.sessions() as session, session.begin():
        synced = await notebook_sync.sync(
            session, ADMIN1, world.repo.repository(), world.settings, world.content, now()
        )
    assert synced.refused == []
    assert sorted((r.notebook_id, r.version) for r in synced.registered) == sorted(
        (notebook_id(f), 2) for f in flow_ids
    )
    async with world.owner() as session:
        flows = {f.id: f for f in await session.scalars(select(db.Flow))}
    assert sorted(flows) == sorted(flow_ids)
    for flow_id in flow_ids:
        capability, stem = MOVED[flow_id]
        flow = flows[flow_id]
        assert (flow.capability_id, flow.notebook_stem, flow.notebook_kind) == (
            capability,
            stem,
            expected_meta(flow_id).kind,
        )
        assert (flow.repository_path, flow.moved_from_path) == (
            f"capabilities/{capability.value}/{file_of(stem)}",
            f"flows/{flow_id}/",
        )
        moved = await version_row(world.owner, flow_id, 2)
        assert moved.status is FlowVersionStatus.DRAFT
        assert (moved.notebook_sha256, moved.test_sha256) == (
            sha(notebook_file(flow_id)),
            sha(notebook_test(flow_id)),
        )
        history = await version_row(world.owner, flow_id, 1)
        assert history.status is FlowVersionStatus.IN_PROD


def sha(path: Path) -> str:
    import hashlib

    return hashlib.sha256(path.read_bytes()).hexdigest()


async def to_test(world: World, flow_id: str) -> db.FlowVersion:
    """The worker's test job, the API's deploy (admin1, the author), the worker's TEST
    pipeline and the version's scenarios."""
    capability, stem = MOVED[flow_id]
    report = await jobs.unit_test_flow_version(world.ctx, notebook_id(flow_id), 2)
    assert report is not None
    assert report.sufficient, (flow_id, report.summary)
    row = await version_row(world.owner, flow_id, 2)
    assert row.status is FlowVersionStatus.TESTED, flow_id
    async with world.sessions() as session, session.begin():
        await lifecycle.deploy(
            session,
            ADMIN1,
            world.settings,
            world.content,
            capability,
            stem,
            2,
            NotebookDeploy(
                commit_sha=row.commit_sha,
                notebook_sha256=row.notebook_sha256,
                justification=JUSTIFICATION,
            ),
            world.repo.repository(),
            now(),
        )
    status = await jobs.run_flow_test_pipeline(world.ctx, notebook_id(flow_id), 2)
    assert status is FlowRunStatus.SUCCEEDED, flow_id
    async with world.owner() as session:
        runs = list(
            await session.scalars(
                select(db.ScenarioRun.id).where(
                    db.ScenarioRun.flow_id == flow_id,
                    db.ScenarioRun.version == 2,
                    db.ScenarioRun.status == ScenarioRunStatus.RUNNING,
                )
            )
        )
    assert len(runs) >= 2
    statuses = await jobs.execute_scenario_runs(world.ctx, notebook_id(flow_id), runs)
    assert statuses == [ScenarioRunStatus.PASSED] * len(runs), flow_id
    return await version_row(world.owner, flow_id, 2)


async def start_shadow(world: World, flow_id: str) -> uuid.UUID:
    row = await version_row(world.owner, flow_id, 2)
    async with world.sessions() as session, session.begin():
        shadow = await flow_api.start_shadow_run(
            session,
            ADMIN2,
            flow_id,
            2,
            ShadowRunCreate(commit_sha=row.commit_sha, batches=SHADOW_BATCHES),
            now(),
        )
    return uuid.UUID(shadow.id)


async def all_same(world: World, shadow_id: uuid.UUID, *, missing: int = 0) -> None:
    """A completed shadow run whose every record is ``same`` (published coarse, LR-2).
    ``missing``: what only PROD can emit because a candidate gets no lookups (LR-2)."""
    async with world.owner() as session:
        run = await session.get(db.ShadowRun, shadow_id, populate_existing=True)
    assert run is not None
    assert (run.status, run.batches, run.error_summary) == (
        ShadowRunStatus.COMPLETED,
        SHADOW_BATCHES,
        None,
    ), run.flow_id
    assert run.same > 0, run.flow_id
    assert (run.changed, run.new, run.missing, run.changed_fields) == (
        0,
        0,
        missing,
        [],
    ), run.flow_id


async def promote(
    world: World, flow_id: str, shadow_id: uuid.UUID, *, missing_confirmed: bool = False
) -> None:
    """The four-eyes promotion (admin2: neither the author nor the deployer)."""
    capability, stem = MOVED[flow_id]
    row = await version_row(world.owner, flow_id, 2)
    async with world.sessions() as session, session.begin():
        await lifecycle.promote(
            session,
            ADMIN2,
            world.settings,
            world.content,
            NotebookSettings(),
            capability,
            stem,
            2,
            NotebookPromote(
                commit_sha=row.commit_sha,
                notebook_sha256=row.notebook_sha256,
                test_sha256=row.test_sha256,
                reviewed_shadow_run_ids=[str(shadow_id)],
                missing_confirmed=missing_confirmed,
                justification=JUSTIFICATION,
                restore_previous=RestorePrevious.ALLOWED,
                note="Diff, tests, scenarios and the 100 % same shadow reviewed.",
            ),
            world.repo.repository(),
            now(),
        )
    assert (await version_row(world.owner, flow_id, 2)).status is FlowVersionStatus.IN_PROD
    assert (await version_row(world.owner, flow_id, 1)).status is FlowVersionStatus.RETIRED


def thirds(events: list[ConnectorEvent]) -> Iterator[list[ConnectorEvent]]:
    size = -(-len(events) // SHADOW_BATCHES)
    for start in range(0, len(events), size):
        yield events[start : start + size]


async def shadowed_ingest(
    runtime: SyncRuntime, sessions: Sessions, flow_ids: Sequence[str]
) -> None:
    """PROD (today's flows) normalises every source's batches in three parts; each PROD
    run hands its batch to the candidate's shadow run (the tap of ``FlowRunner.run``)."""
    intake = SignalIntake(
        sessions,
        {},
        settings=IntakeSettings(max_age_days=3650),
        floors=FLOORS,
        now=lambda: START + timedelta(hours=HOURS),
    )

    async def drained(_runner: FlowRunner) -> None:
        await TAP.drain()

    TAP.refreshed_at = None
    for flow_id in flow_ids:
        for part in thirds(batch_of(flow_id)):
            await intake.ingest(
                flow_id, part, received_at=lambda e: e.occurred_at + timedelta(seconds=1)
            )
            await asyncio.to_thread(runtime.call, drained, 300.0)


def flow_runtime(database_url: str, repo: Repo) -> SyncRuntime:
    """The intake's flow normalisers, as the worker installs them, on today's repository."""
    runtime = SyncRuntime(
        lambda: FlowRunner(app_rw_sessions(database_url), repo.repository(), SandboxSettings())
    )
    install(runtime)
    return runtime


async def test_the_moved_silver_notebooks_shadow_their_flows_100_percent_same_and_promote(
    world: World, database_url: str
) -> None:
    """Sync, test, deploy, TEST pipeline, scenarios, shadow and promotion of the 8 moved
    Silver notebooks through the API's and the worker's own code; then the dashboard of
    ``test_equivalence.py`` check 2 with the moved notebooks in PROD, against the built-in
    normalisers."""
    await today_and_moved(world, SOURCES)
    for flow_id in SOURCES:
        await to_test(world, flow_id)
    shadows = {flow_id: await start_shadow(world, flow_id) for flow_id in SOURCES}

    runtime = flow_runtime(database_url, world.repo)
    try:
        flow_sessions = app_rw_sessions(database_url)
        await shadowed_ingest(runtime, flow_sessions, SOURCES)
        for flow_id in SOURCES:
            await all_same(world, shadows[flow_id])
        for flow_id in SOURCES:
            await promote(world, flow_id, shadows[flow_id])

        async with world.owner() as session, session.begin():
            await session.execute(
                text(
                    "TRUNCATE signal_flow_origins, signals, signal_intake_counters, "
                    "signal_source_cursors CASCADE"
                )
            )
        runtime.forget()
        reports = await ingest_all(flow_sessions)
        actual = await dashboard(flow_sessions)
        await flow_sessions.kw["bind"].dispose()
    finally:
        runtime.close()
        normalisers.reset()
    with fresh_database() as builtin_url:
        builtin_sessions = app_rw_sessions(builtin_url)
        expected_reports = await ingest_all(builtin_sessions)
        expected = await dashboard(builtin_sessions)
        await builtin_sessions.kw["bind"].dispose()

    assert actual == expected
    for source_id in SOURCES:
        got, want = reports[source_id], expected_reports[source_id]
        assert (got.stored, got.rejected, got.ignored, got.duplicates, got.rejections) == (
            want.stored,
            want.rejected,
            want.ignored,
            want.duplicates,
            want.rejections,
        ), source_id
    async with world.owner() as session:
        runs = list(
            await session.scalars(
                select(db.FlowRun).where(
                    db.FlowRun.environment == RunEnvironment.PROD, db.FlowRun.version == 2
                )
            )
        )
    assert sorted(r.flow_id for r in runs) == sorted(SOURCES)
    assert all(r.status is FlowRunStatus.SUCCEEDED and r.rejected_count == 0 for r in runs)
    assert sum(r.input_count for r in runs) == sum(r.fetched for r in reports.values())


async def cmdb_inventory(owner: Sessions) -> None:
    """A confidential service with a PROD and a TEST host, and a laptop without one."""
    async with owner() as session, session.begin():
        session.add(
            db.Service(
                id="AA-1001",
                name="Payments Hub",
                criticality=ServiceCriticality.TIER0,
                data_classification=Classification.CONFIDENTIAL,
                owner_id="admin1",
                business_unit="Payments",
            )
        )
        await session.flush()
        session.add_all(
            [
                db.ServiceInstance(
                    id="AT-1001", service_id="AA-1001", environment=Environment.PROD, name="PH PROD"
                ),
                db.ServiceInstance(
                    id="AT-1002", service_id="AA-1001", environment=Environment.TEST, name="PH TEST"
                ),
            ]
        )
        await session.flush()
        session.add_all(
            [
                db.Entity(
                    id=HOSTS[0],
                    kind=EntityKind.DEVICE,
                    display_name="SRV-PAY-01",
                    attributes={"serviceInstanceId": "AT-1001"},
                ),
                db.Entity(
                    id=HOSTS[1],
                    kind=EntityKind.DEVICE,
                    display_name="SRV-PAY-T01",
                    attributes={"serviceInstanceId": "AT-1002"},
                ),
                db.Entity(id=HOSTS[2], kind=EntityKind.DEVICE, display_name="LAPTOP-ZH-0412"),
            ]
        )


SUBJECTS: Final[tuple[tuple[str, ...], ...]] = (HOSTS, HOSTS[:1], HOSTS[1:])


async def test_the_moved_enrich_notebook_shadows_its_flow_100_percent_same_and_links_the_same(
    world: World,
) -> None:
    """The CMDB enrich flow's life cycle as a notebook: the shadow is fed by the
    enrichment's own PROD runs; once promoted it links the same services as the flow.

    The first work item's PROD host belongs to the confidential service. Every work item is
    the same; the hosts PROD found through its lookups are ``missing`` for the candidate,
    which never gets PROD lookups (LR-2): as for today's flow shadowed by an unchanged
    version of itself, so the promoter confirms them."""
    await cmdb_inventory(world.owner)
    await today_and_moved(world, [CMDB_FLOW])
    await to_test(world, CMDB_FLOW)
    shadow = await start_shadow(world, CMDB_FLOW)
    runner = FlowRunner(world.sessions, world.repo.repository(), SandboxSettings())
    linker = FlowServiceLinker(runner)
    TAP.refreshed_at = None
    today: list[list[str] | None] = []
    for number, devices in enumerate(SUBJECTS):
        today.append(await linker(f"{TICKET[:-1]}{number + 1}", list(devices)))
        await TAP.drain()
    assert today[0] == ["AA-1001"]
    await all_same(world, shadow, missing=1)
    await promote(world, CMDB_FLOW, shadow, missing_confirmed=True)

    async with world.owner() as session, session.begin():
        await session.execute(text("TRUNCATE ticket_services"))
    after = [
        await linker(f"{TICKET[:-1]}{number + 1}", list(devices))
        for number, devices in enumerate(SUBJECTS)
    ]
    assert after == today
    async with world.owner() as session, session.begin():
        await session.execute(text("TRUNCATE ticket_services"))
    service = EnrichmentService(world.sessions, ConnectorRegistry(), service_linker=linker)
    assert await service._link_services(TICKET, Subjects(HOSTS)) == ["AA-1001"]
    async with world.owner() as session:
        runs = list(
            await session.scalars(
                select(db.FlowRun).where(
                    db.FlowRun.environment == RunEnvironment.PROD, db.FlowRun.version == 2
                )
            )
        )
    assert len(runs) == len(SUBJECTS) + 1
    assert all(r.status is FlowRunStatus.SUCCEEDED for r in runs)
