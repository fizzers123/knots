"""The activation loop sets the plan shadow candidates of Act notebooks (NB-050, ND9):
an Act version in TEST whose ``plan`` shadow runs against the PROD version loaded here
becomes a candidate; one whose shadow is not running, whose stored value does not verify,
or whose source is under an emergency stop does not. A script form gets its plan run; a
candidate that cannot run is set as unavailable and fails closed (NB-050c). Without the
activation runtime (``content-baseline``, ``notebooks-baseline``) nothing is set.
Synthetic data only."""

import json
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Final

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.content.capability import read_capability_directory
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.kinds.endpoint import IsolateParams
from vibesoar_connector_sdk.plan import ScriptImplementation
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import (
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
    PlanDifference,
    PlanPart,
)
from vibesoar_db import models as db
from vibesoar_worker import connectors
from vibesoar_worker.connectors import activation, shadow
from vibesoar_worker.connectors.scripts import SandboxNotebookPlanner
from vibesoar_worker.notebooks.folder import SOURCE_NAMESPACES

from .activation_support import (
    AUTHOR,
    CONNECTORS,
    JUSTIFICATION,
    ROOT,
    Repo,
    World,
    database,
    owner_engine,
    reset,
)
from .script_support import sandbox_available
from .support import EGRESS, WORLD_URL, Recorder, world_transport_for

SOURCE: Final = "defender-endpoint"
DETECTION: Final = ROOT / "capabilities" / "detection"
ISOLATE: Final = "act-defender-endpoint-endpoint-isolate"
RELEASE: Final = "act-defender-endpoint-endpoint-release-isolation"
BLOCK: Final = "act-defender-endpoint-endpoint-block-ioc"


@pytest.fixture(scope="module")
def activation_db() -> Iterator[str]:
    yield from database()


@pytest.fixture(scope="module")
def owner(activation_db: str) -> Iterator[Engine]:
    engine = owner_engine(activation_db)
    yield engine
    engine.dispose()


@pytest.fixture
async def world(owner: Engine, activation_db: str, tmp_path: Path) -> AsyncIterator[World]:
    reset(owner)
    path = tmp_path / "content"
    path.mkdir()
    repo = Repo(path)
    repo.git("init", "-q", "-b", "main")
    found = World(owner, activation_db, repo)
    yield found
    for engine in found.engines:
        await engine.dispose()


@pytest.fixture
def mock(secrets_file: Path, tmp_path: Path) -> Recorder:
    return Recorder(world_transport_for(secrets_file, tmp_path))


def act_in_test(
    world: World, stem: str, prod: db.ConnectorVersion, shadow_status: ConnectorShadowStatus
) -> db.ConnectorVersion:
    """The shipped Act notebook ``stem`` as a version in TEST with a ``plan`` shadow row."""
    compiled = (
        read_capability_directory(DETECTION).compile(namespaces=SOURCE_NAMESPACES).notebooks[stem]
    )
    assert compiled.compilation is not None
    with Session(world.owner, expire_on_commit=False) as s:
        now = s.execute(text("SELECT now()")).scalar_one()
        row = db.ConnectorVersion(
            id=uuid.uuid4(),
            connector_id=f"detection--{stem}",
            version=1,
            origin=ConnectorVersionOrigin.COMMIT,
            commit_sha="a" * 40,
            content_sha256=compiled.notebook.sha256,
            compiled=json.loads(compiled.compilation.canonical_json),
            compiled_sha256=compiled.compilation.sha256,
            script_hashes=[],
            schema_version=1,
            reads_changed=False,
            actions_changed=True,
            owner_approval_required=True,
            status=ConnectorVersionStatus.VALIDATED,
            author_id=AUTHOR,
            contributor_ids=[],
            committed_at=now,
            synced_at=now,
        )
        s.add(row)
        s.flush()
        row.status = ConnectorVersionStatus.IN_TEST
        row.deployed_by = AUTHOR
        row.deployed_at = now
        row.justification = JUSTIFICATION
        s.flush()
        s.add(
            db.ConnectorShadowRun(
                id=uuid.uuid4(),
                version_id=row.id,
                prod_version_id=prod.id,
                kind=ConnectorShadowKind.PLAN,
                status=shadow_status,
                started_at=now - timedelta(seconds=2),
                ended_at=None if shadow_status is ConnectorShadowStatus.RUNNING else now,
            )
        )
        s.commit()
    return row


def acts(runtime: activation.ActivationRuntime) -> set[tuple[str, str]]:
    return {
        (c.source_id, c.action_id)
        for c in (
            runtime.shadows.act_candidate(SOURCE, a)
            for a in ("endpoint.isolate", "endpoint.release_isolation", "endpoint.block_ioc")
        )
        if c is not None
    }


async def test_the_loop_sets_the_act_candidates_it_can_verify(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    """A candidate whose shadow is not running is pending; one whose stored value no longer
    hashes to its compiled hash is refused. A declarative candidate has no planner: it is
    rendered on the engine's hook. An emergency stop leaves no PROD run to shadow."""
    world.baseline("defender-xdr")
    v1 = world.baseline(SOURCE)
    isolate = act_in_test(world, ISOLATE, v1, ConnectorShadowStatus.RUNNING)
    act_in_test(world, RELEASE, v1, ConnectorShadowStatus.COMPLETED)
    block = act_in_test(world, BLOCK, v1, ConnectorShadowStatus.RUNNING)
    world.tamper(block)
    runtime = world.runtime(secrets_file, mock)
    try:
        await runtime.ensure_started()
        await runtime.poll()
        assert acts(runtime) == {(SOURCE, "endpoint.isolate")}
        found = runtime.shadows.act_candidate(SOURCE, "endpoint.isolate")
        assert found is not None
        assert (found.version_id, found.prod_version_id) == (isolate.id, v1.id)
        assert found.notebook_id == f"detection/{ISOLATE}"
        assert found.planner is None

        world.stop(SOURCE, v1)
        await runtime.poll()
        assert acts(runtime) == set()
    finally:
        await runtime.aclose()


@pytest.mark.parametrize(
    "source",
    [connectors.ConnectorSource.CONTENT_BASELINE, connectors.ConnectorSource.NOTEBOOKS_BASELINE],
)
def test_without_the_activation_runtime_nothing_is_set(
    source: connectors.ConnectorSource, secrets_file: Path
) -> None:
    activation.install(None)
    shadow.install(None)
    loader = connectors.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=source,
        base_url=WORLD_URL,
        baseline_dir=CONNECTORS,
        egress=EGRESS,
    )
    assert loader.suite()
    assert activation.current() is None
    assert shadow.current() is None


DEMO_ISOLATE: Final = ROOT / "scripts" / "demo_capabilities" / "detection" / file_of(ISOLATE)
"""Version 2 of the isolate Act notebook (NB-051): look up, then isolate; script form."""
DEMO_TEST: Final = DEMO_ISOLATE.parents[1] / "tests" / f"test_{ISOLATE.replace('-', '_')}.py"
PARAMS: Final = IsolateParams(
    device_ids=["device:LAPTOP-ZH-0412"],
    isolation_type="Selective",
    comment="SEC-INC-48213: isolate",
)


def script_form_in_test(
    world: World, prod: db.ConnectorVersion, tmp_path: Path, *, committed: bool = True
) -> db.ConnectorVersion:
    """Version 2 of the isolate notebook (script form) in TEST with a running ``plan`` row:
    its file committed to the content repository (``committed``) or never committed."""
    folder = tmp_path / "v2" / "detection"
    (folder / "tests").mkdir(parents=True)
    (folder / "capability.yaml").write_bytes((DETECTION / "capability.yaml").read_bytes())
    data = DEMO_ISOLATE.read_bytes()
    (folder / file_of(ISOLATE)).parent.mkdir(parents=True, exist_ok=True)
    (folder / file_of(ISOLATE)).write_bytes(data)
    (folder / "tests" / DEMO_TEST.name).write_bytes(DEMO_TEST.read_bytes())
    compiled = (
        read_capability_directory(folder).compile(namespaces=SOURCE_NAMESPACES).notebooks[ISOLATE]
    )
    assert compiled.compilation is not None
    assert compiled.compiled is not None
    plan = compiled.compiled.connector
    assert plan is not None
    assert isinstance(plan.actions["endpoint.isolate"], ScriptImplementation)
    commit = "b" * 40
    if committed:
        target = world.repo.path / "capabilities" / "detection" / file_of(ISOLATE)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        world.repo.git("add", "-A")
        world.repo.git("commit", "-q", "-m", f"{ISOLATE} v2")
        commit = world.repo.git("rev-parse", "HEAD")
    with Session(world.owner, expire_on_commit=False) as s:
        now = s.execute(text("SELECT now()")).scalar_one()
        row = db.ConnectorVersion(
            id=uuid.uuid4(),
            connector_id=f"detection--{ISOLATE}",
            version=2,
            origin=ConnectorVersionOrigin.COMMIT,
            commit_sha=commit,
            content_sha256=compiled.notebook.sha256,
            compiled=json.loads(compiled.compilation.canonical_json),
            compiled_sha256=compiled.compilation.sha256,
            script_hashes=[],
            schema_version=1,
            reads_changed=True,
            actions_changed=True,
            owner_approval_required=True,
            status=ConnectorVersionStatus.VALIDATED,
            author_id=AUTHOR,
            contributor_ids=[],
            committed_at=now,
            synced_at=now,
        )
        s.add(row)
        s.flush()
        row.status = ConnectorVersionStatus.IN_TEST
        row.deployed_by = AUTHOR
        row.deployed_at = now
        row.justification = JUSTIFICATION
        s.flush()
        s.add(
            db.ConnectorShadowRun(
                id=uuid.uuid4(),
                version_id=row.id,
                prod_version_id=prod.id,
                kind=ConnectorShadowKind.PLAN,
                status=ConnectorShadowStatus.RUNNING,
                started_at=now - timedelta(seconds=2),
            )
        )
        s.commit()
    return row


def plan_rows(world: World, row: db.ConnectorVersion) -> list[db.ConnectorShadowRun]:
    return [r for r in world.shadow_runs() if r.version_id == row.id]


async def test_a_script_form_candidate_gets_its_plan_run(
    world: World, secrets_file: Path, mock: Recorder, tmp_path: Path
) -> None:
    """NB-050c: on main the loop skipped every script-form Act candidate, so its plan
    shadow never ran while PROD ran the action. Unlike the declarative hook, a script form
    is planned after the run, not before it."""
    world.baseline("defender-xdr")
    v1 = world.baseline(SOURCE)
    v2 = script_form_in_test(world, v1, tmp_path)
    runtime = world.runtime(secrets_file, mock)
    try:
        await runtime.ensure_started()
        await runtime.poll()
        found = runtime.shadows.act_candidate(SOURCE, "endpoint.isolate")
        assert found is not None
        assert (found.version_id, found.prod_version_id) == (v2.id, v1.id)
        assert found.script_form
        assert isinstance(found.planner, SandboxNotebookPlanner)
        assert runtime.shadows.act_unavailable(SOURCE, "endpoint.isolate") is None
        assert runtime.shadows.observe_action(SOURCE, "endpoint.isolate", PARAMS) is False
    finally:
        await runtime.aclose()


@pytest.mark.skipif(not sandbox_available(), reason="the action sandbox needs Landlock ABI 6")
async def test_the_plan_run_of_a_script_form_is_recorded_and_sends_nothing(
    world: World, secrets_file: Path, mock: Recorder, tmp_path: Path
) -> None:
    """The plan run is recorded on the candidate's ``plan`` row the same way as a
    declarative one (runs, render errors, differing parts), and the product sees no
    request of the candidate: rendered, never sent. A poll flushes the counts. PROD (the
    connector definition) answered only its one request: the candidate's look up is another
    request, counted by name and part."""
    world.baseline("defender-xdr")
    v1 = world.baseline(SOURCE)
    v2 = script_form_in_test(world, v1, tmp_path)
    runtime = world.runtime(secrets_file, mock)
    try:
        await runtime.ensure_started()
        await runtime.poll()
        before = len(mock.seen)
        result: dict[str, JsonValue] = {"dryRun": False, "targets": [], "message": "Synthetic"}
        assert runtime.shadows.after_action(
            SOURCE, "endpoint.isolate", PARAMS, dry_run=False, result=result
        )
        await runtime.shadows.drain()
        await runtime.poll()
        assert len(mock.seen) == before
    finally:
        await runtime.aclose()
    (row,) = [r for r in plan_rows(world, v2) if r.plan_runs > 0]
    assert row.status is ConnectorShadowStatus.COMPLETED
    assert (row.plan_runs, row.plan_render_errors) == (1, 0)
    differing = [PlanDifference.model_validate(d) for d in row.plan_differing]
    assert [(d.request_name, d.part, d.count) for d in differing] == [
        ("machines_by_name", PlanPart.REQUEST, 1)
    ]


async def test_a_candidate_that_cannot_run_counts_every_prod_run_as_a_render_error(
    world: World, secrets_file: Path, mock: Recorder, tmp_path: Path
) -> None:
    """Fail closed (NB-050c): a script form whose file is not at its commit, and a
    candidate whose stored value does not verify, are never left without a shadow. Each
    PROD run of their action is a render error on their row, which the gate refuses. The
    blocked candidate's action did not run, so its row counts no plan run."""
    world.baseline("defender-xdr")
    v1 = world.baseline(SOURCE)
    v2 = script_form_in_test(world, v1, tmp_path, committed=False)
    block = act_in_test(world, BLOCK, v1, ConnectorShadowStatus.RUNNING)
    world.tamper(block)
    runtime = world.runtime(secrets_file, mock)
    try:
        await runtime.ensure_started()
        await runtime.poll()
        assert acts(runtime) == set()
        isolate = runtime.shadows.act_unavailable(SOURCE, "endpoint.isolate")
        blocked = runtime.shadows.act_unavailable(SOURCE, "endpoint.block_ioc")
        assert isolate is not None
        assert blocked is not None
        assert (isolate.version_id, isolate.code) == (v2.id, "files_unavailable")
        assert (blocked.version_id, blocked.code) == (block.id, "guardrails_failed")
        assert runtime.shadows.observe_action(SOURCE, "endpoint.isolate", PARAMS) is True
        await runtime.poll()
    finally:
        await runtime.aclose()
    (row,) = [r for r in plan_rows(world, v2) if r.plan_runs > 0]
    assert row.status is ConnectorShadowStatus.COMPLETED
    assert (row.plan_runs, row.plan_same, row.plan_render_errors) == (1, 0, 1)
    assert [r.plan_runs for r in plan_rows(world, block)] == [0]
