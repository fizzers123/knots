"""The plan shadow of Act notebooks (NB-050, ADR 0021 ND9, K7): a candidate's requests
are rendered next to PROD's and compared, never sent. A declarative candidate renders on
the action engine's hook before the run; a candidate in script form runs in the action
sandbox on PROD's redacted answers after it. The scripted product counts what reached it:
nothing. Synthetic data only."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Final
from uuid import uuid4

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk.broker import ConnectorInstance, EgressPolicy, RequestBroker
from vibesoar_connector_sdk.content import read_directory
from vibesoar_connector_sdk.content.capability import read_capability_directory
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.kinds.endpoint import IsolateParams
from vibesoar_connector_sdk.plan import CompiledDefinition, ScriptImplementation
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import (
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
    PlanPart,
)
from vibesoar_db import models as db
from vibesoar_worker.connectors import shadow
from vibesoar_worker.connectors.scripts import SandboxNotebookPlanner, SandboxScriptRunner
from vibesoar_worker.notebooks.folder import SOURCE_NAMESPACES

from .script_support import (
    BASE_PATH,
    BASE_URL,
    LAPTOP,
    ROOT,
    Product,
    provider,
    sandbox_available,
)
from .test_scripts_act_notebooks import (
    CONTENT_PATH,
    LOOK_UP_THEN_ISOLATE,
    compiled_of,
    notebook,
)

ISOLATE: Final = "act-defender-endpoint-endpoint-isolate"
SOURCE: Final = "defender-endpoint"
ACTION: Final = "endpoint.isolate"
DETECTION: Final = ROOT / "capabilities" / "detection"
PARAMS: Final = IsolateParams(
    device_ids=[LAPTOP], isolation_type="Selective", comment="SEC-INC-48213: isolate"
)
RESULT: Final[JsonValue] = {"dryRun": False, "targets": [LAPTOP], "message": "Synthetic"}


def shipped_act(stem: str = ISOLATE, folder: Path = DETECTION) -> CompiledDefinition:
    compilation = read_capability_directory(folder).compile(namespaces=SOURCE_NAMESPACES)
    compilation.raise_if_refused()
    found = compilation.notebooks[stem].compiled
    assert found is not None
    return found


def connector_prod() -> CompiledDefinition:
    """PROD of a first Act notebook: the source's connector definition (ND13)."""
    return read_directory(ROOT / "connectors" / SOURCE).compile().compiled


def read_only(compiled: CompiledDefinition, product: Product, tmp_path: Path) -> RequestBroker:
    """A candidate's broker as the shadow gets it: read only, on the counting product."""
    secrets = provider(tmp_path)
    transport = HttpTransport(
        BASE_URL,
        secrets,
        service="mock-world",
        policy=HttpPolicy(max_retries=0),
        transport=httpx.MockTransport(product),
        egress=EgressPolicy(["mock-world"]),
    )
    instance = ConnectorInstance(
        connector_id=SOURCE,
        base_url=BASE_URL,
        attributes={"tenant": "prod"},
        secret_refs={"api-token": f"{SOURCE}/api-token"},
    )
    return RequestBroker(instance, compiled, secrets, transport, read_only=True)


def candidate(
    compiled: CompiledDefinition,
    prod: CompiledDefinition,
    product: Product,
    tmp_path: Path,
    planner: shadow.NotebookPlanner | None = None,
) -> shadow.ActPlanCandidate:
    return shadow.ActPlanCandidate(
        source_id=SOURCE,
        action_id=ACTION,
        notebook_id=f"detection/{ISOLATE}",
        version_id=uuid4(),
        version=2,
        prod_version_id=uuid4(),
        compiled=compiled,
        broker=read_only(compiled, product, tmp_path),
        prod_compiled=prod,
        prod_broker=read_only(prod, product, tmp_path),
        planner=planner,
    )


def counts(recorder: shadow.ShadowRecorder, act: shadow.ActPlanCandidate) -> shadow.PlanCounts:
    _reads, plans = recorder.pending()
    assert set(plans) == {act.key}
    assert act.key[2] is ConnectorShadowKind.PLAN
    return plans[act.key]


def test_an_unchanged_act_notebook_is_all_same_and_sends_nothing(tmp_path: Path) -> None:
    product = Product()
    for prod in (connector_prod(), shipped_act()):
        recorder = shadow.ShadowRecorder()
        act = candidate(shipped_act(), prod, product, tmp_path)
        recorder.set_act_candidates([act])
        assert recorder.act_candidate(SOURCE, ACTION) is act
        for _ in range(3):
            assert recorder.observe_action(SOURCE, ACTION, PARAMS) is True
        found = counts(recorder, act)
        assert (found.runs, found.same, found.render_errors) == (3, 3, 0)
        assert not found.differing
    assert product.requests == []


def test_another_action_or_source_is_not_counted(tmp_path: Path) -> None:
    product = Product()
    recorder = shadow.ShadowRecorder()
    recorder.set_act_candidates([candidate(shipped_act(), connector_prod(), product, tmp_path)])
    assert recorder.observe_action(SOURCE, "endpoint.release_isolation", PARAMS) is False
    assert recorder.observe_action("fortinac", ACTION, PARAMS) is False
    assert recorder.pending() == ({}, {})


def test_a_changed_path_is_counted_by_its_part(tmp_path: Path) -> None:
    folder = tmp_path / "detection"
    folder.mkdir()
    (folder / "capability.yaml").write_bytes((DETECTION / "capability.yaml").read_bytes())
    document = json.loads((DETECTION / file_of(ISOLATE)).read_text(encoding="utf-8"))
    document["metadata"]["knots"]["requests"]["action"]["path"] = (
        "/actions/v2/{{ action.id | segment }}"
    )
    (folder / file_of(ISOLATE)).parent.mkdir(parents=True, exist_ok=True)
    (folder / file_of(ISOLATE)).write_text(json.dumps(document, indent=1) + "\n")
    product = Product()
    recorder = shadow.ShadowRecorder()
    act = candidate(shipped_act(folder=folder), connector_prod(), product, tmp_path)
    recorder.set_act_candidates([act])
    assert recorder.observe_action(SOURCE, ACTION, PARAMS) is True
    found = counts(recorder, act)
    assert (found.runs, found.same) == (1, 0)
    assert found.differing == {("action", PlanPart.PATH_TEMPLATE): 1}
    assert product.requests == []


def test_the_storage_id_of_an_act_notebook() -> None:
    assert shadow.act_notebook_of(f"detection--{ISOLATE}") == ("detection", ISOLATE)
    assert shadow.act_notebook_of("detection--bronze-defender-xdr") is None
    assert shadow.act_notebook_of(SOURCE) is None
    assert shadow.act_notebook_of(f"--{ISOLATE}") is None


def planner_of(compiled: CompiledDefinition, data: bytes, tmp_path: Path) -> SandboxNotebookPlanner:
    """The script form: a plan run in the action sandbox on PROD's answers."""
    plan = compiled.connector
    assert plan is not None
    implementation = plan.actions[ACTION]
    assert isinstance(implementation, ScriptImplementation)
    return SandboxNotebookPlanner(
        runner=SandboxScriptRunner.for_notebooks({CONTENT_PATH: data}),
        broker=read_only(compiled, Product(), tmp_path),
        implementation=implementation,
        base_path=BASE_PATH,
        timeout_seconds=20.0,
    )


@pytest.mark.skipif(not sandbox_available(), reason="the action sandbox needs Landlock ABI 6")
async def test_a_script_candidate_against_a_declarative_prod_differs_by_request(
    tmp_path: Path,
) -> None:
    """A script form is not observed before the action: it is planned after the run."""
    data = notebook(LOOK_UP_THEN_ISOLATE)
    compiled = compiled_of(tmp_path / "candidate", data)
    product = Product()
    recorder = shadow.ShadowRecorder()
    act = candidate(
        compiled, connector_prod(), product, tmp_path, planner_of(compiled, data, tmp_path)
    )
    recorder.set_act_candidates([act])
    assert recorder.observe_action(SOURCE, ACTION, PARAMS) is False
    assert shadow.prod_answers(act, RESULT) == {"action": [RESULT]}
    assert shadow.prod_answers(act, None) == {}
    assert recorder.after_action(SOURCE, ACTION, PARAMS, dry_run=False, result=RESULT)
    await recorder.drain()
    found = counts(recorder, act)
    assert (found.runs, found.same, found.render_errors) == (1, 0, 0)
    assert found.differing == {("machines_by_name", PlanPart.REQUEST): 1}
    assert product.requests == []


@pytest.mark.skipif(not sandbox_available(), reason="the action sandbox needs Landlock ABI 6")
async def test_an_unchanged_script_candidate_on_prods_answers_is_same(tmp_path: Path) -> None:
    data = notebook(LOOK_UP_THEN_ISOLATE)
    compiled = compiled_of(tmp_path / "candidate", data)
    product = Product()
    recorder = shadow.ShadowRecorder()
    act = candidate(compiled, compiled, product, tmp_path, planner_of(compiled, data, tmp_path))
    recorder.set_act_candidates([act])
    machine = "4f2a9c0d1e8b7a6f5c4d3e2f1a0b9c8d7e6f5a4b"
    answers: dict[str, list[JsonValue]] = {
        "machines_by_name": [{"value": [{"id": machine}]}],
        "machine_isolate": [{"status": "Pending"}],
    }
    dry_run_look_ups: dict[str, list[JsonValue]] = {"machines_by_name": answers["machines_by_name"]}
    for dry_run, prods in ((False, answers), (True, dry_run_look_ups)):
        assert recorder.after_action(SOURCE, ACTION, PARAMS, dry_run=dry_run, answers=prods)
        await recorder.drain()
    found = counts(recorder, act)
    assert (found.runs, found.same, found.render_errors) == (2, 2, 0)
    assert product.requests == []


@pytest.mark.skipif(not sandbox_available(), reason="the action sandbox needs Landlock ABI 6")
async def test_a_script_candidate_that_stops_counts_as_a_render_error(tmp_path: Path) -> None:
    data = notebook(LOOK_UP_THEN_ISOLATE)
    compiled = compiled_of(tmp_path / "candidate", data)
    product = Product()
    recorder = shadow.ShadowRecorder()
    act = candidate(compiled, compiled, product, tmp_path, planner_of(compiled, data, tmp_path))
    recorder.set_act_candidates([act])
    answers: dict[str, list[JsonValue]] = {"machines_by_name": [{"value": []}]}
    assert recorder.after_action(SOURCE, ACTION, PARAMS, dry_run=False, answers=answers)
    await recorder.drain()
    found = counts(recorder, act)
    assert (found.runs, found.same, found.render_errors) == (1, 0, 1)
    assert product.requests == []


def test_a_declarative_candidate_takes_no_plan_run_after_the_action(tmp_path: Path) -> None:
    recorder = shadow.ShadowRecorder()
    recorder.set_act_candidates([candidate(shipped_act(), connector_prod(), Product(), tmp_path)])
    assert not recorder.after_action(SOURCE, ACTION, PARAMS, dry_run=False, answers={})
    assert shadow.after_action(SOURCE, ACTION, PARAMS, dry_run=False, answers={}) is False


def _version(connector_id: str, number: int, status: ConnectorVersionStatus) -> db.ConnectorVersion:
    compiled = connector_prod()
    return db.ConnectorVersion(
        id=uuid4(),
        connector_id=connector_id,
        version=number,
        origin=(
            ConnectorVersionOrigin.BASELINE
            if status is ConnectorVersionStatus.IN_PROD
            else ConnectorVersionOrigin.COMMIT
        ),
        commit_sha=None if status is ConnectorVersionStatus.IN_PROD else "a" * 40,
        content_sha256="0" * 64,
        compiled=json.loads(compiled.model_dump_json(by_alias=True)),
        compiled_sha256="1" * 64,
        script_hashes=[],
        schema_version=1,
        reads_changed=False,
        actions_changed=False,
        owner_approval_required=False,
        status=status,
        author_id="knots" if status is ConnectorVersionStatus.IN_PROD else "admin1",
        contributor_ids=[],
        committed_at=datetime.now(UTC),
        synced_at=datetime.now(UTC),
    )


async def test_the_running_plan_shadows_of_act_notebooks_in_test(
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    prefix = uuid4().hex[:6]
    prod = _version(f"src-{prefix}", 1, ConnectorVersionStatus.IN_PROD)
    act = _version(f"detection--{ISOLATE}-{prefix}", 1, ConnectorVersionStatus.VALIDATED)
    bronze = _version(f"detection--bronze-x-{prefix}", 1, ConnectorVersionStatus.VALIDATED)
    async with sessions() as session:
        session.add_all([prod, act, bronze])
        await session.flush()
        for row in (act, bronze):
            row.status = ConnectorVersionStatus.IN_TEST
            row.deployed_by = "admin1"
            row.deployed_at = datetime.now(UTC)
            row.justification = "NB-050 synthetic test of the plan shadow rows"
        await session.flush()
        runs = [
            db.ConnectorShadowRun(
                id=uuid4(),
                version_id=row.id,
                prod_version_id=prod.id,
                kind=kind,
                status=ConnectorShadowStatus.RUNNING,
                started_at=datetime.now(UTC),
            )
            for row, kind in (
                (act, ConnectorShadowKind.PLAN),
                (act, ConnectorShadowKind.READ),
                (bronze, ConnectorShadowKind.PLAN),
            )
        ]
        session.add_all(runs)
        await session.commit()
    async with sessions() as session:
        found = await shadow.act_plan_rows(session)
    mine = [(v.connector_id, r.kind) for v, r in found if v.connector_id.endswith(prefix)]
    assert mine == [(act.connector_id, ConnectorShadowKind.PLAN)]
    assert [r.prod_version_id for v, r in found if v.id == act.id] == [prod.id]
