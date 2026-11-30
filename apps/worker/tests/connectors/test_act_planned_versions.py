"""NB-050b: under ``VIBESOAR_CONNECTOR_SOURCE=notebooks`` a run of an action with an Act
notebook in PROD is planned on that Act version (its chain and number), executes on it,
and its approvals are re-checked against the Act version that executes (CN-R7), never
against the base connector; the execution is pinned to the version the re-check saw.
Without an Act notebook in PROD, and under every other source, a run is planned on the
connector definition's version as before. Synthetic data only."""

import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from uuid import UUID

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_connector_sdk import (
    ActionParams,
    ActionSpec,
    ApprovalRequirement,
    ConnectorRegistry,
    DevFileSecretsProvider,
    RiskClassApprovalRule,
)
from vibesoar_connector_sdk.content.compiler import canonical_json, sha256_hex
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_contracts.actions import ActionRun, ActionRunCreate
from vibesoar_contracts.enums import (
    ActionRunStatus,
    ApprovalDecision,
    ConnectorImplementation,
    RiskClass,
)
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_worker import connectors
from vibesoar_worker.actions import ActionService
from vibesoar_worker.connectors import notebooks
from vibesoar_worker.connectors.act_versions import PlannedVersion, act_chains
from vibesoar_worker.connectors.notebooks import (
    ACT_VERSION_CHANGED,
    NotebookConnector,
    NotebookRuntime,
    act_at_execution,
    executing_act,
)

from .notebook_support import ROOT, app_rw, content_loader, fresh_database, needs_sandbox
from .support import APPROVER, REQUESTER, SECOND_APPROVER, TICKET, Recorder
from .test_notebook_act_routing import (
    ISOLATE,
    SOURCE,
    STORAGE,
    act_version,
    base_of,
    runtime_on,
    v2,
)

pytestmark = needs_sandbox

ACTION: Final = "endpoint.isolate"
API_COPY: Final = ROOT / "apps/api/src/vibesoar_api/connector_runtime/act_versions.py"
WORKER_COPY: Final = ROOT / "apps/worker/src/vibesoar_worker/connectors/act_versions.py"


@pytest.fixture
def database() -> Iterator[str]:
    with fresh_database() as url:
        owner = sync_engine(url)
        try:
            with Session(owner) as s, s.begin():
                for user_id in (APPROVER, SECOND_APPROVER):
                    s.add(db.User(id=user_id, display_name=user_id, roles=["approver"]))
        finally:
            owner.dispose()
        yield url


async def _defer(_run_id: UUID) -> None:
    return None


@dataclass(frozen=True)
class NotebooksSource:
    """The loader of ``notebooks`` as the action engine sees it: Act notebooks execute,
    the base connector's version is the content loader's (version 1 here)."""

    base: connectors.ConnectorLoader

    def version_of(self, connector_id: str) -> connectors.DefinitionVersion | None:
        return self.base.version_of(connector_id)

    def executes_act_notebooks(self) -> bool:
        return True


class PlannedOnV3(RiskClassApprovalRule):
    """Plans as a process whose catalog already has v3's critical risk class (a restart)."""

    def requirement(
        self, spec: ActionSpec, params: ActionParams, *, dry_run: bool
    ) -> ApprovalRequirement:
        if spec.id == ACTION:
            spec = spec.model_copy(update={"risk_class": RiskClass.CRITICAL})
        return super().requirement(spec, params, dry_run=dry_run)


@dataclass
class Harness:
    service: ActionService
    registry: ConnectorRegistry
    runtime: NotebookRuntime
    connector: NotebookConnector
    owner: Engine
    sessions: async_sessionmaker[AsyncSession]
    notebook: bytes
    canonical: bytes
    digest: str
    world: Recorder

    async def request(self, *, approvers: tuple[str, ...] = (APPROVER,)) -> ActionRun:
        outcome = await self.service.request_run(
            TICKET,
            ActionRunCreate(
                action_id=ACTION,
                params=ISOLATE.model_dump(mode="json", by_alias=True),
                dry_run=False,
                idempotency_key=f"nb050b-{uuid.uuid4()}",
            ),
            requested_by=REQUESTER,
        )
        run = outcome.run
        for approver in approvers:
            run = await self.service.decide(
                UUID(run.id), approver_id=approver, decision=ApprovalDecision.APPROVE
            )
        return run

    async def events(self, run: ActionRun) -> list[db.OutboxEvent]:
        async with self.sessions() as session:
            rows = await session.scalars(
                select(db.OutboxEvent)
                .where(db.OutboxEvent.aggregate_id == run.id)
                .order_by(db.OutboxEvent.id)
            )
            return list(rows)

    def posts(self) -> list[str]:
        return [w.path for w in self.world.seen if w.method != "GET"]


@asynccontextmanager
async def harness(
    tmp_path: Path,
    secrets_file: Path,
    world: Recorder,
    database: str,
    *,
    source: str = "notebooks",
    act: bool = True,
) -> AsyncIterator[Harness]:
    root, data, canonical, digest = v2(tmp_path)
    owner, engine, plain = sync_engine(database), app_rw(database), async_engine(database)
    loader = content_loader(secrets_file, world)
    runtime = runtime_on(engine, root, loader)
    previous = notebooks.install(runtime)
    try:
        if act:
            act_version(owner, data, canonical, digest)
        connector = NotebookConnector(runtime, base_of(loader), SOURCE, base_compiled=lambda: None)
        registry = ConnectorRegistry(redactor=DevFileSecretsProvider(secrets_file).redactor)
        await registry.register(connector)
        connectors.activate(NotebooksSource(loader) if source == "notebooks" else loader)
        sessions = async_sessionmaker(plain, expire_on_commit=False)
        service = ActionService(sessions, registry, defer=_defer)
        yield Harness(
            service, registry, runtime, connector, owner, sessions, data, canonical, digest, world
        )
    finally:
        notebooks.install(previous)
        await runtime.aclose()
        await engine.dispose()
        await plain.dispose()
        owner.dispose()


def stricter(canonical: bytes) -> tuple[bytes, str]:
    """v2's compiled value with ``endpoint.isolate`` raised to critical (two approvals)."""
    compiled = CompiledDefinition.model_validate_json(canonical)
    plan = compiled.connector
    assert plan is not None
    raised = plan.actions[ACTION].model_copy(update={"risk_class": RiskClass.CRITICAL})
    changed = compiled.model_copy(
        update={"connector": plan.model_copy(update={"actions": {**plan.actions, ACTION: raised}})}
    )
    data = canonical_json(changed)
    return data, sha256_hex(data)


def promote(h: Harness, canonical: bytes, digest: str, version: int) -> None:
    """``version`` of the Act notebook replaces the one in PROD (same notebook file)."""
    with Session(h.owner) as s:
        s.execute(
            text(
                "UPDATE connector_versions SET status = 'retired' "
                "WHERE connector_id = :c AND status IN ('in_prod', 'degraded')"
            ),
            {"c": STORAGE},
        )
        s.commit()
    act_version(h.owner, h.notebook, canonical, digest, version=version)


async def test_a_run_is_planned_and_executed_on_the_prod_act_version(
    tmp_path: Path, secrets_file: Path, world: Recorder, database: str
) -> None:
    async with harness(tmp_path, secrets_file, world, database) as h:
        run = await h.request(approvers=())
        assert run.status is ActionRunStatus.WAITING_FOR_APPROVAL
        assert run.planned_connector_version == 2, "the Act v2 in PROD, not the base v1"
        [requested] = await h.events(run)
        assert requested.payload["plannedConnectorVersion"] == 2
        assert requested.payload["plannedConnectorChain"] == STORAGE

        run = await h.service.decide(
            UUID(run.id), approver_id=APPROVER, decision=ApprovalDecision.APPROVE
        )
        assert run.status is ActionRunStatus.QUEUED
        status = await h.service.execute_run(UUID(run.id), final_attempt=True)
        assert status is ActionRunStatus.SUCCEEDED
        done = await h.service.get_run(UUID(run.id))
        assert (done.planned_connector_version, done.connector_version) == (2, 2)
        assert done.implementation is ConnectorImplementation.SCRIPT
        assert (done.planned_connector_chain, done.connector_chain) == (STORAGE, STORAGE)
        assert len(h.posts()) == 1
        assert h.posts()[0].endswith("/isolate")
        last = (await h.events(run))[-1]
        assert last.event_type == "action_run.succeeded"
        assert last.payload["connectorChain"] == STORAGE
        assert last.payload["plannedConnectorVersion"] == 2


async def test_a_stricter_act_version_promoted_before_execution_blocks_the_run(
    tmp_path: Path, secrets_file: Path, world: Recorder, database: str
) -> None:
    """CN-R7 against the executing Act version: planned on v2 (high), one approval. A
    stricter v3 promoted before the execution fails the run. With the requirement met,
    planned as v3 requires (two approvers), it executes on v3."""
    async with harness(tmp_path, secrets_file, world, database) as h:
        run = await h.request()
        assert run.planned_connector_version == 2
        assert run.status is ActionRunStatus.QUEUED

        data, digest = stricter(h.canonical)
        promote(h, data, digest, 3)
        await h.runtime.refresh()
        loaded = h.runtime.act(SOURCE, ACTION)
        assert not isinstance(loaded, str)
        assert loaded is not None
        assert loaded.version == 3

        assert await h.service.execute_run(UUID(run.id), final_attempt=True) is (
            ActionRunStatus.FAILED
        )
        failed = await h.service.get_run(UUID(run.id))
        assert failed.result == {"error": "approval_requirement_raised"}
        assert failed.connector_version is None, "nothing executed"
        assert h.posts() == []

        again = ActionService(h.sessions, h.registry, defer=_defer, rule=PlannedOnV3())
        h.service = again
        met = await h.request(approvers=(APPROVER, SECOND_APPROVER))
        assert met.planned_connector_version == 3
        assert met.status is ActionRunStatus.QUEUED
        assert await again.execute_run(UUID(met.id), final_attempt=True) is (
            ActionRunStatus.SUCCEEDED
        )
        done = await again.get_run(UUID(met.id))
        assert done.connector_version == 3
        assert len(h.posts()) == 1


async def test_the_same_requirement_on_a_new_act_version_executes(
    tmp_path: Path, secrets_file: Path, world: Recorder, database: str
) -> None:
    """v3 changes nothing the approval depends on: the re-check passes, v3 executes and the
    run shows both versions (planned 2, executed 3)."""
    async with harness(tmp_path, secrets_file, world, database) as h:
        run = await h.request()
        promote(h, h.canonical, h.digest, 3)
        await h.runtime.refresh()
        assert await h.service.execute_run(UUID(run.id), final_attempt=True) is (
            ActionRunStatus.SUCCEEDED
        )
        done = await h.service.get_run(UUID(run.id))
        assert (done.planned_connector_version, done.connector_version) == (2, 3)
        assert (done.planned_connector_chain, done.connector_chain) == (STORAGE, STORAGE)


async def test_a_refresh_after_the_re_check_never_executes_an_unchecked_version(
    tmp_path: Path, secrets_file: Path, world: Recorder, database: str
) -> None:
    """The refresh comes between the re-check and the execution: the version checked is
    the version that executes."""
    async with harness(tmp_path, secrets_file, world, database) as h:
        at = await act_at_execution(SOURCE, ACTION)
        assert at is not None
        assert at.version is not None
        assert at.version.version == 2
        assert at.spec is not None
        assert at.spec.risk_class is RiskClass.HIGH
        data, digest = stricter(h.canonical)
        promote(h, data, digest, 3)
        await h.runtime.refresh()
        with executing_act(at), pytest.raises(connectors.ConnectorNotLoadedError) as refused:
            await h.connector.execute(ACTION, ISOLATE, dry_run=False, idempotency_key="nb050b-p")
        assert ACT_VERSION_CHANGED in str(refused.value)
        assert h.world.seen == []
        now = await act_at_execution(SOURCE, ACTION)
        assert now is not None
        assert now.version is not None
        assert now.version.version == 3
        assert now.spec is not None
        assert now.spec.risk_class is RiskClass.CRITICAL
        with executing_act(now):
            result = await h.connector.execute(
                ACTION, ISOLATE, dry_run=True, idempotency_key="nb050b-q"
            )
        assert result.dry_run is True


async def test_without_an_act_notebook_in_prod_the_run_is_planned_on_the_base_connector(
    tmp_path: Path, secrets_file: Path, world: Recorder, database: str
) -> None:
    """The base connector fallback, unchanged; an Act version that left PROD plans on the
    base connector again."""
    async with harness(tmp_path, secrets_file, world, database, act=False) as h:
        run = await h.request()
        assert run.planned_connector_version == 1
        [requested, *_] = await h.events(run)
        assert requested.payload["plannedConnectorChain"] == SOURCE
        at = await act_at_execution(SOURCE, ACTION)
        assert at is not None
        assert at.found is None
        assert at.version is None
        assert await h.service.execute_run(UUID(run.id), final_attempt=True) is (
            ActionRunStatus.SUCCEEDED
        )
        done = await h.service.get_run(UUID(run.id))
        assert (done.connector_version, done.implementation) == (
            1,
            ConnectorImplementation.DECLARATIVE,
        )
        assert (await h.events(run))[-1].payload["connectorChain"] == SOURCE
        assert (done.planned_connector_chain, done.connector_chain) == (SOURCE, SOURCE)

        act_version(h.owner, h.notebook, h.canonical, h.digest)
        assert (await h.request()).planned_connector_version == 2
        with Session(h.owner) as s:
            s.execute(
                text("UPDATE connector_versions SET status = 'retired' WHERE connector_id = :c"),
                {"c": STORAGE},
            )
            s.commit()
        assert (await h.request()).planned_connector_version == 1


async def test_other_sources_plan_on_the_base_connector_with_an_act_in_prod(
    tmp_path: Path, secrets_file: Path, world: Recorder, database: str
) -> None:
    async with harness(tmp_path, secrets_file, world, database, source="content-baseline") as h:
        run = await h.request(approvers=())
        assert run.planned_connector_version == 1
        [requested] = await h.events(run)
        assert requested.payload["plannedConnectorChain"] == SOURCE


async def test_the_planned_version_names_its_chain(
    tmp_path: Path, secrets_file: Path, world: Recorder, database: str
) -> None:
    async with harness(tmp_path, secrets_file, world, database) as h, h.sessions() as session:
        found = await connectors.planned_version(session, SOURCE, ACTION)
        assert found == PlannedVersion(STORAGE, 2)
        assert found.act_notebook
        assert not PlannedVersion(SOURCE, 1).act_notebook
        assert await connectors.planned_version(session, "cyberark", "pam.checkout") is None
    assert STORAGE in act_chains(SOURCE, ACTION)


def test_the_loader_executes_act_notebooks_only_under_notebooks(secrets_file: Path) -> None:
    for source in connectors.ConnectorSource:
        built = connectors.ConnectorLoader(DevFileSecretsProvider(secrets_file), source=source)
        assert built.executes_act_notebooks() is (source is connectors.ConnectorSource.NOTEBOOKS)


def test_the_api_and_the_worker_plan_with_the_same_file() -> None:
    api = API_COPY.read_bytes()
    assert api, "the API copy exists"
    assert WORKER_COPY.read_bytes() == api, "copy connectors/act_versions.py to the API unchanged"
