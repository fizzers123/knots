"""NB-024 end to end on real kernels (``notebooks-baseline``, the shipped
``capabilities/detection``): the Defender XDR canary passes through an intake notebook,
its ``bronze_sealed`` step finding the broker's seal with the injected hash and the
intake's outcome; and a requests notebook's round answers its canary query through the
kernel host, every cited item sealed by the broker with step ``request``.

The mock world runs in process on the real clock (the canary's events carry real times)."""

import json
import shutil
import uuid
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import httpx
import pytest
from knots.protocol import TickOperation
from sqlalchemy import select, text

from vibesoar_connector_sdk import Connector, DevFileSecretsProvider
from vibesoar_connector_sdk.broker import EgressPolicy
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_connectors_mock import build_suite
from vibesoar_connectors_mock.devsecrets import ensure_dev_secrets
from vibesoar_connectors_mock.sources import SourceSuite, build_sources
from vibesoar_contracts.connector_content import ConnectorRunStatus
from vibesoar_contracts.content_tests import (
    CanaryRunStatus,
    CanaryStepName,
    CanaryStepStatus,
    CanaryTrigger,
)
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.layers import BronzeStep
from vibesoar_contracts.notebooks import AUDIT_NOTEBOOK_PROMOTED_TO_PROD
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope, system_sessions
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_layers.settings import BronzeSettings
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World as MockWorld
from vibesoar_mockworld.world import Worlds
from vibesoar_worker import connectors
from vibesoar_worker.canary.injector import SourceInjector
from vibesoar_worker.canary.notebooks import (
    NotebookCanaries,
    RequestOutcome,
    judge,
    query_kind_of,
    verify_stored,
)
from vibesoar_worker.canary.runner import CanaryRunner, CanarySettings
from vibesoar_worker.canary.sealed import NOTEBOOKS_BASELINE
from vibesoar_worker.canary.service import CanaryService
from vibesoar_worker.connectors.notebooks import NotebookConnector, NotebookRuntime, start_host
from vibesoar_worker.detection.signals import SignalCorrelator
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.kernels.tick import Query, TickOutcome, TickRequest
from vibesoar_worker.signals.intake import IntakeSettings, SignalIntake

from .conftest import FakeEngine, Sessions, World, add_flow_version
from .test_canary import definition
from .test_notebook_canaries import REQUESTS, REQUESTS_STORAGE, add_notebook, switch

ROOT: Final = Path(__file__).resolve().parents[4]
WORLD_URL: Final = "http://mock-world"
XDR: Final = "defender-xdr"


def _sandbox() -> bool:
    try:
        from knots.sandbox import landlock_abi

        return landlock_abi() >= 6
    except (OSError, ImportError):
        return False


pytestmark = pytest.mark.skipif(not _sandbox(), reason="kernels need Landlock ABI 6")


@dataclass
class Live:
    sources: SourceSuite
    loader: connectors.ConnectorLoader
    runtime: NotebookRuntime
    host: KernelHost


@pytest.fixture
async def live(tmp_path: Path, sessions: Sessions) -> AsyncIterator[Live]:
    secrets_file = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(secrets_file)
    ensure_world_secrets(secrets_file, tmp_path / "admin.json")
    sources = build_sources(generate=False, scheduled_outages=False)
    worlds = Worlds(MockWorld("prod", build_suite(), sources, "inventory", "off"))
    app = create_app(
        MockWorldSettings(),
        secrets_provider=DevFileSecretsProvider(secrets_file),
        admin_secrets=DevFileSecretsProvider(tmp_path / "admin.json"),
        worlds=worlds,
    )
    capabilities = tmp_path / "capabilities"
    shutil.copytree(ROOT / "capabilities" / "detection", capabilities / "detection")
    shutil.copy(ROOT / "capabilities" / "ruff.toml", capabilities / "ruff.toml")
    engine = sessions.kw["bind"]
    system = system_sessions(engine)
    holder: list[connectors.ConnectorLoader] = []

    async def host(runtime: NotebookRuntime) -> KernelHost:
        return await start_host(runtime, None)

    runtime = NotebookRuntime(
        mode="baseline",
        brokers=lambda compiled: holder[0].notebook_broker(compiled),
        sink=lambda: BronzeSealWriter(
            system, item_id=signal_id, settings=BronzeSettings(enabled=True)
        ),
        host=host,
        notebooks_dir=capabilities,
        sessions=system,
        candidate_brokers=lambda compiled, proven: holder[0].candidate_broker(compiled, proven),
    )
    loader = connectors.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=connectors.ConnectorSource.NOTEBOOKS_BASELINE,
        base_url=WORLD_URL,
        baseline_dir=ROOT / "connectors",
        egress=EgressPolicy(["mock-world"]),
        transport=httpx.ASGITransport(app=app),
        notebooks_dir=capabilities,
        notebooks=runtime,
    )
    holder.append(loader)
    started = await runtime.ensure_started()
    assert started is not None
    try:
        yield Live(sources, loader, runtime, started)
    finally:
        await runtime.aclose()


def load_compiled(source_id: str) -> CompiledDefinition:
    from vibesoar_connector_sdk.content import read_directory

    compilation = read_directory(ROOT / "connectors" / source_id).compile()
    row = db.ConnectorVersion(
        compiled=json.loads(compilation.canonical_json), compiled_sha256=compilation.sha256
    )
    found = verify_stored(row, source_id)
    assert found is not None
    return found


def xdr(loader: connectors.ConnectorLoader) -> Connector:
    return loader.sources()[connectors.SOURCE_ORDER.index(XDR)]


async def test_the_defender_xdr_canary_passes_bronze_sealed_through_an_intake_notebook(
    owner: Sessions, sessions: Sessions, live: Live
) -> None:
    await add_flow_version(owner, XDR, 1, status=FlowVersionStatus.IN_PROD)
    source = xdr(live.loader)
    assert isinstance(source, NotebookConnector)
    mocks: Mapping[str, Connector] = {s.connector_id: s for s in live.sources.all()}
    intake = SignalIntake(
        sessions,
        {XDR: source},
        correlator=SignalCorrelator(sessions),
        settings=IntakeSettings(breaker_failures=1000, read_timeout_seconds=20),
        bronze=BronzeSettings(enabled=True),
    )
    runner = CanaryRunner(
        sessions,
        SourceInjector(mocks),
        settings=CanarySettings(timeout_seconds=60),
        connector_source=NOTEBOOKS_BASELINE,
    )
    world = World(
        sessions, live.sources, intake, FakeEngine(), runner, CanaryService(sessions, runner)
    )

    run = await runner.run(
        definition(XDR), CanaryTrigger.PROMOTION, version=1, pump=world.pump, poll_seconds=0.2
    )

    steps = {s.name: s for s in run.steps}
    assert run.status is CanaryRunStatus.PASSED, run.steps
    sealed = steps[CanaryStepName.BRONZE_SEALED]
    assert (sealed.status, sealed.message) == (
        CanaryStepStatus.PASSED,
        "1 item(s) sealed, hash ok, emitted",
    )
    assert steps[CanaryStepName.BRONZE_RECORDED].status is CanaryStepStatus.PASSED
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        found = list(
            await session.execute(
                select(db.BronzeEvent.step, db.BronzeEvent.outcome).where(
                    db.BronzeEvent.id.in_(
                        [signal_id(XDR, e) for e in definition(XDR).event_ids(uuid.UUID(run.id))]
                    )
                )
            )
        )
    assert found
    assert all(step is BronzeStep.INTAKE and outcome is None for step, outcome in found), (
        "only the broker's seals, no second Bronze row of the intake"
    )


async def test_a_requests_notebook_round_answers_its_canary_query_on_a_real_kernel(
    owner: Sessions, sessions: Sessions, live: Live
) -> None:
    """The mock world does not know the canary laptop: its own 404, and the canary passes.
    On the same kernel, the answered path: a query the product answers is judged
    request_answered, every cited id sealed with step request."""
    await add_notebook(owner, REQUESTS_STORAGE, "defender-endpoint")
    await switch(owner, AUDIT_NOTEBOOK_PROMOTED_TO_PROD, REQUESTS)

    async def ask(kernel_id: str, request: TickRequest) -> TickOutcome | None:
        return await live.host.tick(kernel_id, request)

    [result] = await NotebookCanaries(sessions, ask=ask).run_due()

    [canary] = result.requests
    assert (canary.query_kind, canary.outcome, canary.code) == (
        "alerts",
        RequestOutcome.ENTITY_UNKNOWN,
        "product_refused",
    ), canary
    assert result.status is ConnectorRunStatus.PASSED
    assert not result.degraded

    compiled_kind = query_kind_of(load_compiled("defender-endpoint"), "defender-endpoint", "device")
    assert compiled_kind is not None
    tick = await live.host.tick(
        "requests:defender-endpoint",
        TickRequest(
            TickOperation.QUERY, query=Query("device", {"deviceId": "device:laptop-zh-0412"})
        ),
    )
    verdict, code, records, refs = judge(compiled_kind, tick)
    assert (verdict, code) == (RequestOutcome.REQUEST_ANSWERED, None)
    assert records >= 1
    assert refs
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        cited = set(
            await session.scalars(
                select(db.BronzeEvent.step).where(
                    db.BronzeEvent.id.in_([uuid.UUID(r) for r in refs])
                )
            )
        )
    assert cited == {BronzeStep.REQUEST}
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        steps = set(
            await session.scalars(
                text(
                    "SELECT DISTINCT step::text FROM bronze_events "
                    "WHERE source_id = 'defender-endpoint' AND received_at > :since"
                ).bindparams(since=datetime(2026, 1, 1, tzinfo=UTC))
            )
        )
    assert steps <= {"request"}, "a canary query seals as every query does"
    payload = json.dumps(result.requests[0].as_json())
    assert "canary-ws-01" not in payload
    assert str(uuid.UUID(int=0)) not in payload
