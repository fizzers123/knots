"""NB-023 on a scratch database: the candidate of a ``running`` read shadow is found in
``connector_shadow_runs`` and read at its commit, its counts close windows of 3 polls
on that row, the gate refuses a ``missing`` candidate without the promoter's
confirmation (``shadow_missing_unconfirmed``), and a shadow tick writes nothing to PROD
but Bronze rows of step ``shadow``."""

import json
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import replace
from pathlib import Path

import pytest
from knots.protocol import TickOperation
from knots.repository import LocalGitRepository
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine

from vibesoar_connector_sdk.broker.seal import Sealer
from vibesoar_connector_sdk.content import compile_definition
from vibesoar_contracts.config import RestorePrevious
from vibesoar_contracts.connector_content import (
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.enums import Role
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.layers import BronzeStep
from vibesoar_contracts.notebooks import (
    NotebookGateCheckName,
    NotebookGateRefusal,
    NotebookKind,
    NotebookPromote,
)
from vibesoar_db import models as db
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_layers.settings import BronzeSettings
from vibesoar_policy import Actor
from vibesoar_policy.connectors import ConnectorShadowRunFacts, ConnectorVersionFacts
from vibesoar_policy.model import FlowVersionFacts
from vibesoar_policy.notebooks import NotebookVersionFacts, notebook_promotion_allowed
from vibesoar_worker.connectors import shadow
from vibesoar_worker.connectors.shadow import ShadowRecorder, ShadowSettings
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.kernels.shadow import (
    CandidateRefusedError,
    CandidateSpec,
    NotebookShadows,
    SealingPort,
    load_candidate,
    running_candidates,
)
from vibesoar_worker.kernels.spec import KernelSpec
from vibesoar_worker.kernels.tick import TickPort, TickRequest, TickStatus

from .conftest import HostFactory, Sessions, fast_settings, needs_sandbox, system
from .shadow_support import (
    CONNECTORS,
    FILTERED,
    GRAPH_RECORD,
    NOW,
    SINCE,
    Notebook,
    Product,
    broker_for,
    commit_folder,
    native_world,
    write_folder,
)

pytestmark = needs_sandbox

XDR = "defender-xdr"
STORAGE_ID = "detection--bronze-defender-xdr"
AUTHOR = "admin1"
PROMOTER = Actor(user_id="admin2", roles=frozenset({Role.PLATFORM_ADMIN}), group_ids=frozenset())
TEST_SHA = "a3" * 32
JUSTIFICATION = "Narrow the Defender XDR alerts to recent ones (test)"
REQUESTS_SHA = "a4" * 32
EVENTS = TickRequest(TickOperation.EVENTS, since=SINCE.isoformat())
RESET = (
    "connector_loads",
    "connector_activations",
    "connector_shadow_runs",
    "connector_test_runs",
    "connector_scenario_runs",
    "connector_checks",
    "connector_versions",
)
"""The connector tables, emptied before a test writes its versions (as CN-021's tests)."""
PROD_TABLES = (
    "signals",
    "signal_flow_origins",
    "signal_intake_counters",
    "signal_source_cursors",
    "entities",
    "edges",
    "tickets",
    "outbox",
    "audit_log",
    "bronze_outcomes",
    "silver_records",
    "gold_records",
    "kernel_calls",
)


async def insert_versions(
    owner: Sessions, candidate: Notebook, commit: str
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    """The source's PROD connector definition, the candidate notebook ``in_test`` and its
    running read shadow against PROD: ``(prod id, candidate id, shadow run id)``. The rows
    are those the life cycle writes (NB-015), written as the owner; the candidate goes
    ``in_test`` as deploy-test does."""
    today = compile_definition((CONNECTORS / XDR / "connector.yaml").read_bytes())
    prod_id, candidate_id, run_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    async with owner() as session, session.begin():
        for table in RESET:
            await session.execute(text(f"ALTER TABLE {table} DISABLE TRIGGER USER"))
        await session.execute(text(f"TRUNCATE {', '.join(RESET)} CASCADE"))
        for table in RESET:
            await session.execute(text(f"ALTER TABLE {table} ENABLE TRIGGER USER"))
        now = (await session.execute(text("SELECT now()"))).scalar_one()
        common: dict[str, object] = {
            "script_hashes": [],
            "schema_version": 1,
            "reads_changed": False,
            "actions_changed": False,
            "owner_approval_required": False,
            "contributor_ids": [],
            "committed_at": now,
            "synced_at": now,
        }
        session.add(
            db.ConnectorVersion(
                id=prod_id,
                connector_id=XDR,
                version=1,
                origin=ConnectorVersionOrigin.BASELINE,
                commit_sha=None,
                content_sha256="b1" * 32,
                compiled=json.loads(today.canonical_json),
                compiled_sha256=today.sha256,
                status=ConnectorVersionStatus.IN_PROD,
                author_id="knots",
                **common,
            )
        )
        row = db.ConnectorVersion(
            id=candidate_id,
            connector_id=STORAGE_ID,
            version=2,
            origin=ConnectorVersionOrigin.COMMIT,
            commit_sha=commit,
            content_sha256=candidate.found.sha256,
            compiled=candidate.compiled_json,
            compiled_sha256=candidate.compiled_sha256,
            status=ConnectorVersionStatus.VALIDATED,
            author_id=AUTHOR,
            **common,
        )
        session.add(row)
        await session.flush()
        row.status = ConnectorVersionStatus.IN_TEST
        row.deployed_by = AUTHOR
        row.deployed_at = now
        row.justification = JUSTIFICATION
        await session.flush()
        session.add(
            db.ConnectorShadowRun(
                id=run_id,
                version_id=candidate_id,
                prod_version_id=prod_id,
                kind=ConnectorShadowKind.READ,
                status=ConnectorShadowStatus.RUNNING,
                started_at=now,
            )
        )
    return prod_id, candidate_id, run_id


async def shadow_runs(owner: Sessions, version_id: uuid.UUID) -> list[db.ConnectorShadowRun]:
    async with owner() as session:
        found = await session.scalars(
            select(db.ConnectorShadowRun)
            .where(db.ConnectorShadowRun.version_id == version_id)
            .order_by(db.ConnectorShadowRun.started_at)
        )
        return list(found)


async def table_counts(owner: Sessions, tables: tuple[str, ...]) -> dict[str, int]:
    counts: dict[str, int] = {}
    async with owner() as session:
        for name in tables:
            found = await session.scalar(text(f'SELECT count(*) FROM "{name}"'))  # noqa: S608 - a table name of the test's own list
            counts[name] = int(found or 0)
    return counts


async def bronze_steps(owner: Sessions) -> dict[str, int]:
    async with owner() as session:
        found = await session.execute(
            text("SELECT step::text, count(*) FROM bronze_events GROUP BY step")
        )
        return {str(step): int(n) for step, n in found}


def gate_facts(
    candidate: Notebook, commit: str, runs: list[db.ConnectorShadowRun]
) -> NotebookVersionFacts:
    """The facts NB-015 builds for an intake notebook, with the shadow runs as stored."""
    flow = FlowVersionFacts(
        author_id=AUTHOR,
        author_is_platform_admin=True,
        status=FlowVersionStatus.IN_TEST,
        commit_sha=commit,
        notebook_sha256=candidate.found.sha256,
        test_sha256=TEST_SHA,
        test_passed=True,
        tests_run=1,
        coverage_percent=100.0,
        contributor_ids=frozenset({AUTHOR}),
        contributors_are_admins=True,
        deployed_by=AUTHOR,
        clean_test_run=True,
    )
    connector = ConnectorVersionFacts(
        connector_id=XDR,
        version=2,
        status=ConnectorVersionStatus.IN_TEST,
        commit_sha=commit,
        content_sha256=candidate.found.sha256,
        author_id=AUTHOR,
        compiled_sha256=candidate.compiled_sha256,
        deployed_by=AUTHOR,
        promotable=True,
        prod_version=1,
        shadow_runs=tuple(
            ConnectorShadowRunFacts(
                run_id=str(r.id),
                kind=r.kind,
                status=r.status,
                prod_version=1,
                polls=r.polls,
                missing=r.missing_count,
            )
            for r in runs
        ),
    )
    return NotebookVersionFacts(
        notebook_id="detection/bronze-defender-xdr",
        kind=NotebookKind.BRONZE_INTAKE,
        version=2,
        commit_sha=commit,
        notebook_sha256=candidate.found.sha256,
        test_sha256=TEST_SHA,
        flow=flow,
        connector=connector,
        requests_sha256=REQUESTS_SHA,
        justification=JUSTIFICATION,
    )


def promote(facts: NotebookVersionFacts, runs: list[str], *, confirmed: bool) -> NotebookPromote:
    return NotebookPromote.model_validate(
        {
            "commitSha": facts.commit_sha,
            "notebookSha256": facts.notebook_sha256,
            "testSha256": facts.test_sha256,
            "requestsSha256": facts.requests_sha256,
            "reviewedShadowRunIds": runs,
            "missingConfirmed": confirmed,
            "justification": "Shadow reviewed: the filter drops older alerts on purpose.",
            "restorePrevious": RestorePrevious.ALLOWED,
        }
    )


@pytest.fixture
async def shadows_made() -> AsyncIterator[list[NotebookShadows]]:
    made: list[NotebookShadows] = []
    yield made
    for shadows in made:
        await shadows.aclose()
    shadow.install(None)


async def prod_host(
    make_host: HostFactory,
    prod: Notebook,
    product: Product,
    secrets_file: Path,
    sealer: Sealer,
    ports: list[SealingPort],
) -> KernelHost:
    broker = broker_for(prod.compiled, secrets_file, product, read_only=False)

    def port(_spec: KernelSpec, request: TickRequest) -> TickPort:
        found = SealingPort(prod.compiled, broker, sealer, request, step=BronzeStep.INTAKE)
        ports.append(found)
        return found

    host = make_host(prod.spec(1), ports=port)
    await host.start()
    return host


async def test_the_shadow_of_a_filtered_candidate_closes_windows_and_the_gate_asks_to_confirm(
    tmp_path: Path,
    make_host: HostFactory,
    new_engine: Callable[[], AsyncEngine],
    owner: Sessions,
    shadows_made: list[NotebookShadows],
) -> None:
    """The next window opens at once when one closes."""
    repo = tmp_path / "content"
    candidate = write_folder(
        repo / "capabilities", XDR, edit={"alerts_v2": FILTERED}, record={"alerts_v2": GRAPH_RECORD}
    )["bronze-defender-xdr"]
    commit = commit_folder(repo)
    prod = write_folder(tmp_path / "prod", XDR)["bronze-defender-xdr"]
    prod_id, candidate_id, first_run = await insert_versions(owner, candidate, commit)

    engine = new_engine()
    sessions = system(engine)
    sink = BronzeSealWriter(sessions, item_id=signal_id, settings=BronzeSettings(enabled=True))
    product, secrets_file = native_world(tmp_path)
    recorder = ShadowRecorder(ShadowSettings(timeout_seconds=60.0))
    shadow.install(recorder)
    shadows = NotebookShadows(
        recorder,
        brokers=lambda c, _proven: broker_for(c, secrets_file, product, read_only=True),
        sink=sink,
        settings=fast_settings(),
    )
    shadows_made.append(shadows)
    async with sessions() as session:
        found = await running_candidates(session)
        assert [(r.connector_id, r.version, r.prod_version_id) for r in found] == [
            (STORAGE_ID, 2, prod_id)
        ]
        await shadows.refresh(session, LocalGitRepository(repo))
    loaded = recorder.notebook_read_candidate(XDR)
    assert loaded is not None
    assert (loaded.version_id, loaded.prod_version_id) == (candidate_id, prod_id)

    ports: list[SealingPort] = []
    host = await prod_host(make_host, prod, product, secrets_file, Sealer(sink), ports)
    for _ in range(12):
        outcome = await host.tick("intake:defender-xdr", EVENTS, timeout=60)
        assert outcome.status is TickStatus.DONE
        shadow.after_tick(XDR, "events", SINCE, NOW, ports[-1].events)
        await recorder.drain()
        await recorder.flush(sessions)

    runs = await shadow_runs(owner, candidate_id)
    completed = [r for r in runs if r.status is ConnectorShadowStatus.COMPLETED]
    running = [r for r in runs if r.status is ConnectorShadowStatus.RUNNING]
    assert [r.id for r in completed] == [first_run]
    assert len(running) == 1
    done = completed[0]
    assert (done.polls, done.new_count, done.changed_count, done.error_count) == (3, 0, 0, 0)
    assert done.missing_count > 0
    assert done.same_count > 0
    assert done.prod_version_id == prod_id

    facts = gate_facts(candidate, commit, runs)
    preview = notebook_promotion_allowed(PROMOTER, facts)
    check = preview.check(NotebookGateCheckName.SHADOW)
    assert check.refusal is NotebookGateRefusal.SHADOW_MISSING_UNCONFIRMED
    reviewed = [str(first_run)]
    unconfirmed = notebook_promotion_allowed(
        PROMOTER, facts, promote(facts, reviewed, confirmed=False)
    )
    assert (
        unconfirmed.check(NotebookGateCheckName.SHADOW).refusal
        is NotebookGateRefusal.SHADOW_MISSING_UNCONFIRMED
    )
    confirmed = notebook_promotion_allowed(
        PROMOTER, facts, promote(facts, reviewed, confirmed=True)
    )
    assert confirmed.check(NotebookGateCheckName.SHADOW).passed


async def test_a_shadow_tick_creates_no_signal_entity_or_work_item(
    tmp_path: Path,
    make_host: HostFactory,
    new_engine: Callable[[], AsyncEngine],
    owner: Sessions,
    shadows_made: list[NotebookShadows],
) -> None:
    """The PROD tick's hook runs the candidate on every 4th tick. Nothing is delivered and
    nothing is sealed twice at ``intake``; every item the candidate read is sealed as
    ``shadow``."""
    engine = new_engine()
    sessions = system(engine)
    sink = BronzeSealWriter(sessions, item_id=signal_id, settings=BronzeSettings(enabled=True))
    product, secrets_file = native_world(tmp_path)
    prod = write_folder(tmp_path / "prod", XDR)["bronze-defender-xdr"]
    ports: list[SealingPort] = []
    host = await prod_host(make_host, prod, product, secrets_file, Sealer(sink), ports)
    outcome = await host.tick("intake:defender-xdr", EVENTS, timeout=60)
    assert outcome.status is TickStatus.DONE
    delivered = ports[-1].events
    assert delivered

    recorder = ShadowRecorder(ShadowSettings(timeout_seconds=60.0))
    shadow.install(recorder)
    shadows = NotebookShadows(
        recorder,
        brokers=lambda c, _proven: broker_for(c, secrets_file, product, read_only=True),
        sink=sink,
        settings=fast_settings(),
    )
    shadows_made.append(shadows)
    same = write_folder(tmp_path / "candidate", XDR)["bronze-defender-xdr"]
    await shadows.set_candidates(
        [CandidateSpec(uuid.uuid4(), uuid.uuid4(), same.spec(2), same.compiled)]
    )
    before = await table_counts(owner, PROD_TABLES)
    steps = await bronze_steps(owner)
    for _ in range(4):
        shadow.after_tick(XDR, "events", SINCE, NOW, delivered)
        await recorder.drain()
    reads, _ = recorder.pending()
    [counted] = reads.values()
    assert (counted.polls, counted.errors) == (1, 0)
    assert await table_counts(owner, PROD_TABLES) == before
    after = await bronze_steps(owner)
    assert after.get("intake") == steps.get("intake")
    assert after.get("shadow", 0) > steps.get("shadow", 0)
    ids = [signal_id(XDR, e.id) for e in delivered]
    async with owner() as session:
        shadowed = await session.scalar(
            text(
                "SELECT count(DISTINCT id) FROM bronze_events "
                "WHERE step = 'shadow' AND id = ANY(:ids) AND outcome IS NULL"
            ),
            {"ids": ids},
        )
    assert shadowed == len(set(ids))


async def test_a_candidate_whose_files_do_not_match_its_row_never_runs(
    tmp_path: Path, owner: Sessions, new_engine: Callable[[], AsyncEngine]
) -> None:
    repo = tmp_path / "content"
    candidate = write_folder(repo / "capabilities", XDR)["bronze-defender-xdr"]
    commit = commit_folder(repo)
    _, candidate_id, _ = await insert_versions(owner, candidate, commit)
    async with system(new_engine())() as session:
        [row] = [r for r in await running_candidates(session) if r.version_id == candidate_id]
    repository = LocalGitRepository(repo)
    assert (await load_candidate(repository, row)).version == 2
    for broken, code in (
        (replace(row, content_sha256="0" * 64), "hash_mismatch"),
        (replace(row, compiled_sha256="0" * 64), "compiled_mismatch"),
        (replace(row, connector_id=XDR), "not_a_notebook"),
    ):
        with pytest.raises(CandidateRefusedError) as refused:
            await load_candidate(repository, broken)
        assert refused.value.code == code
