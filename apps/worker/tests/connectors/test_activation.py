"""CN-021: the worker loads the active versions of ``connector_activations``, verifies
them in the process, swaps them behind the runner, refuses (and degrades) what does not
verify, honours the emergency stop, and runs the read and plan shadows of a candidate."""

from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from prometheus_client import REGISTRY, generate_latest
from sqlalchemy import Engine

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connector_sdk.kinds import action_kind
from vibesoar_connectors_mock.examples import EXAMPLE_ACTION_PARAMS
from vibesoar_contracts.connector_content import (
    AUDIT_BASELINE_ACTIVATED,
    AUDIT_LOAD_REFUSED,
    AUDIT_LOADED,
    ConnectorLoadRefusal,
    ConnectorLoadStatus,
    ConnectorRole,
    ConnectorRunStatus,
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorTestEnvironment,
    ConnectorVersionStatus,
)
from vibesoar_worker.connectors import ConnectorNotLoadedError, activation, shadow
from vibesoar_worker.connectors.shadow import ShadowSettings, compare_events

from .activation_support import (
    JUSTIFICATION,
    Repo,
    World,
    baseline_files,
    database,
    owner_engine,
    reset,
)
from .support import NOW, Recorder, world_transport_for

SINCE = NOW - timedelta(days=3)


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
    """A fresh PROD world whose sources publish (recorded at the product)."""
    return Recorder(world_transport_for(secrets_file, tmp_path, generate=True))


@pytest.fixture(autouse=True)
def no_process_runtime() -> Iterator[None]:
    activation.install(None)
    yield
    activation.install(None)


def edited(connector_id: str, old: str, new: str) -> dict[str, bytes]:
    files = baseline_files(connector_id)
    text = files["connector.yaml"].decode()
    assert old in text
    files["connector.yaml"] = text.replace(old, new, 1).encode()
    return files


def same_as_baseline(connector_id: str) -> dict[str, bytes]:
    """A new commit whose compiled value equals the baseline's (only a comment differs)."""
    files = baseline_files(connector_id)
    files["connector.yaml"] = files["connector.yaml"] + b"# reviewed again (test)\n"
    return files


async def test_baseline_loads_verified_and_calls_the_product(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    xdr = world.baseline("defender-xdr")
    mde = world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock)
    try:
        endpoint = runtime.connector("defender-endpoint", ConnectorRole.CONNECTOR)
        description = await endpoint.describe()
        assert {s.id for s in description.actions} >= {"endpoint.isolate"}
        assert (await endpoint.health()).state.value == "ok"
        source = runtime.connector("defender-xdr", ConnectorRole.SOURCE)
        assert await source.fetch_events(SINCE)
        assert runtime.loaded_versions() == {"defender-endpoint": 1, "defender-xdr": 1}
        assert runtime.version_of("defender-endpoint") is not None
        assert runtime.unavailable() == []
    finally:
        await runtime.aclose()
    loads = world.loads()
    assert {(r.connector_id, r.status) for r in loads} == {
        ("defender-xdr", ConnectorLoadStatus.LOADED),
        ("defender-endpoint", ConnectorLoadStatus.LOADED),
    }
    assert all(r.last_seen_at >= r.loaded_at for r in loads)
    runs = world.test_runs()
    assert {(r.version_id, r.environment, r.status) for r in runs} == {
        (xdr.id, ConnectorTestEnvironment.PROD, ConnectorRunStatus.PASSED),
        (mde.id, ConnectorTestEnvironment.PROD, ConnectorRunStatus.PASSED),
    }
    assert all(r.process_instance == "worker:test:1" and r.tests_total > 0 for r in runs)
    loaded = world.events(AUDIT_LOADED)
    assert len(loaded) == 2
    assert all(e.aggregate_type == "connector_version" for e in loaded)
    metrics = generate_latest(REGISTRY).decode()
    assert 'knots_connector_version_info{connector="defender-xdr",version="1"} 1.0' in metrics


async def test_a_promotion_swaps_the_version_and_a_call_in_progress_keeps_its_own(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    """The version an earlier call started on still answers: it is never torn down."""
    v1 = world.baseline("defender-xdr")
    world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock)
    try:
        source = runtime.connector("defender-xdr", ConnectorRole.SOURCE)
        assert await source.fetch_events(SINCE)
        before = runtime.slot("defender-xdr").loaded
        assert before is not None
        v2 = world.candidate(
            "defender-xdr", 2, edited("defender-xdr", "pageSize: 500", "pageSize: 250")
        )
        world.promote(v2, v1)
        await runtime.poll()
        after = runtime.slot("defender-xdr").loaded
        assert after is not None
        assert after.definition.version == 2
        assert runtime.version_of("defender-xdr") is not None
        assert await before.connectors[ConnectorRole.SOURCE].fetch_events(SINCE)
        with activation.recording_read() as read:
            assert await source.fetch_events(SINCE)
        assert read.version is not None
        assert read.version.version == 2
        assert read.request_name == "alerts_v2"
    finally:
        await runtime.aclose()
    assert {
        (r.version_id, r.status) for r in world.loads() if r.connector_id == "defender-xdr"
    } == {
        (v1.id, ConnectorLoadStatus.LOADED),
        (v2.id, ConnectorLoadStatus.LOADED),
    }
    loaded = [e for e in world.events(AUDIT_LOADED) if e.aggregate_id == "defender-xdr:2"]
    assert len(loaded) == 1
    assert loaded[0].payload["fromVersion"] == 1
    assert loaded[0].payload["justification"] == JUSTIFICATION


async def test_a_tampered_compiled_value_is_refused_and_the_version_degraded(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    """The tamper is SQL as the owner, after the promotion recorded the hash. The process
    keeps what it had, and a refused version is not retried."""
    v1 = world.baseline("defender-xdr")
    world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock)
    try:
        await runtime.ensure_started()
        v2 = world.candidate(
            "defender-xdr", 2, edited("defender-xdr", "pageSize: 500", "pageSize: 250")
        )
        world.promote(v2, v1)
        world.tamper(v2)
        await runtime.poll()
        kept = runtime.slot("defender-xdr").loaded
        assert kept is not None
        assert kept.definition.version == 1
        await runtime.poll()
    finally:
        await runtime.aclose()
    assert world.get(v2.id).status is ConnectorVersionStatus.DEGRADED
    refused = [r for r in world.loads() if r.version_id == v2.id]
    assert [(r.status, r.refusal) for r in refused] == [
        (ConnectorLoadStatus.REFUSED, ConnectorLoadRefusal.HASH_MISMATCH)
    ]
    events = world.events(AUDIT_LOAD_REFUSED)
    assert len(events) == 1
    assert events[0].payload["degraded"] is True
    assert events[0].payload["keptVersion"] == 1
    assert "Tampered" not in str(events[0].payload)


async def test_a_version_whose_replay_fails_in_the_process_is_refused(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    v1 = world.baseline("defender-xdr")
    world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock)
    try:
        await runtime.ensure_started()
        broken = edited("defender-xdr", "kind: /@knots.event/kind", "kind: /@knots.event/nothing")
        v2 = world.candidate("defender-xdr", 2, broken)
        world.promote(v2, v1)
        await runtime.poll()
        assert runtime.loaded_versions()["defender-xdr"] == 1
    finally:
        await runtime.aclose()
    assert world.get(v2.id).status is ConnectorVersionStatus.DEGRADED
    [load] = [r for r in world.loads() if r.version_id == v2.id]
    assert load.refusal is ConnectorLoadRefusal.REPLAY_FAILED
    [run] = [r for r in world.test_runs() if r.version_id == v2.id]
    assert run.status is ConnectorRunStatus.FAILED
    assert run.environment is ConnectorTestEnvironment.PROD
    assert run.failed_test_ids


async def test_a_new_activation_waits_for_its_audit_record(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    world.baseline("defender-xdr", record=False)
    world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock, grace=600)
    try:
        await runtime.ensure_started()
        assert "defender-xdr" not in runtime.loaded_versions()
        assert runtime.unavailable() == ["connector_unavailable:defender-xdr"]
    finally:
        await runtime.aclose()
    assert {r.connector_id for r in world.loads()} == {"defender-endpoint"}
    assert world.events(AUDIT_LOAD_REFUSED) == []


async def test_a_record_still_in_the_outbox_waits_and_degrades_nothing(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    """CN-040, the start-up race of the demo reset: the baseline was activated before the
    stack started, so its record is older than the grace but not chained yet. The other
    baseline chains every record of the outbox; once the audit writer chains this one, the
    version loads."""
    world.baseline("defender-endpoint")
    xdr = world.baseline("defender-xdr", record=False)
    world.pending_record(AUDIT_BASELINE_ACTIVATED, xdr)
    runtime = world.runtime(secrets_file, mock, grace=0.0)
    try:
        await runtime.ensure_started()
        assert "defender-xdr" not in runtime.loaded_versions()
        assert world.events(AUDIT_LOAD_REFUSED) == []
        assert world.get(xdr.id).status is ConnectorVersionStatus.IN_PROD
        world.chain()
        await runtime.poll()
        assert runtime.loaded_versions()["defender-xdr"] == 1
    finally:
        await runtime.aclose()
    assert world.events(AUDIT_LOAD_REFUSED) == []


async def test_a_switch_without_its_own_audit_record_is_refused(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    """CN-040: an activation row that app_rw could insert (a "rollback" to a version that
    has an older record of its own) never borrows that older record: v1 is not loaded on an
    earlier record."""
    v1 = world.baseline("defender-xdr")
    world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock)
    try:
        await runtime.ensure_started()
        v2 = world.candidate(
            "defender-xdr", 2, edited("defender-xdr", "pageSize: 500", "pageSize: 250")
        )
        world.promote(v2, v1)
        await runtime.poll()
        assert runtime.loaded_versions()["defender-xdr"] == 2
        world.switch_without_record(v1, v2)
        await runtime.poll()
        kept = runtime.slot("defender-xdr").loaded
        assert kept is not None
        assert kept.definition.version == 2
    finally:
        await runtime.aclose()
    events = world.events(AUDIT_LOAD_REFUSED)
    assert [
        (e.payload["version"], e.payload["check"], e.payload["keptVersion"]) for e in events
    ] == [(1, "record_missing", 2)]


async def test_a_rollback_loads_the_version_it_restores(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    """LY-040 (found by the e2e run): the rollback's record is on the version it leaves and
    names the restored version's hash as ``toCompiledSha256``; bound to its own record
    (CN-040), the switch was refused as ``record_missing`` and the broken version stayed.
    While its record is still in the outbox, the runtime waits and refuses nothing."""
    v1 = world.baseline("defender-xdr")
    world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock)
    try:
        await runtime.ensure_started()
        v2 = world.candidate(
            "defender-xdr", 2, edited("defender-xdr", "pageSize: 500", "pageSize: 250")
        )
        world.promote(v2, v1)
        await runtime.poll()
        assert runtime.loaded_versions()["defender-xdr"] == 2
        world.rollback(v1, v2, pending=True)
        await runtime.poll()
        assert runtime.loaded_versions()["defender-xdr"] == 2
        assert world.events(AUDIT_LOAD_REFUSED) == []
        world.chain()
        await runtime.poll()
        assert runtime.loaded_versions()["defender-xdr"] == 1
    finally:
        await runtime.aclose()
    assert world.events(AUDIT_LOAD_REFUSED) == []


async def test_nothing_activated_is_never_called_and_never_falls_back(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    """Before anything is activated, a registry is built again later; once initialised,
    the connector is described but not callable."""
    runtime = world.runtime(secrets_file, mock)
    try:
        endpoint = runtime.connector("defender-endpoint", ConnectorRole.CONNECTOR)
        with pytest.raises(ConnectorNotLoadedError, match="not_initialised"):
            await endpoint.describe()
        with pytest.raises(ConnectorNotLoadedError, match="no_version"):
            await endpoint.health()
        assert runtime.unavailable() == [
            "connector_unavailable:defender-endpoint",
            "connector_unavailable:defender-xdr",
        ]
        world.baseline("defender-xdr")
        await runtime.poll()
        description = await endpoint.describe()
        assert description.actions == []
        with pytest.raises(ConnectorNotLoadedError, match="connector_unavailable"):
            await endpoint.execute(
                "endpoint.isolate",
                action_kind("endpoint.isolate").params_model.model_validate(
                    EXAMPLE_ACTION_PARAMS["endpoint.isolate"]
                ),
                dry_run=True,
                idempotency_key="cn021-test-1",
            )
    finally:
        await runtime.aclose()
    assert [w.path for w in mock.seen if "/mde/" in w.path] == []


async def test_an_emergency_stop_stops_every_call_until_resumed(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    """Nothing reaches the product while stopped, and the readiness warnings stay empty:
    this is not the process's runtime."""
    world.baseline("defender-xdr")
    mde = world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock)
    try:
        endpoint = runtime.connector("defender-endpoint", ConnectorRole.CONNECTOR)
        assert (await endpoint.health()).state.value == "ok"
        stop_id = world.stop("defender-endpoint", mde)
        await runtime.poll()
        seen = len(mock.seen)
        with pytest.raises(ConnectorNotLoadedError, match="connector_stopped"):
            await endpoint.health()
        assert len(mock.seen) == seen
        assert activation.readiness_warnings() == []
        assert runtime.unavailable() == ["connector_unavailable:defender-endpoint"]
        world.resume("defender-endpoint", mde, stop_id)
        await runtime.poll()
        assert (await endpoint.health()).state.value == "ok"
    finally:
        await runtime.aclose()


def test_compare_events_by_id_with_field_names_only() -> None:
    def event(event_id: str, **payload: str) -> ConnectorEvent:
        return ConnectorEvent(id=event_id, kind="alert", occurred_at=NOW, payload=dict(payload))

    found = compare_events(
        [event("a", severity="high"), event("b", title="x"), event("c")],
        [event("a", severity="high"), event("b", title="y", **{"@odata.type": "z"}), event("d")],
    )
    assert (found.same, found.changed, found.new, found.missing) == (1, 1, 1, 1)
    assert found.changed_fields == frozenset({"title", "payload"})


async def _poll_like_the_intake(
    runtime: activation.ActivationRuntime, polls: int
) -> list[ConnectorEvent]:
    source = runtime.connector("defender-xdr", ConnectorRole.SOURCE)
    items: list[ConnectorEvent] = []
    for _ in range(polls):
        started = NOW
        items = await source.fetch_events(SINCE)
        shadow.after_read("defender-xdr", SINCE, started, items)
        await runtime.shadows.drain()
        await runtime.flush()
    return items


async def test_read_shadow_of_an_unchanged_candidate_is_all_same_and_at_most_a_quarter_more(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    """The installed hooks reach this runtime's recorder. Without a candidate PROD reads
    alone; with one, every 4th poll shadows: exactly 25 % more reads, and the next window
    opens at once."""
    v1 = world.baseline("defender-xdr")
    world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock)
    activation.install(runtime)
    try:
        await runtime.ensure_started()
        seen = len(mock.seen)
        await _poll_like_the_intake(runtime, 1)
        pages = len([w for w in mock.seen[seen:] if w.path.endswith("/alerts_v2")])
        candidate = world.candidate("defender-xdr", 2, same_as_baseline("defender-xdr"))
        world.shadow(candidate, v1, ConnectorShadowKind.READ)
        await runtime.poll()
        assert runtime.shadows.read_candidate("defender-xdr") is not None
        seen = len(mock.seen)
        items = await _poll_like_the_intake(runtime, 12)
        assert items
        reads = [w for w in mock.seen[seen:] if w.path.endswith("/alerts_v2")]
    finally:
        await runtime.aclose()
    assert pages >= 1
    assert len(reads) == (12 + 3) * pages
    runs = [r for r in world.shadow_runs() if r.version_id == candidate.id]
    completed = [r for r in runs if r.status is ConnectorShadowStatus.COMPLETED]
    running = [r for r in runs if r.status is ConnectorShadowStatus.RUNNING]
    assert len(completed) == 1
    assert len(running) == 1
    done = completed[0]
    assert done.polls == 3
    assert done.same_count == 3 * len([e for e in items if e.occurred_at < NOW])
    assert (done.changed_count, done.new_count, done.missing_count, done.error_count) == (
        0,
        0,
        0,
        0,
    )
    assert done.prod_version_id == v1.id


async def test_read_shadow_of_a_candidate_that_maps_another_id_reports_new_and_missing(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    v1 = world.baseline("defender-xdr")
    world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock, shadow=ShadowSettings(every=4, min_polls=1))
    activation.install(runtime)
    try:
        await runtime.ensure_started()
        files = edited("defender-xdr", "id: /@knots.event/id", "id: /providerAlertId")
        candidate = world.candidate("defender-xdr", 2, files)
        world.shadow(candidate, v1, ConnectorShadowKind.READ)
        await runtime.poll()
        await _poll_like_the_intake(runtime, 4)
    finally:
        await runtime.aclose()
    [done] = [
        r
        for r in world.shadow_runs()
        if r.version_id == candidate.id and r.status is ConnectorShadowStatus.COMPLETED
    ]
    assert done.polls == 1
    assert done.new_count > 0
    assert done.missing_count > 0
    assert done.same_count == 0


async def test_a_failing_candidate_counts_an_error_and_never_touches_the_prod_poll(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    """PROD reads as always."""
    v1 = world.baseline("defender-xdr")
    world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock)
    activation.install(runtime)
    try:
        await runtime.ensure_started()
        files = edited("defender-xdr", "path: /alerts_v2", "path: /alerts_v2_missing")
        candidate = world.candidate("defender-xdr", 2, files)
        world.shadow(candidate, v1, ConnectorShadowKind.READ)
        await runtime.poll()
        items = await _poll_like_the_intake(runtime, 4)
        assert items
    finally:
        await runtime.aclose()
    [running] = [r for r in world.shadow_runs() if r.version_id == candidate.id]
    assert running.status is ConnectorShadowStatus.RUNNING
    assert (running.polls, running.error_count) == (0, 1)


async def test_plan_shadow_renders_the_candidate_and_never_sends_it(
    world: World, secrets_file: Path, mock: Recorder
) -> None:
    """The candidate is rendered, never sent to the product."""
    world.baseline("defender-xdr")
    v1 = world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock)
    activation.install(runtime)
    try:
        await runtime.ensure_started()
        files = edited(
            "defender-endpoint",
            '      parametersType: "{{ action.paramsType }}" # the kind\'s params model',
            '      parametersType: "{{ action.paramsType }}"\n      origin: knots',
        )
        candidate = world.candidate("defender-endpoint", 2, files)
        world.shadow(candidate, v1, ConnectorShadowKind.PLAN)
        await runtime.poll()
        params = action_kind("endpoint.isolate").params_model.model_validate(
            EXAMPLE_ACTION_PARAMS["endpoint.isolate"]
        )
        seen = len(mock.seen)
        assert shadow.observe_action("defender-endpoint", "endpoint.isolate", params) is True
        assert shadow.observe_action("defender-xdr", "endpoint.isolate", params) is False
        assert len(mock.seen) == seen
        await runtime.flush()
    finally:
        await runtime.aclose()
    [done] = [
        r
        for r in world.shadow_runs()
        if r.version_id == candidate.id and r.status is ConnectorShadowStatus.COMPLETED
    ]
    assert (done.plan_runs, done.plan_same, done.plan_render_errors) == (1, 0, 0)
    assert done.plan_differing == [{"requestName": "action", "part": "body_fields", "count": 1}]


def test_a_shadow_every_fewer_than_four_polls_is_refused() -> None:
    with pytest.raises(ValueError, match="greater than or equal to 4"):
        ShadowSettings(every=3)


async def test_the_intake_hands_its_reads_to_the_shadow_and_names_the_version(
    world: World, secrets_file: Path, mock: Recorder, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The intake's ``_fetch`` reads no table, so its session maker is never used."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from sqlalchemy.pool import NullPool

    from vibesoar_db.settings import sqlalchemy_url
    from vibesoar_layers.settings import BronzeSettings
    from vibesoar_worker.signals.intake import SignalIntake

    world.baseline("defender-xdr")
    world.baseline("defender-endpoint")
    runtime = world.runtime(secrets_file, mock)
    handed: list[tuple[str, int]] = []

    def hook(
        _self: object, source_id: str, _since: object, _started: object, items: list[object]
    ) -> bool:
        """Never reaches the poll: ``after_read`` never raises."""
        handed.append((source_id, len(items)))
        raise RuntimeError("a broken hook")

    engine = create_async_engine(sqlalchemy_url(world.database_url), poolclass=NullPool)
    world.engines.append(engine)
    try:
        intake = SignalIntake(
            async_sessionmaker(engine),
            {"defender-xdr": runtime.connector("defender-xdr", ConnectorRole.SOURCE)},
            now=lambda: NOW,
            bronze=BronzeSettings(enabled=False),
        )
        monkeypatch.setattr(shadow.ShadowRecorder, "after_read", hook)
        activation.install(runtime)
        items = await intake._fetch("defender-xdr", SINCE)
    except RuntimeError:
        pytest.fail("the read shadow hook raised into the PROD poll")
    finally:
        await runtime.aclose()
    assert items
    assert handed == [("defender-xdr", len(items))]
    version, request = intake._read_with["defender-xdr"]
    assert version is not None
    assert (version.version, request) == (1, "alerts_v2")


async def test_the_active_baseline_sends_what_content_baseline_sends(
    world: World, secrets_file: Path, tmp_path: Path
) -> None:
    """The cut-over changes no byte: the baseline as the active version (``content``)
    sends what the shipped baseline (``content-baseline``, equal to the golden wire log)
    sends, and answers the same."""
    from vibesoar_connector_sdk import Connector, DevFileSecretsProvider
    from vibesoar_worker import connectors

    from .activation_support import CONNECTORS
    from .support import EGRESS, WORLD_URL, Wire

    world.baseline("defender-xdr")
    world.baseline("defender-endpoint")
    params = action_kind("endpoint.isolate").params_model.model_validate(
        EXAMPLE_ACTION_PARAMS["endpoint.isolate"]
    )

    async def session(endpoint: Connector, xdr: Connector) -> list[object]:
        return [
            (await endpoint.health()).model_dump(mode="json"),
            (
                await endpoint.execute(
                    "endpoint.isolate", params, dry_run=True, idempotency_key="cn021-wire-1"
                )
            ).model_dump(mode="json"),
            [e.model_dump(mode="json") for e in await xdr.fetch_events(SINCE)],
        ]

    active_world = Recorder(world_transport_for(secrets_file, tmp_path, generate=True))
    runtime = world.runtime(secrets_file, active_world)
    try:
        active = await session(
            runtime.connector("defender-endpoint", ConnectorRole.CONNECTOR),
            runtime.connector("defender-xdr", ConnectorRole.SOURCE),
        )
    finally:
        await runtime.aclose()
    baseline_world = Recorder(world_transport_for(secrets_file, tmp_path, generate=True))
    built = connectors.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=connectors.ConnectorSource.CONTENT_BASELINE,
        base_url=WORLD_URL,
        baseline_dir=CONNECTORS,
        egress=EGRESS,
        transport=baseline_world,
    )
    suite = {getattr(c, "connector_id", ""): c for c in built.suite()}
    sources = {getattr(c, "connector_id", ""): c for c in built.sources()}
    shipped = await session(suite["defender-endpoint"], sources["defender-xdr"])

    def calls(recorded: Recorder) -> list[Wire]:
        """The active runtime replays the version in its own process first, but replay talks
        to an in-process world, never this one: what this world saw is the session only."""
        return list(recorded.seen)

    assert calls(active_world) == calls(baseline_world)
    assert active == shipped
    assert active[2], "the world published alerts to compare"
