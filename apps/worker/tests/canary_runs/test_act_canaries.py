"""NB-037c: the dry-run canary round of an Act notebook version (the gate table's ``act``
row, docs/history/notebooks/NOTEBOOKS_BACKLOG.md section 5). Since NB-050 an action executes
through the PROD version of its Act notebook; every promotion, rollback and baseline
activation of such a version gets one round of CN-024's dry-run canary for its action, on a
canary entity, through the Act version PROD runs, recorded as ``notebook.canaries_run``. A
failure degrades the version as CN-024's did; a round that cannot run degrades nothing.

PROD is CN-024's in-process mock world (its PROD tenant with the demo suite), reached over
ASGI with the connectors' own tokens; every request is recorded. Synthetic data only.
"""

import json
import subprocess
import uuid
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from knots.notebook import sha256 as notebook_sha256
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from vibesoar_audit.writer import append_all
from vibesoar_connector_sdk import (
    ActionParams,
    ExecutionResult,
    PermanentConnectorError,
    RateLimitedError,
)
from vibesoar_connector_sdk.broker.broker import current_run_marks
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.connector_content import (
    AUDIT_DEGRADED,
    ConnectorActivationKind,
    ConnectorRunStatus,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_BASELINE_ACTIVATED,
    AUDIT_NOTEBOOK_DEGRADED,
    AUDIT_NOTEBOOK_PROMOTED_TO_PROD,
    AUDIT_NOTEBOOK_ROLLED_BACK,
)
from vibesoar_db import models as db
from vibesoar_db.engine import sync_engine
from vibesoar_db.rls import apply_system_scope, system_sessions
from vibesoar_mockworld.digest import world_digest
from vibesoar_policy.testing import canary_lookalike
from vibesoar_worker.canary.acts import (
    CANNOT_RUN,
    ActTarget,
    RuntimeActs,
    process_notebooks,
)
from vibesoar_worker.canary.connectors import Outcome
from vibesoar_worker.canary.notebooks import (
    AUDIT_NOTEBOOK_CANARIES,
    NotebookCanaries,
    is_notebook_storage,
)
from vibesoar_worker.connectors.notebooks import LoadedAct, NotebookRuntime

from .act_support import (
    CANARY_VALUES,
    CAPABILITIES,
    DEMO_VALUES,
    ISOLATE,
    ISOLATE_STORAGE,
    JUSTIFICATION,
    NO_CANARY,
    SHIPPED,
    SHIPPED_ISOLATE,
    STEM,
    Act,
    actions_posted,
    add_acts,
    build_prod,
    events,
    isolate_v2,
    loaded_runtime,
    needs_sandbox,
    never_hosts,
    never_sinks,
    prod_loader,
    status_of,
    switch_event,
    version_row,
)
from .conftest import Sessions, app_rw_sessions, throwaway_database
from .test_connector_canaries import Prod


@pytest.fixture
def prod() -> Prod:
    return build_prod()


@pytest.fixture
async def clean(owner: Sessions) -> Sessions:
    async with owner() as session, session.begin():
        await session.execute(
            delete(db.ConnectorVersion).where(db.ConnectorVersion.connector_id.contains("--"))
        )
    return owner


@dataclass
class Executor:
    """The connector of an Act version, as the canary calls it."""

    answer: ExecutionResult | Exception = field(
        default_factory=lambda: ExecutionResult(dry_run=True, targets=[], message="would act")
    )
    calls: list[tuple[str, ActionParams, bool, bool, str]] = field(default_factory=list)

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        self.calls.append(
            (action_id, params, dry_run, current_run_marks().testing, idempotency_key)
        )
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


@dataclass
class Acts:
    """The resolver: what this worker's PROD runtime says about the Act version."""

    answer: ActTarget | str
    asked: list[tuple[str, str, int]] = field(default_factory=list)

    async def __call__(self, source_id: str, action_id: str, version: int) -> ActTarget | str:
        self.asked.append((source_id, action_id, version))
        return self.answer


def running(executor: Executor, act: Act = SHIPPED_ISOLATE, version: int = 1) -> Acts:
    return Acts(ActTarget(act.notebook_id, version, act.sha256, executor))


def later(minutes: float) -> Callable[[], datetime]:
    return lambda: datetime.now(UTC) + timedelta(minutes=minutes)


def test_every_shipped_act_notebook_has_its_chain_and_its_action() -> None:
    assert len(SHIPPED) == 23
    assert len({a.action_id for a in SHIPPED}) == 23
    assert all(is_notebook_storage(a.storage) for a in SHIPPED)


async def test_the_baseline_round_dry_runs_every_act_notebook_and_prod_is_unchanged(
    clean: Sessions, sessions: Sessions, prod: Prod
) -> None:
    """As CN-024's baseline round of the 17 definitions: every action, on its canary
    entity, dry; now through the Act notebook versions PROD runs. Canaries only ever run
    dry: every write carried dryRun, and the world is as it was. One round per switch, also
    for a worker that starts again (no state in the process)."""
    await add_acts(clean, SHIPPED, AUDIT_NOTEBOOK_BASELINE_ACTIVATED)
    runtime = loaded_runtime(prod, SHIPPED)
    before = await world_digest(prod.world)

    rounds = await NotebookCanaries(sessions, acts=RuntimeActs(lambda: runtime)).run_due()

    assert sorted(r.switch.notebook_id for r in rounds) == sorted(a.notebook_id for a in SHIPPED)
    assert [r.switch.notebook_id for r in rounds if r.status is not ConnectorRunStatus.PASSED] == []
    outcomes = {a.action_id: a.outcome for r in rounds for a in r.actions}
    assert len(outcomes) == 23
    assert {a for a, o in outcomes.items() if o is Outcome.NO_CANARY_ENTITY} == NO_CANARY
    posted = actions_posted(prod)
    assert posted, "the native dry runs were sent"
    assert all(dry is True for _path, dry in posted)
    assert await world_digest(prod.world) == before
    recorded = await events(clean, AUDIT_NOTEBOOK_CANARIES)
    assert len(recorded) == 23
    assert all(e.payload["dryRunOnly"] is True for e in recorded)
    assert all(e.payload["kind"] == "act" for e in recorded)
    assert all(e.payload["flowRunIds"] == [] for e in recorded)
    text_of = json.dumps([e.payload for e in recorded])
    for value in CANARY_VALUES + DEMO_VALUES:
        assert value not in text_of, value
    assert await events(clean, AUDIT_NOTEBOOK_DEGRADED) == []
    for act in SHIPPED:
        assert await status_of(clean, act.storage) is ConnectorVersionStatus.IN_PROD
    restarted = loaded_runtime(prod, SHIPPED)
    assert await NotebookCanaries(sessions, acts=RuntimeActs(lambda: restarted)).run_due() == []


async def test_an_act_version_without_its_purity_proof_fails_and_is_degraded(
    clean: Sessions, sessions: Sessions, prod: Prod
) -> None:
    """CN-024's rule: a failed action canary degrades the version at once. Without its
    proof the broker refuses the native dry run and sends nothing."""
    await add_acts(clean, [SHIPPED_ISOLATE], AUDIT_NOTEBOOK_PROMOTED_TO_PROD)
    runtime = loaded_runtime(prod, [SHIPPED_ISOLATE], unproven=True)
    before = await world_digest(prod.world)

    [found] = await NotebookCanaries(sessions, acts=RuntimeActs(lambda: runtime)).run_due()

    assert found.status is ConnectorRunStatus.FAILED
    assert [(a.action_id, a.outcome, a.code) for a in found.actions] == [
        ("endpoint.isolate", Outcome.FAILED, "read_not_proven")
    ]
    assert prod.transport.requests == []
    assert await world_digest(prod.world) == before
    assert found.degraded
    assert await status_of(clean, ISOLATE_STORAGE) is ConnectorVersionStatus.DEGRADED
    [degraded] = await events(clean, AUDIT_NOTEBOOK_DEGRADED)
    assert degraded.aggregate_id == f"{ISOLATE}:1"
    assert degraded.payload["source"] == "canary"
    assert degraded.payload["kind"] == "act"
    assert degraded.payload["failedActions"] == ["endpoint.isolate"]
    assert degraded.payload["justification"] == JUSTIFICATION
    assert degraded.actor_id is None
    assert await events(clean, AUDIT_DEGRADED) == [], "a notebook, never connector.degraded"
    [event] = await events(clean, AUDIT_NOTEBOOK_CANARIES)
    assert (event.payload["status"], event.payload["degraded"]) == ("failed", True)
    assert event.payload["actions"] == [
        {"actionId": "endpoint.isolate", "outcome": "failed", "code": "read_not_proven"}
    ]


async def test_the_canary_asks_one_dry_run_on_canary_entities_only(
    clean: Sessions, sessions: Sessions
) -> None:
    await add_acts(clean, [SHIPPED_ISOLATE], AUDIT_NOTEBOOK_PROMOTED_TO_PROD)
    executor = Executor()
    acts = running(executor)

    [found] = await NotebookCanaries(sessions, acts=acts).run_due()

    assert acts.asked == [("defender-endpoint", "endpoint.isolate", 1)]
    [(action_id, params, dry_run, testing, key)] = executor.calls
    assert (action_id, dry_run, testing) == ("endpoint.isolate", True, True)
    targets = params.targets()
    assert targets
    assert all(canary_lookalike(t) for t in targets)
    raw = params.model_dump_json(by_alias=True)
    for value in DEMO_VALUES:
        assert value not in raw, value
    assert key.startswith("canary:")
    assert found.status is ConnectorRunStatus.PASSED
    assert [(a.outcome, a.code) for a in found.actions] == [(Outcome.WOULD_ACT, None)]
    [event] = await events(clean, AUDIT_NOTEBOOK_CANARIES)
    assert event.payload["notebookId"] == ISOLATE
    assert event.payload["actionId"] == "endpoint.isolate"
    assert event.payload["switch"] == "promotion"
    assert event.payload["dryRunOnly"] is True
    assert "canary-ws" not in json.dumps(event.payload), "no parameter in the round"


async def test_an_answer_that_is_not_a_dry_run_fails_and_degrades(
    clean: Sessions, sessions: Sessions
) -> None:
    await add_acts(clean, [SHIPPED_ISOLATE], AUDIT_NOTEBOOK_PROMOTED_TO_PROD)
    real = ExecutionResult(dry_run=False, targets=[], message="isolated")
    [found] = await NotebookCanaries(sessions, acts=running(Executor(real))).run_due()
    assert [(a.outcome, a.code) for a in found.actions] == [(Outcome.FAILED, "not_dry_run")]
    assert found.degraded
    assert await status_of(clean, ISOLATE_STORAGE) is ConnectorVersionStatus.DEGRADED


@pytest.mark.parametrize(
    ("error", "outcome", "degraded"),
    [
        (PermanentConnectorError("mock-world: HTTP 404 (refused)"), Outcome.ENTITY_UNKNOWN, False),
        (PermanentConnectorError("mock-world: HTTP 403 (refused)"), Outcome.ENTITY_REFUSED, False),
        (
            PermanentConnectorError("defender-endpoint: script refused: not_found"),
            Outcome.ENTITY_UNKNOWN,
            False,
        ),
        (PermanentConnectorError("mock-world: HTTP 401"), Outcome.FAILED, True),
        (PermanentConnectorError("mock-world: HTTP 404"), Outcome.FAILED, True),
        (RateLimitedError("mock-world: HTTP 429"), Outcome.FAILED, True),
    ],
)
async def test_a_failing_act_canary_degrades_as_a_connector_canary_did(
    clean: Sessions,
    sessions: Sessions,
    error: Exception,
    outcome: Outcome,
    degraded: bool,
) -> None:
    """The product's own answer about the canary entity passes (CN-024, CN-031). Anything
    else fails it and degrades the version: a rejected token, an outage."""
    await add_acts(clean, [SHIPPED_ISOLATE], AUDIT_NOTEBOOK_ROLLED_BACK)
    [found] = await NotebookCanaries(sessions, acts=running(Executor(error))).run_due()
    assert found.switch.switch.value == "rollback"
    assert [a.outcome for a in found.actions] == [outcome]
    assert found.status is (ConnectorRunStatus.FAILED if degraded else ConnectorRunStatus.PASSED)
    assert found.degraded is degraded
    expected = ConnectorVersionStatus.DEGRADED if degraded else ConnectorVersionStatus.IN_PROD
    assert await status_of(clean, ISOLATE_STORAGE) is expected
    assert len(await events(clean, AUDIT_NOTEBOOK_DEGRADED)) == (1 if degraded else 0)


async def test_a_kind_without_a_canary_entity_is_never_run_and_never_fails(
    clean: Sessions, sessions: Sessions
) -> None:
    policy = next(a for a in SHIPPED if a.action_id == "firewall.update_policy")
    await add_acts(clean, [policy], AUDIT_NOTEBOOK_PROMOTED_TO_PROD)
    executor = Executor()
    [found] = await NotebookCanaries(sessions, acts=running(executor, policy)).run_due()
    assert executor.calls == []
    assert found.status is ConnectorRunStatus.PASSED
    assert [a.outcome for a in found.actions] == [Outcome.NO_CANARY_ENTITY]


async def test_no_broker_for_the_version_fails_as_in_cn024(
    clean: Sessions, sessions: Sessions
) -> None:
    await add_acts(clean, [SHIPPED_ISOLATE], AUDIT_NOTEBOOK_PROMOTED_TO_PROD)
    acts = Acts(ActTarget(ISOLATE, 1, SHIPPED_ISOLATE.sha256, "egress_denied"))
    [found] = await NotebookCanaries(sessions, acts=acts).run_due()
    assert [(a.outcome, a.code) for a in found.actions] == [(Outcome.FAILED, "egress_denied")]
    assert found.degraded


@pytest.mark.parametrize("code", sorted(CANNOT_RUN))
async def test_a_round_that_cannot_run_is_an_error_and_degrades_nothing(
    clean: Sessions, sessions: Sessions, code: str
) -> None:
    await add_acts(clean, [SHIPPED_ISOLATE], AUDIT_NOTEBOOK_BASELINE_ACTIVATED)
    [found] = await NotebookCanaries(sessions, acts=Acts(code)).run_due()
    assert (found.status, found.error, found.actions) == (ConnectorRunStatus.ERROR, code, [])
    assert not found.degraded
    assert await status_of(clean, ISOLATE_STORAGE) is ConnectorVersionStatus.IN_PROD
    assert await events(clean, AUDIT_NOTEBOOK_DEGRADED) == []
    [event] = await events(clean, AUDIT_NOTEBOOK_CANARIES)
    assert (event.payload["status"], event.payload["error"]) == ("error", code)
    assert await NotebookCanaries(sessions, acts=Acts(code)).run_due() == [], "once per change"


async def test_a_stored_value_that_does_not_verify_is_an_error(
    clean: Sessions, sessions: Sessions
) -> None:
    row = version_row(SHIPPED_ISOLATE)
    not_the_hash_of_the_stored_value = "0" * 64
    row.compiled_sha256 = not_the_hash_of_the_stored_value
    async with clean() as session, session.begin():
        session.add(row)
        session.add(switch_event(AUDIT_NOTEBOOK_PROMOTED_TO_PROD, SHIPPED_ISOLATE))
    executor = Executor()
    acts = running(executor)
    [found] = await NotebookCanaries(sessions, acts=acts).run_due()
    assert (found.status, found.error) == (ConnectorRunStatus.ERROR, "compiled_refused")
    assert acts.asked == []
    assert not found.degraded


@pytest.mark.parametrize("code", ["record_pending", "hash_mismatch", "other_version_running"])
async def test_a_version_prod_does_not_run_waits_then_fails_and_is_degraded(
    clean: Sessions, sessions: Sessions, code: str
) -> None:
    """NB-026's rule for a notebook round: within the grace the round waits (the runtime's
    poll, the audit writer); past it the version does not run, which is its own fault."""
    await add_acts(clean, [SHIPPED_ISOLATE], AUDIT_NOTEBOOK_PROMOTED_TO_PROD)
    assert await NotebookCanaries(sessions, acts=Acts(code), now=later(4)).run_due() == []
    assert await events(clean, AUDIT_NOTEBOOK_CANARIES) == [], "no round yet"

    [found] = await NotebookCanaries(sessions, acts=Acts(code), now=later(6)).run_due()
    assert (found.status, found.error) == (ConnectorRunStatus.FAILED, f"not_loaded:{code}")
    assert found.actions == []
    assert found.degraded
    [degraded] = await events(clean, AUDIT_NOTEBOOK_DEGRADED)
    assert degraded.payload["notLoaded"] == code
    [event] = await events(clean, AUDIT_NOTEBOOK_CANARIES)
    assert (event.payload["dryRunOnly"], event.payload["actions"]) == (True, [])


async def test_another_value_under_the_same_number_is_never_judged_as_the_version(
    clean: Sessions, sessions: Sessions
) -> None:
    await add_acts(clean, [SHIPPED_ISOLATE], AUDIT_NOTEBOOK_PROMOTED_TO_PROD)
    executor = Executor()
    acts = Acts(ActTarget(ISOLATE, 1, "f" * 64, executor))
    assert await NotebookCanaries(sessions, acts=acts).run_due() == []
    assert executor.calls == []


async def test_a_switch_whose_act_version_left_prod_gets_no_round(
    clean: Sessions, sessions: Sessions
) -> None:
    async with clean() as session, session.begin():
        session.add(switch_event(AUDIT_NOTEBOOK_PROMOTED_TO_PROD, SHIPPED_ISOLATE, 3))
    acts = running(Executor())
    assert await NotebookCanaries(sessions, acts=acts).run_due() == []
    assert acts.asked == []


async def test_what_this_workers_runtime_runs_for_an_action(
    prod: Prod, monkeypatch: pytest.MonkeyPatch
) -> None:
    runtime = loaded_runtime(prod, [SHIPPED_ISOLATE])
    polls: list[bool] = []

    async def refresh() -> None:
        polls.append(True)

    monkeypatch.setattr(runtime, "refresh", refresh)
    acts = RuntimeActs(lambda: runtime)
    found = await acts("defender-endpoint", "endpoint.isolate", 1)
    assert isinstance(found, ActTarget)
    assert (found.notebook_id, found.version, found.compiled_sha256) == (
        ISOLATE,
        1,
        SHIPPED_ISOLATE.sha256,
    )
    assert found.executor is runtime.act_connector(
        runtime.acts[("defender-endpoint", "endpoint.isolate")]
    )
    assert polls, "no kernel host polls this runtime: the round polls it, as an action does"
    assert await acts("defender-endpoint", "endpoint.isolate", 2) == "other_version_running"
    assert await acts("defender-endpoint", "endpoint.release_isolation", 1) == "not_loaded"
    runtime.act_refused[("defender-office", "mail.purge")] = "record_pending"
    assert await acts("defender-office", "mail.purge", 1) == "record_pending"
    runtime.stopped = {"defender-endpoint"}
    assert await acts("defender-endpoint", "endpoint.isolate", 1) == "stopped"
    runtime.mode = "baseline"
    assert await acts("defender-endpoint", "endpoint.isolate", 1) == "not_on_notebooks"
    assert await RuntimeActs(lambda: "no_instance")("x", "y", 1) == "no_instance"


def test_without_a_runtime_the_deployment_says_why(monkeypatch: pytest.MonkeyPatch) -> None:
    from vibesoar_worker.connectors import notebooks as runtime_module

    monkeypatch.setattr(runtime_module, "current", lambda: None)
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "none")
    assert process_notebooks() == "no_instance"
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "http")
    monkeypatch.setenv("VIBESOAR_CONNECTOR_SOURCE", "content")
    assert process_notebooks() == "not_on_notebooks"


@pytest.fixture
def fresh() -> Iterator[str]:
    with throwaway_database("nb037c") as url:
        yield url


@pytest.fixture
async def fresh_sessions(fresh: str) -> AsyncIterator[Sessions]:
    makers = app_rw_sessions(fresh)
    yield makers
    await makers.kw["bind"].dispose()


def _git(repository: Path, *args: str) -> str:
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],  # noqa: S607 - git from the fixed PATH below
        cwd=repository,
        capture_output=True,
        check=True,
        env={
            "PATH": "/usr/bin:/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_AUTHOR_NAME": "Platform Admin",
            "GIT_AUTHOR_EMAIL": "admin1@privatbank.example",
            "GIT_COMMITTER_NAME": "Platform Admin",
            "GIT_COMMITTER_EMAIL": "admin1@privatbank.example",
        },
    )
    return done.stdout.decode().strip()


def commit_v2(tmp_path: Path, v2: Act) -> tuple[Path, str]:
    """admin1's commit of v2 in a content repository of its own."""
    repository = tmp_path / "content"
    target = repository / "capabilities" / "detection" / file_of(STEM)
    target.parent.mkdir(parents=True)
    target.write_bytes(v2.data)
    _git(repository, "init", "-q", "-b", "main")
    _git(repository, "add", "capabilities")
    _git(repository, "commit", "-q", "-m", "detection: act-defender-endpoint-endpoint-isolate v2")
    return repository, _git(repository, "rev-parse", "HEAD")


def promote(url: str, v1: Act, v2: Act, commit: str) -> str:
    """v1 the baseline in PROD, then v2 from ``commit`` through TEST into PROD by admin2,
    with its switch and its ``notebook.promoted_to_prod`` event, as NB-015 leaves them.
    The audit records are not chained yet (the audit writer runs later). Returns v2's
    activation id."""
    engine = sync_engine(url)
    try:
        with Session(engine) as s:
            first = version_row(v1)
            s.add(first)
            s.flush()
            s.add(
                db.ConnectorActivation(
                    id=uuid.uuid4(),
                    connector_id=ISOLATE_STORAGE,
                    version_id=first.id,
                    kind=ConnectorActivationKind.BASELINE,
                    activated_by="knots",
                    activated_at=datetime.now(UTC),
                )
            )
            s.add(switch_event(AUDIT_NOTEBOOK_BASELINE_ACTIVATED, v1))
            s.flush()
            append_all(s, role=None)
            now = datetime.now(UTC)
            second = db.ConnectorVersion(
                id=uuid.uuid4(),
                connector_id=ISOLATE_STORAGE,
                version=2,
                origin=ConnectorVersionOrigin.COMMIT,
                commit_sha=commit,
                content_sha256=notebook_sha256(v2.data),
                compiled=json.loads(v2.canonical),
                compiled_sha256=v2.sha256,
                script_hashes=[],
                schema_version=1,
                reads_changed=True,
                actions_changed=True,
                owner_approval_required=True,
                status=ConnectorVersionStatus.VALIDATED,
                author_id="admin1",
                contributor_ids=["admin1"],
                committed_at=now,
                synced_at=now,
            )
            s.add(second)
            s.flush()
            second.status = ConnectorVersionStatus.IN_TEST
            second.deployed_by, second.deployed_at = "admin1", now
            second.justification = JUSTIFICATION
            s.flush()
            first.status = ConnectorVersionStatus.RETIRED
            s.flush()
            second.status = ConnectorVersionStatus.IN_PROD
            second.promoted_by, second.promoted_at = "admin2", now
            activation = uuid.uuid4()
            s.add(
                db.ConnectorActivation(
                    id=activation,
                    connector_id=ISOLATE_STORAGE,
                    version_id=second.id,
                    from_version_id=first.id,
                    kind=ConnectorActivationKind.PROMOTE,
                    activated_by="admin2",
                    activated_at=now,
                )
            )
            s.add(switch_event(AUDIT_NOTEBOOK_PROMOTED_TO_PROD, v2, 2, str(activation)))
            s.commit()
    finally:
        engine.dispose()
    return str(activation)


def chain_the_audit_records(url: str) -> None:
    engine = sync_engine(url)
    try:
        with Session(engine) as s:
            append_all(s, role=None)
            s.commit()
    finally:
        engine.dispose()


@needs_sandbox
async def test_a_promoted_act_v2_gets_one_dry_run_round_through_the_version_prod_runs(
    tmp_path: Path, fresh: str, fresh_sessions: Sessions, prod: Prod
) -> None:
    """The gap NB-071 found (08-connectors: "the canary of endpoint.isolate v2 on the
    canary device stays a dry run"): admin2 promotes NB-051's isolate v2; PROD's runtime
    loads it once the switch's audit record is chained; the round runs v2's script on the
    canary device in the action sandbox, a dry run: v2 looks the machine up, the product
    knows no such machine (``entity_unknown``), and nothing is written.

    Until the audit writer has chained the switch's record PROD does not run v2, and the
    round waits (within the grace) instead of judging another version. Then v2 only looks
    the machine up: no write, no isolation, the world as it was. The round runs once per
    change, also after a restart: a new worker finds the round recorded."""
    v2 = isolate_v2(tmp_path)
    repository, commit = commit_v2(tmp_path, v2)
    activation = promote(fresh, SHIPPED_ISOLATE, v2, commit)
    runtime = NotebookRuntime(
        mode="prod",
        brokers=prod_loader(prod).notebook_broker,
        sink=never_sinks,
        host=never_hosts,
        notebooks_dir=CAPABILITIES,
        sessions=system_sessions(fresh_sessions.kw["bind"]),
        repository=repository,
    )
    acts = RuntimeActs(lambda: runtime)
    before = await world_digest(prod.world)
    try:
        assert await NotebookCanaries(fresh_sessions, acts=acts).run_due() == []
        assert runtime.act("defender-endpoint", "endpoint.isolate") == "record_pending"
        chain_the_audit_records(fresh)

        [found] = await NotebookCanaries(fresh_sessions, acts=acts).run_due()

        loaded = runtime.act("defender-endpoint", "endpoint.isolate")
        assert isinstance(loaded, LoadedAct)
        assert (loaded.version, loaded.script_form) == (2, True)
        assert (found.switch.notebook_id, found.switch.version) == (ISOLATE, 2)
        assert found.status is ConnectorRunStatus.PASSED
        assert [(a.action_id, a.outcome, a.code) for a in found.actions] == [
            ("endpoint.isolate", Outcome.ENTITY_UNKNOWN, "not_found")
        ]
        only_the_lookup = ["GET"]
        assert [m for m, _p, _d in prod.transport.requests] == only_the_lookup
        assert await world_digest(prod.world) == before
        async with fresh_sessions() as session:
            await apply_system_scope(session)
            [event] = list(
                await session.scalars(
                    select(db.OutboxEvent).where(
                        db.OutboxEvent.event_type == AUDIT_NOTEBOOK_CANARIES
                    )
                )
            )
        payload = event.payload
        assert (payload["notebookId"], payload["version"], payload["switch"]) == (
            ISOLATE,
            2,
            "promotion",
        )
        assert (payload["activationId"], payload["status"], payload["dryRunOnly"]) == (
            activation,
            "passed",
            True,
        )
        assert payload["actions"] == [
            {"actionId": "endpoint.isolate", "outcome": "entity_unknown", "code": "not_found"}
        ]
        for value in CANARY_VALUES + DEMO_VALUES:
            assert value not in json.dumps(payload), value
        restarted = NotebookCanaries(fresh_sessions, acts=RuntimeActs(lambda: runtime))
        assert await restarted.run_due() == []
        assert len(prod.transport.requests) == 1
    finally:
        await runtime.aclose()
