"""AN-049: the worker degrades by configuration domain.

A job binds the domains it needs (``config.needs``). While a scoped domain (``sla``,
``compliance``, ``privacy``, ``insider``) has nothing loadable, only the jobs that need it
are refused (``config_unavailable``) and retried by the queue; every other job runs, with
the domain fenced off (a reader of it raises). A job whose needs are not declared needs
every domain. ``/readyz`` and the metrics name the domain that is down.
"""

import ast
import asyncio
from collections.abc import Awaitable, Callable, Iterator
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import cast
from uuid import uuid4

import procrastinate
import pytest
from procrastinate.job_context import JobContext
from procrastinate.jobs import Job
from procrastinate.retry import RetryStrategy
from procrastinate.testing import InMemoryConnector
from procrastinate.worker import Worker
from prometheus_client import REGISTRY, generate_latest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_compliance.config.active import active_compliance
from vibesoar_compliance.config.compiler import compile_baseline as compliance_baseline
from vibesoar_compliance.privacy.active import active_privacy
from vibesoar_compliance.privacy.compiler import compile_baseline as privacy_baseline
from vibesoar_contracts.config import ConfigDomainId, ConfigProcessKind
from vibesoar_policy.config.compiler import compile_baseline
from vibesoar_policy.config.domains import CompiledValue
from vibesoar_policy.config.insider.active import active_insider
from vibesoar_policy.config.insider.compiler import compile_baseline as insider_baseline
from vibesoar_policy.config.lint.active import active_lint
from vibesoar_policy.config.lint.compiler import compile_baseline as lint_baseline
from vibesoar_policy.config.sla.active import active_sla
from vibesoar_policy.config.sla.compiler import compile_baseline as sla_baseline
from vibesoar_worker.config import ConfigUnavailableError, WorkerConfigRuntime, retry
from vibesoar_worker.config.core.content import NoContent
from vibesoar_worker.config.core.loader import ConfigLoader
from vibesoar_worker.config.core.settings import ConfigRuntimeSettings
from vibesoar_worker.config.core.state import Availability, LoadedVersion, Snapshot
from vibesoar_worker.config.metrics import COLLECTOR
from vibesoar_worker.config.needs import NEEDS, needs_of
from vibesoar_worker.config.scope import SCOPED
from vibesoar_worker.health import HealthState, serve_health

BASE = compile_baseline()
RBAC = LoadedVersion(uuid4(), 4, BASE.sha256(), BASE, None)
LOADED = Snapshot(Availability.READY, RBAC)
WORKER = cast(Worker, object())
ROOT = Path(__file__).resolve().parents[4]

READERS: dict[ConfigDomainId, Callable[[], object]] = {
    ConfigDomainId.SLA: active_sla,
    ConfigDomainId.COMPLIANCE: active_compliance,
    ConfigDomainId.PRIVACY: active_privacy,
    ConfigDomainId.INSIDER: active_insider,
    ConfigDomainId.LINT: active_lint,
}
BASELINES: dict[ConfigDomainId, Callable[[], CompiledValue]] = {
    ConfigDomainId.SLA: sla_baseline,
    ConfigDomainId.COMPLIANCE: compliance_baseline,
    ConfigDomainId.PRIVACY: privacy_baseline,
    ConfigDomainId.INSIDER: insider_baseline,
    ConfigDomainId.LINT: lint_baseline,
}
NEEDS_SLA = "vibesoar.enrichment.enrich_ticket"
NEEDS_INSIDER = "vibesoar.insider.retention"
NEEDS_NOTHING = "vibesoar.layers.ship"
UNDECLARED = "vibesoar.tests.undeclared"
NEEDING: dict[ConfigDomainId, str] = {
    ConfigDomainId.SLA: NEEDS_SLA,
    ConfigDomainId.INSIDER: NEEDS_INSIDER,
    ConfigDomainId.COMPLIANCE: UNDECLARED,
    ConfigDomainId.PRIVACY: UNDECLARED,
    ConfigDomainId.LINT: UNDECLARED,
}
"""A task that needs each scoped domain. No worker job reads compliance, privacy or lint
(a test below walks the imports), so for those an undeclared job stands in: it needs every
domain."""
SCOPED_DOMAINS = sorted(SCOPED)
JOB_MODULES = 25
"""The worker's modules that register tasks (``silver_records.tasks`` included)."""


def _no_database() -> AbstractAsyncContextManager[AsyncSession]:
    raise ConnectionError("no database in this test")


class DomainLoader(ConfigLoader):
    """RBAC loaded (its own snapshot), the whole snapshot as the test sets it."""

    def __init__(self, snapshot: Snapshot, own: Snapshot = LOADED) -> None:
        super().__init__(
            sessions=_no_database,
            kind=ConfigProcessKind.WORKER,
            settings=ConfigRuntimeSettings(),
            content=NoContent(),
            instance="worker:domains:1",
            others=(),
        )
        self.current = snapshot
        self.own = own

    def snapshot(self) -> Snapshot:
        return self.current

    def own_snapshot(self) -> Snapshot:
        return self.own


def down(*domains: ConfigDomainId) -> Snapshot:
    """RBAC loaded, ``domains`` with an activation and nothing loadable."""
    return Snapshot(Availability.UNAVAILABLE, RBAC, None, (), domains)


def loaded(domain: ConfigDomainId) -> tuple[Snapshot, CompiledValue]:
    compiled = BASELINES[domain]()
    other = LoadedVersion(uuid4(), 2, compiled.sha256(), compiled, None, domain)
    return Snapshot(Availability.READY, RBAC, None, (other,)), compiled


def job_context(task_name: str, attempts: int = 0) -> JobContext:
    job = Job(
        id=1,
        queue="default",
        lock=None,
        queueing_lock=None,
        task_name=task_name,
        attempts=attempts,
    )
    return cast(JobContext, _Context(job))


@dataclass(frozen=True)
class _Context:
    """The part of procrastinate's ``JobContext`` the middleware reads."""

    job: Job


def _imported(app: procrastinate.App) -> procrastinate.App:
    retry.import_tasks(app)
    return app


async def run(
    runtime: WorkerConfigRuntime, task_name: str, body: Callable[[], object] | None = None
) -> object:
    async def job() -> object:
        return body() if body is not None else "ran"

    call: Callable[[], Awaitable[object]] = job
    return await runtime.middleware(call, job_context(task_name), WORKER)


def test_the_scoped_domains_are_the_apis() -> None:
    from vibesoar_api.config_runtime.scope import SCOPED as API_SCOPED

    assert set(API_SCOPED) == SCOPED


def test_every_task_of_the_worker_is_declared_and_nothing_else() -> None:
    from vibesoar_worker.app import app

    _imported(app)
    registered = set(app.tasks)
    assert set(NEEDS) == registered, "declare a new task in config/needs.py"
    assert all(needs <= SCOPED for needs in NEEDS.values())
    modules = {t.func.__module__ for t in app.tasks.values()}
    assert len([m for m in modules if m.startswith("vibesoar_worker.")]) == JOB_MODULES


def test_a_task_that_is_not_declared_needs_every_domain() -> None:
    assert needs_of(UNDECLARED) is None
    assert needs_of(None) is None
    assert needs_of(NEEDS_NOTHING) == frozenset()


def _modules() -> dict[str, Path]:
    found: dict[str, Path] = {}
    for src in [*ROOT.glob("packages/*/src"), *ROOT.glob("apps/*/src")]:
        for path in src.rglob("*.py"):
            parts = list(path.relative_to(src).with_suffix("").parts)
            if parts[-1] == "__init__":
                parts = parts[:-1]
            found[".".join(parts)] = path
    return found


def _imports(name: str, path: Path) -> set[str]:
    package = path.name == "__init__.py"
    out: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            out.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = name.split(".") if package else name.split(".")[:-1]
                base = base[: len(base) - (node.level - 1)]
                module = ".".join([*base, *([node.module] if node.module else [])])
            else:
                module = node.module or ""
            out.add(module)
            out.update(f"{module}.{a.name}" for a in node.names)
    return out


def test_no_worker_job_reaches_the_compliance_privacy_or_lint_readers() -> None:
    """Every import of every worker job, function-level ones included, walked over the
    workspace. The registry and the loaders bind every domain but read none, so the walk
    stops there."""
    from vibesoar_worker.app import app

    _imported(app)
    modules = _modules()
    graph = {name: _imports(name, path) & modules.keys() for name, path in modules.items()}
    stop = {
        "vibesoar_policy.config.domains",
        "vibesoar_worker.config",
        "vibesoar_worker.config.core.context",
        "vibesoar_worker.config.core.loader",
        "vibesoar_api.config_runtime",
        "vibesoar_api.config_runtime.core.context",
        "vibesoar_api.config_runtime.core.loader",
    }
    readers = {
        "vibesoar_compliance.config.active",
        "vibesoar_compliance.privacy.active",
        "vibesoar_policy.config.lint.active",
    }
    starts = {t.func.__module__ for t in app.tasks.values() if t.func.__module__ in modules}
    assert len(starts) == JOB_MODULES
    for start in starts:
        seen: set[str] = set()
        todo = [start]
        while todo:
            name = todo.pop()
            if name in seen:
                continue
            seen.add(name)
            if name in stop:
                continue
            todo.extend(graph.get(name, ()))
        assert not seen & readers, start


@pytest.mark.parametrize("domain", SCOPED_DOMAINS)
async def test_a_job_that_needs_the_domain_is_refused_and_one_that_does_not_runs(
    domain: ConfigDomainId,
) -> None:
    runtime = WorkerConfigRuntime(DomainLoader(down(domain)))
    with pytest.raises(ConfigUnavailableError) as refused:
        await run(runtime, NEEDING[domain])
    assert refused.value.domains == (domain,)
    assert refused.value.reason == "config_unavailable"
    assert await run(runtime, NEEDS_NOTHING) == "ran"
    other = NEEDS_INSIDER if domain is not ConfigDomainId.INSIDER else NEEDS_SLA
    assert await run(runtime, other) == "ran"
    assert runtime.ready(), "a scoped domain leaves the worker ready"


@pytest.mark.parametrize("domain", SCOPED_DOMAINS)
async def test_a_job_refused_for_the_domain_is_retried_by_the_queue(
    domain: ConfigDomainId,
) -> None:
    """Through procrastinate itself (the in-memory connector): the refused job goes back
    to ``todo`` with one more attempt and runs once the domain loads (the test clears
    its backoff by hand); the job that does
    not need the domain ran in the same pass."""
    loader = DomainLoader(down(domain))
    runtime = WorkerConfigRuntime(loader)
    connector = InMemoryConnector()
    queue = procrastinate.App(connector=connector)
    ran: list[str] = []

    @queue.task(name=NEEDING[domain], queue="q")
    async def needing() -> None:
        ran.append("needing")

    @queue.task(name=NEEDS_NOTHING, queue="q")
    async def other() -> None:
        ran.append("other")

    retry.install(queue)
    assert all(isinstance(t.retry_strategy, retry.RefusalRetry) for t in queue.tasks.values())
    async with queue.open_async():
        await needing.defer_async()
        await other.defer_async()
        await queue.run_worker_async(
            queues=["q"],
            wait=False,
            install_signal_handlers=False,
            listen_notify=False,
            worker_middleware=[runtime.middleware],
        )
        assert ran == ["other"]
        (job,) = [j for j in connector.jobs.values() if j["task_name"] == NEEDING[domain]]
        assert job["status"] == "todo"
        assert job["attempts"] == 1
        assert job["scheduled_at"] is not None, "retried after the backoff"

        job["scheduled_at"] = None
        loader.current = LOADED
        await queue.run_worker_async(
            queues=["q"],
            wait=False,
            install_signal_handlers=False,
            listen_notify=False,
            worker_middleware=[runtime.middleware],
        )
    assert ran == ["other", "needing"]
    assert job["status"] == "succeeded"


async def test_an_undeclared_job_is_refused_while_any_domain_is_down() -> None:
    for domain in ConfigDomainId:
        if domain is ConfigDomainId.RBAC:
            continue
        runtime = WorkerConfigRuntime(DomainLoader(down(domain)))
        with pytest.raises(ConfigUnavailableError) as refused:
            await run(runtime, UNDECLARED)
        assert refused.value.domains == (domain,)
    assert await run(WorkerConfigRuntime(DomainLoader(LOADED)), UNDECLARED) == "ran"


@pytest.mark.parametrize(
    "domain", [ConfigDomainId.CONNECTORS, ConfigDomainId.DETECTION, ConfigDomainId.RESPONSE]
)
async def test_an_unscoped_domain_down_refuses_every_job(domain: ConfigDomainId) -> None:
    runtime = WorkerConfigRuntime(DomainLoader(down(domain)))
    for task in (NEEDS_NOTHING, NEEDS_SLA, NEEDS_INSIDER):
        with pytest.raises(ConfigUnavailableError):
            await run(runtime, task)
    assert not runtime.ready()


async def test_rbac_down_refuses_every_job() -> None:
    unavailable = Snapshot(Availability.UNAVAILABLE)
    runtime = WorkerConfigRuntime(DomainLoader(down(ConfigDomainId.SLA), own=unavailable))
    with pytest.raises(ConfigUnavailableError) as refused:
        await run(runtime, NEEDS_NOTHING)
    assert refused.value.domains == (ConfigDomainId.RBAC,)
    assert not runtime.ready()


@pytest.mark.parametrize("domain", SCOPED_DOMAINS)
async def test_a_reader_raises_inside_a_job_while_its_domain_is_down(
    domain: ConfigDomainId,
) -> None:
    """The job declares nothing, yet reads the domain: it is refused (and retried), and
    the sources of before never decide."""
    runtime = WorkerConfigRuntime(DomainLoader(down(domain)))
    reader = READERS[domain]
    with pytest.raises(ConfigUnavailableError) as refused:
        await run(runtime, NEEDS_NOTHING, reader)
    assert refused.value.domains == (domain,)
    assert reader() is None, "outside a job the reader answers as before"


@pytest.mark.parametrize("domain", SCOPED_DOMAINS)
async def test_a_reader_reads_normally_when_its_domain_is_up(domain: ConfigDomainId) -> None:
    snapshot, compiled = loaded(domain)
    runtime = WorkerConfigRuntime(DomainLoader(snapshot))
    reader = READERS[domain]
    assert await run(runtime, NEEDS_NOTHING, reader) is compiled
    others = [READERS[d] for d in SCOPED_DOMAINS if d is not domain]
    assert await run(runtime, NEEDS_NOTHING, lambda: [r() for r in others]) == [None] * len(others)
    assert reader() is None, "nothing leaks out of the job"


@pytest.mark.parametrize("domain", SCOPED_DOMAINS)
async def test_another_domain_down_never_fences_a_loaded_one(domain: ConfigDomainId) -> None:
    snapshot, compiled = loaded(domain)
    other = next(d for d in SCOPED_DOMAINS if d is not domain)
    mixed = Snapshot(Availability.UNAVAILABLE, RBAC, None, snapshot.others, (other,))
    runtime = WorkerConfigRuntime(DomainLoader(mixed))
    assert await run(runtime, NEEDS_NOTHING, READERS[domain]) is compiled


def _job(attempts: int) -> Job:
    return job_context(NEEDS_SLA, attempts).job


def test_a_refusal_is_retried_with_a_capped_backoff_and_no_attempt_limit() -> None:
    strategy = retry.RefusalRetry(RetryStrategy(max_attempts=1), periodic=False)
    refusal = ConfigUnavailableError((ConfigDomainId.SLA,))
    waits = [retry.refusal_wait(n).total_seconds() for n in range(8)]
    assert waits == [5, 10, 20, 40, 80, 160, 300, 300]
    for attempts in (0, 1, 50, 10_000):
        assert strategy.get_retry_decision(exception=refusal, job=_job(attempts)) is not None


def test_every_other_error_goes_to_the_tasks_own_strategy() -> None:
    own = RetryStrategy(max_attempts=2, wait=7)
    strategy = retry.RefusalRetry(own, periodic=False)
    error = ValueError("connector timeout")
    assert strategy.get_retry_decision(exception=error, job=_job(0)) is not None
    assert strategy.get_retry_decision(exception=error, job=_job(2)) is None
    plain = retry.RefusalRetry(None, periodic=False)
    assert plain.get_retry_decision(exception=error, job=_job(0)) is None


def test_a_periodic_task_is_not_retried_its_next_run_is() -> None:
    strategy = retry.RefusalRetry(None, periodic=True)
    refusal = ConfigUnavailableError((ConfigDomainId.INSIDER,))
    assert strategy.get_retry_decision(exception=refusal, job=_job(0)) is None


def test_install_wraps_every_task_of_the_worker_once() -> None:
    from vibesoar_worker.app import app

    _imported(app)
    saved = {name: task.retry_strategy for name, task in app.tasks.items()}
    try:
        retry.install(app)
        assert retry.install(app) == 0, "installed once"
        _check_installed(app)
    finally:
        for name, strategy in saved.items():
            app.tasks[name].retry_strategy = strategy


def _check_installed(app: procrastinate.App) -> None:
    periodic = {p.task.name for p in app.periodic_registry.periodic_tasks.values()}
    for task in app.tasks.values():
        strategy = task.retry_strategy
        assert isinstance(strategy, retry.RefusalRetry)
        assert strategy.periodic is (task.name in periodic)
    assert "vibesoar.insider.retention" in periodic
    action = app.tasks["vibesoar.actions.execute_run"].retry_strategy
    assert isinstance(action, retry.RefusalRetry)
    assert action.inner is not None


async def _get(port: int, path: str) -> tuple[str, str]:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    await writer.drain()
    data = (await reader.read()).decode()
    writer.close()
    head, _, body = data.partition("\r\n\r\n")
    return head.splitlines()[0], body


async def _readyz(loader: DomainLoader) -> tuple[str, str]:
    runtime = WorkerConfigRuntime(loader)
    state = HealthState(
        ready=True,
        config=runtime.ready,
        config_health=runtime.health,
        warnings=[],
        connectors=None,
        kernels=None,
        bronze=None,
    )
    server = await serve_health(state, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        return await _get(port, "/readyz")


@pytest.mark.parametrize("domain", SCOPED_DOMAINS)
async def test_readyz_names_a_scoped_domain_and_stays_ready(domain: ConfigDomainId) -> None:
    status, body = await _readyz(DomainLoader(down(domain)))
    assert " 200 " in status
    assert body == f'{{"status":"degraded","configDegraded":["{domain.value}"]}}'


async def test_readyz_names_an_unscoped_domain_and_is_not_ready() -> None:
    status, body = await _readyz(DomainLoader(down(ConfigDomainId.CONNECTORS, ConfigDomainId.SLA)))
    assert " 503 " in status
    assert body == '{"status":"config_unavailable","configUnavailable":["sla","connectors"]}'


async def test_readyz_is_ok_with_every_domain_loaded() -> None:
    status, body = await _readyz(DomainLoader(LOADED))
    assert " 200 " in status
    assert body == '{"status":"ok"}'


@pytest.fixture
def scraped() -> Iterator[Callable[[WorkerConfigRuntime], None]]:
    added: list[Callable[[], tuple[ConfigDomainId, ...]]] = []

    def add(runtime: WorkerConfigRuntime) -> None:
        added.append(runtime.unavailable)
        COLLECTOR.add(runtime.unavailable)

    yield add
    for source in added:
        COLLECTOR.remove(source)


async def test_the_metrics_name_the_domain_that_is_down(
    scraped: Callable[[WorkerConfigRuntime], None],
) -> None:
    runtime = WorkerConfigRuntime(DomainLoader(down(ConfigDomainId.PRIVACY)))
    scraped(runtime)
    text = generate_latest(REGISTRY).decode()
    assert 'vibesoar_worker_config_domain_unavailable{domain="privacy"} 1.0' in text
    assert 'vibesoar_worker_config_domain_unavailable{domain="sla"}' not in text

    labels = {"domain": "privacy", "task": UNDECLARED}
    before = REGISTRY.get_sample_value("vibesoar_worker_config_refused_jobs_total", labels) or 0
    with pytest.raises(ConfigUnavailableError):
        await run(runtime, UNDECLARED)
    after = REGISTRY.get_sample_value("vibesoar_worker_config_refused_jobs_total", labels)
    assert after == before + 1
