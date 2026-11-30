"""A failed PROD flow run never loses its batch (LR-7) and two flows never share a
source (LR-3), through the real intake, runner and sandbox.

Before the fix a run-level failure (``fd_budget``, sandbox unavailable, timeout, the
kernel died, an exception) rejected the whole batch as ``normaliser_error`` and saved the
cursor past it in the same transaction: real alerts were only counted, never stored.
"""

import resource
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from prometheus_client import REGISTRY
from pydantic import JsonValue
from sqlalchemy import func, select

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.flows import FlowStage, FlowVersionStatus
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.flows.metrics import open_fds
from vibesoar_worker.flows.normaliser import FlowNormaliser, SyncRuntime, install
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.store import VersionRef
from vibesoar_worker.signals import normalisers, store
from vibesoar_worker.signals.intake import BatchHeld, HoldSettings, IntakeSettings, SignalIntake
from vibesoar_worker.signals.normalisers import Outcome, Status

from .conftest import Repo, Sessions, app_rw_sessions, notebook, register
from .test_fd_leaks import pytestmark as sandbox_only

pytestmark = sandbox_only

XDR = "defender-xdr"
START = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)


@dataclass
class Clock:
    at: datetime = START

    def __call__(self) -> datetime:
        return self.at

    def advance(self, seconds: float) -> None:
        self.at += timedelta(seconds=seconds)


def alert(index: int, title: str = "Suspicious credential access") -> dict[str, JsonValue]:
    return {
        "id": f"da-held-{index:04d}",
        "title": title,
        "severity": "high",
        "firstActivityDateTime": (START - timedelta(minutes=10)).isoformat(),
        "evidence": [
            {
                "@odata.type": "#microsoft.graph.security.deviceEvidence",
                "deviceDnsName": f"laptop-zh-{index:04d}",
            }
        ],
    }


@pytest.fixture
def runtimes() -> Iterator[list[SyncRuntime]]:
    made: list[SyncRuntime] = []
    yield made
    for runtime in made:
        runtime.close()
    normalisers.reset()


@pytest.fixture
def soft_limit() -> Iterator[None]:
    original = resource.getrlimit(resource.RLIMIT_NOFILE)
    yield
    resource.setrlimit(resource.RLIMIT_NOFILE, original)


def flows(database_url: str, repo: Repo, runtimes: list[SyncRuntime]) -> SyncRuntime:
    runtime = SyncRuntime(
        lambda: FlowRunner(
            app_rw_sessions(database_url), repo.repository(), SandboxSettings(), shadow=False
        )
    )
    install(runtime)
    runtimes.append(runtime)
    return runtime


async def stored_ids(owner: Sessions) -> list[str]:
    async with owner() as session, session.begin():
        await apply_system_scope(session)
        rows = await session.scalars(select(db.Signal.external_id).order_by(db.Signal.external_id))
        return list(rows)


async def run_count(owner: Sessions) -> int:
    async with owner() as session, session.begin():
        return int(await session.scalar(select(func.count()).select_from(db.FlowRun)) or 0)


async def cursor(owner: Sessions) -> store.CursorUpdate | None:
    async with owner() as session, session.begin():
        await apply_system_scope(session)
        return await store.load_cursor(session, XDR)


def sample(name: str) -> float:
    return REGISTRY.get_sample_value(name, {"source": XDR}) or 0.0


async def test_a_refused_run_holds_the_batch_and_the_cursor_until_it_runs(
    owner: Sessions,
    sessions: Sessions,
    repo: Repo,
    database_url: str,
    runtimes: list[SyncRuntime],
    soft_limit: None,
) -> None:
    """The reviewer's case: ``fd_budget`` used to reject the batch and move on. Now the
    batch is held (nothing stored, nothing rejected, the cursor unsaved), retried with a
    growing backoff, and stored as soon as descriptors are back."""
    repo.copy_flow(XDR)
    await register(owner, repo, XDR, repo.commit("Defender XDR flow"), source_id=XDR)
    flows(database_url, repo, runtimes)
    clock = Clock()
    suite = build_sources(now=clock, generate=False)
    source = suite.get(XDR)
    for index in (1, 2):
        source.publish(
            "alert", alert(index), at=START - timedelta(minutes=5), event_id=f"x-{index}"
        )
    intake = SignalIntake(sessions, {XDR: source}, settings=IntakeSettings(), now=clock)
    retries = sample("vibesoar_signals_batch_retries_total")

    original = resource.getrlimit(resource.RLIMIT_NOFILE)
    used = open_fds()
    assert used is not None
    resource.setrlimit(resource.RLIMIT_NOFILE, (used + 64, original[1]))
    try:
        first = await intake.poll_source(XDR)
        clock.advance(6)
        second = await intake.poll_source(XDR)
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, original)
    for report in (first, second):
        assert report.error == "BatchHeld: SandboxUnavailable: fd_budget"
        assert (report.stored, report.rejected) == (0, 0)
    assert await cursor(owner) is None, "the cursor never moved past the held batch"
    assert sample("vibesoar_signals_batch_retries_total") == retries + 2
    hold = intake.holds[XDR]
    assert hold.retry_at - clock() == timedelta(seconds=10), "environment failures back off"
    assert sample("vibesoar_signals_source_held_seconds") == 6.0

    runs = await run_count(owner)
    within_the_backoff = await intake.poll_source(XDR)
    assert within_the_backoff.error is not None
    assert within_the_backoff.error.startswith("BatchHeld")
    assert await run_count(owner) == runs

    clock.advance(11)
    done = await intake.poll_source(XDR)
    assert (done.error, done.stored, done.rejected) == (None, 2, 0)
    assert await stored_ids(owner) == ["da-held-0001", "da-held-0002"]
    assert XDR not in intake.holds
    assert sample("vibesoar_signals_source_held_seconds") == 0.0


POISON = (
    "import knots\n"
    "items = knots.batch()\n"
    "if any(i['payload'].get('title') == 'poison' for i in items):\n"
    "    raise ValueError('poison')\n"
    "for item in items:\n"
    "    p = item['payload']\n"
    "    knots.emit_signal({'externalId': p['id'], 'kind': 'alert', 'severity': 'high',"
    " 'title': p['title'], 'observedAt': item['occurredAt']}, item=item['id'])\n"
)


async def test_one_item_that_breaks_the_flow_is_isolated_and_only_it_is_rejected(
    owner: Sessions,
    sessions: Sessions,
    repo: Repo,
    database_url: str,
    runtimes: list[SyncRuntime],
) -> None:
    """A batch that keeps failing on its content is halved until the one item the
    promoted flow cannot take is found; every other item is stored, only that one is
    rejected (``normaliser_error``) and counted as quarantined."""
    repo.write(XDR, "flow.ipynb", notebook(POISON))
    repo.write(XDR, "test_flow.py", b"def test_nothing() -> None:\n    pass\n")
    await register(owner, repo, XDR, repo.commit("A flow that fails on one item"), source_id=XDR)
    flows(database_url, repo, runtimes)
    clock = Clock()
    source = build_sources(now=clock, generate=False).get(XDR)
    for index in range(1, 6):
        title = "poison" if index == 3 else "Suspicious credential access"
        at = START - timedelta(minutes=10 - index)
        source.publish("alert", alert(index, title), at=at, event_id=f"x-{index}")
    intake = SignalIntake(sessions, {XDR: source}, settings=IntakeSettings(), now=clock)
    intake.hold_settings = HoldSettings(retry_seconds=1, isolate_after=1)
    quarantined = sample("vibesoar_signals_quarantined_total")
    rejected = 0
    for _ in range(20):
        report = await intake.poll_source(XDR)
        rejected += report.rejected
        clock.advance(2)
        if XDR not in intake.holds and len(await stored_ids(owner)) == 4:
            break
    assert await stored_ids(owner) == [f"da-held-{i:04d}" for i in (1, 2, 4, 5)]
    assert rejected == 1
    assert sample("vibesoar_signals_quarantined_total") == quarantined + 1
    assert XDR not in intake.holds


class TwoFlows(SyncRuntime):
    """What ``store.prod_versions`` would return with two enabled flows for one source
    (the reviewer's ``a-defender-xdr`` next to ``defender-xdr``)."""

    def active_versions(self) -> list[VersionRef]:
        refs = [
            VersionRef(
                flow,
                1,
                "a" * 40,
                "b" * 64,
                "c" * 64,
                FlowStage.NORMALISE,
                XDR,
                FlowVersionStatus.IN_PROD,
            )
            for flow in ("a-defender-xdr", "defender-xdr")
        ]
        return sorted(refs, key=lambda r: r.flow_id)


class Builtin:
    source_id = XDR

    def normalise(self, batch: Sequence[ConnectorEvent]) -> list[Outcome]:
        raise AssertionError("never the fallback while flows are active")


def test_two_flows_for_one_source_run_neither() -> None:
    """LR-3 defence in depth: before the fix the intake ran the first one by flow id (the
    newcomer, never shadowed or canaried). Now neither runs and the batch is held."""
    normaliser = FlowNormaliser(XDR, Builtin(), TwoFlows())
    assert normaliser.active() is None
    event = ConnectorEvent.model_validate(
        {"id": "x-1", "kind": "alert", "occurredAt": START.isoformat(), "payload": {}}
    )
    with pytest.raises(BatchHeld) as held:
        normaliser.normalise_or_hold([event])
    assert (held.value.summary, held.value.item_caused) == ("AmbiguousFlows", False)
    [outcome] = normaliser.normalise([event])
    assert (outcome.status, outcome.reason) == (Status.REJECTED, "normaliser_error")
