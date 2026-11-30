"""NB-023: the drop controls. A sealed intake item without an outcome after 10 minutes is
counted once (``knots_bronze_unaccounted_total{source}``) and warned in ``/readyz``
(``bronze_unaccounted:<source>``); a source whose PROD ticks seal nothing and fetch
nothing for 3 ticks is ``stale`` (``knots_source_stale{source}``, ``source_stale:<source>``).
"""

import json
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta

import pytest
from knots.protocol import TickOperation
from prometheus_client import REGISTRY
from pydantic import JsonValue
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from vibesoar_connector_sdk.broker.seal import (
    SealCandidate,
    SealContext,
    SealReceipt,
    SealState,
    TransportReject,
)
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_layers.sealing import BronzeSealWriter, ItemOutcome, record_outcomes
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.kernels import accounting
from vibesoar_worker.kernels.accounting import (
    Accounting,
    AccountingSettings,
    CountingPort,
    StaleSources,
    UnaccountedScanner,
    counting,
    fetch_counts,
)
from vibesoar_worker.kernels.spec import KernelSpec, StaticCatalog
from vibesoar_worker.kernels.tick import (
    Code,
    Fetched,
    JsonObject,
    TickOutcome,
    TickPort,
    TickRequest,
    TickStatus,
)

from .conftest import HostFactory, PagePort, Sessions, intake, needs_sandbox, system

SOURCE = "sentinel"
"""A source no other test of this database seals."""
EVENTS = TickRequest(TickOperation.EVENTS, since="2026-11-06T09:00:00+00:00")
FETCHING = 'import knots\n\nknots.fetch("alerts", since=knots.cursor())\n'
QUIET = "import knots\n\nknots.tick()\n"
"""A notebook that stopped fetching."""


def unaccounted_total(source: str) -> float:
    found = REGISTRY.get_sample_value("knots_bronze_unaccounted_total", {"source": source})
    return found or 0.0


def stale_gauge(source: str) -> float | None:
    return REGISTRY.get_sample_value("knots_source_stale", {"source": source})


def candidates(count: int, *, start: int = 0) -> list[SealCandidate]:
    return [
        SealCandidate(
            event_kind="alert",
            occurred_at=datetime(2026, 11, 6, 8, 0, tzinfo=UTC) + timedelta(minutes=n),
            size=20,
            transport_id=f"nb023-alert-{n:04d}",
            entity_ids=("device:laptop-zh-0412",),
            payload={"severity": "high", "n": n},
        )
        for n in range(start, start + count)
    ]


def oversize() -> SealCandidate:
    payload: JsonObject = {"blob": "x" * (70 * 1024)}
    return SealCandidate(
        event_kind="alert",
        occurred_at=datetime(2026, 11, 6, 8, 30, tzinfo=UTC),
        size=len(json.dumps(payload)),
        transport_id="nb023-alert-oversize",
        payload=payload,
        reject=TransportReject.OVERSIZE,
    )


async def seal(writer: BronzeSealWriter, items: Sequence[SealCandidate]) -> Sequence[SealReceipt]:
    context = SealContext(SOURCE, "alerts", BronzeStep.INTAKE, connector_version=1)
    return await writer.seal(context, items)


def silver_step_that_loses_one(receipts: Sequence[SealReceipt]) -> list[ItemOutcome]:
    """A Silver step that answers for every delivered item but one."""
    delivered = [r for r in receipts if r.state is not SealState.REJECTED]
    return [
        ItemOutcome(r.received_at, r.item_id, BronzeOutcome.EMITTED, BronzeStep.BUILTIN)
        for r in delivered[1:]
    ]


async def test_an_item_a_silver_step_loses_is_unaccounted_after_ten_minutes(
    new_engine: Callable[[], AsyncEngine], owner: Sessions
) -> None:
    """Only the lost item counts, never the transport reject, and it is counted once; the
    batch sealed just now is not due yet. A late outcome ends the warning, and the counter
    keeps it."""
    sessions = system(new_engine())
    settings = BronzeSettings(enabled=True)
    async with owner() as session:
        db_now: datetime = (await session.execute(text("SELECT now()"))).scalar_one()
    earlier = db_now - timedelta(minutes=20)
    old = BronzeSealWriter(sessions, item_id=signal_id, settings=settings, clock=lambda: earlier)
    receipts = await seal(old, [*candidates(5), oversize()])
    assert [r.state for r in receipts].count(SealState.REJECTED) == 1
    async with sessions() as session, session.begin():
        assert await record_outcomes(session, silver_step_that_loses_one(receipts)) == 4
    fresh = BronzeSealWriter(sessions, item_id=signal_id, settings=settings)
    await seal(fresh, candidates(3, start=100))

    scanner = UnaccountedScanner(sessions)
    total = unaccounted_total(SOURCE)
    found = await scanner.scan([SOURCE])
    assert found.unaccounted == {SOURCE: 1}
    assert found.newly == {SOURCE: 1}
    assert unaccounted_total(SOURCE) == total + 1
    assert scanner.warnings() == [f"bronze_unaccounted:{SOURCE}"]

    again = await scanner.scan([SOURCE])
    assert again.unaccounted == {SOURCE: 1}
    assert again.newly == {}
    assert unaccounted_total(SOURCE) == total + 1

    lost = receipts[0]
    async with sessions() as session, session.begin():
        late = ItemOutcome(
            lost.received_at, lost.item_id, BronzeOutcome.EMITTED, BronzeStep.BUILTIN
        )
        await record_outcomes(session, [late])
    cleared = await scanner.scan([SOURCE])
    assert cleared.unaccounted == {}
    assert scanner.warnings() == []
    assert unaccounted_total(SOURCE) == total + 1


async def test_the_fresh_batch_becomes_due_with_the_clock_and_other_sources_are_left_out(
    new_engine: Callable[[], AsyncEngine], owner: Sessions
) -> None:
    sessions = system(new_engine())
    writer = BronzeSealWriter(sessions, item_id=signal_id, settings=BronzeSettings(enabled=True))
    receipts = await seal(writer, candidates(2, start=200))
    received = max(r.received_at for r in receipts)
    later = received + timedelta(minutes=11)
    scanner = UnaccountedScanner(sessions, AccountingSettings(after_minutes=10), now=lambda: later)
    found = await scanner.scan(["fortianalyzer"])
    assert found.unaccounted == {}
    every_source = await UnaccountedScanner(sessions, now=lambda: later).scan()
    assert every_source.unaccounted.get(SOURCE, 0) >= 2
    mine = await scanner.scan([SOURCE])
    assert mine.unaccounted.get(SOURCE, 0) >= 2
    async with sessions() as session, session.begin():
        await record_outcomes(
            session,
            [
                ItemOutcome(r.received_at, r.item_id, BronzeOutcome.IGNORED, BronzeStep.BUILTIN)
                for r in receipts
            ],
        )


def test_the_readiness_warnings_come_from_memory() -> None:
    stale = StaleSources(AccountingSettings(stale_ticks=1))
    stale.record("fortigate", fetched=False, items=0)
    previous = accounting.install(Accounting(stale=stale))
    try:
        assert accounting.readiness_warnings() == ["source_stale:fortigate"]
    finally:
        accounting.install(previous)
    assert accounting.readiness_warnings() == []


class EmptyPort(TickPort):
    """A product that answers every fetch, with nothing."""

    async def fetch(self, name: str, params: JsonObject) -> Fetched:
        return Fetched([])


async def ticks(
    make_host: HostFactory, spec: KernelSpec, port: Callable[[], TickPort], count: int
) -> tuple[StaleSources, list[TickOutcome]]:
    host = make_host(spec, ports=counting(lambda _s, _r: port()))
    await host.start()
    stale = StaleSources()
    outcomes: list[TickOutcome] = []
    for _ in range(count):
        outcome = await host.tick(spec.kernel_id, EVENTS)
        outcomes.append(outcome)
        stale.observe(spec.meta.source or "", outcome)
    return stale, outcomes


@needs_sandbox
async def test_a_notebook_that_stops_fetching_becomes_stale(make_host: HostFactory) -> None:
    """The quiet version's ticks run through; they just fetch nothing."""
    fetching = intake("fortianalyzer", FETCHING)
    catalog = StaticCatalog([fetching])
    host = make_host(catalog=catalog, ports=counting(lambda _s, _r: PagePort(count=3)))
    await host.start()
    stale = StaleSources()
    for _ in range(3):
        outcome = await host.tick("intake:fortianalyzer", EVENTS)
        assert outcome.status is TickStatus.DONE
        assert stale.observe("fortianalyzer", outcome) is False
    assert stale_gauge("fortianalyzer") == 0
    stopped_fetching = intake("fortianalyzer", QUIET, version=2)
    catalog.specs = [stopped_fetching]
    await host.refresh()
    seen: list[bool] = []
    for _ in range(4):
        outcome = await host.tick("intake:fortianalyzer", EVENTS)
        assert outcome.status is TickStatus.DONE
        seen.append(stale.observe("fortianalyzer", outcome))
    assert seen == [False, False, True, True]
    assert stale.stale() == frozenset({"fortianalyzer"})
    assert stale_gauge("fortianalyzer") == 1
    assert stale.warnings() == ["source_stale:fortianalyzer"]


@needs_sandbox
async def test_a_successful_empty_fetch_is_never_stale(make_host: HostFactory) -> None:
    """The fetches succeed and seal nothing."""
    stale, outcomes = await ticks(make_host, intake("dlp-gateway", FETCHING), EmptyPort, 5)
    assert all(o.status is TickStatus.DONE for o in outcomes)
    assert all(o.fetched == () for o in outcomes)
    assert [fetch_counts(o) for o in outcomes] == [(1, 0)] * 5
    assert stale.stale() == frozenset()
    assert stale_gauge("dlp-gateway") == 0


@needs_sandbox
async def test_the_counts_come_back_through_a_kernel_call_and_a_fetch_ends_the_staleness(
    make_host: HostFactory,
) -> None:
    stale, outcomes = await ticks(make_host, intake("report-phishing", QUIET), PagePort, 3)
    assert stale.stale() == frozenset({"report-phishing"})
    remote = TickOutcome.from_json("intake:report-phishing", outcomes[-1].to_json())
    assert fetch_counts(remote) == (0, 0)
    fetched = TickOutcome(
        "intake:report-phishing",
        TickStatus.DONE,
        port={accounting.SUMMARY_KEY: {"fetches": 1, "items": 3}},
    )
    again = TickOutcome.from_json("intake:report-phishing", fetched.to_json())
    assert stale.observe("report-phishing", again) is False
    assert stale_gauge("report-phishing") == 0


def test_ticks_that_did_not_run_are_quiet_and_a_source_that_left_is_forgotten() -> None:
    stale = StaleSources()
    gone = TickOutcome.not_run("intake:threat-intel", Code.KERNEL_STOPPED)
    seen = []
    for _ in range(4):
        seen.append((stale.observe("threat-intel", gone), stale.changed("threat-intel")))
    assert seen == [(False, False), (False, False), (True, True), (True, False)]
    assert stale.record("threat-intel", fetched=True, items=0) is False
    fresh_again_writes_the_page_view_once = stale.changed("threat-intel")
    assert fresh_again_writes_the_page_view_once
    for _ in range(3):
        stale.observe("threat-intel", gone)
    assert stale.quiet_ticks("threat-intel") == 3
    stale.forget("threat-intel")
    assert stale.stale() == frozenset()
    assert stale_gauge("threat-intel") == 0


async def test_the_counting_port_passes_every_call_through() -> None:
    inner = PagePort(count=2)
    port = CountingPort(inner)
    assert len((await port.fetch("alerts", {})).items) == 2
    await port.advance("2026-11-06T09:00:00+00:00")
    assert await port.read("silver.cloud_sign_ins", None)
    assert await port.emit_record("gold.detection.alerts", {"n": 1}, None)
    assert inner.advanced == ["2026-11-06T09:00:00+00:00"]
    assert port.summary() == {"fetches": 1, accounting.SUMMARY_KEY: {"fetches": 1, "items": 2}}


@pytest.mark.parametrize(
    ("value", "expected"),
    [(None, (0, 2)), ("x", (0, 2)), ({"fetches": True, "items": "3"}, (0, 0))],
)
def test_a_summary_that_did_not_count_falls_back_to_the_sealed_ids(
    value: JsonValue, expected: tuple[int, int]
) -> None:
    port: JsonObject = {} if value is None else {accounting.SUMMARY_KEY: value}
    outcome = TickOutcome("intake:x", TickStatus.DONE, fetched=("a", "b"), port=port)
    assert fetch_counts(outcome) == expected
