"""Every source's signals arrive through its flow, and the numbers stay the same.

1. Per item: each shipped source flow gives the same outcome as the KN-013 Python
   normaliser on simulated items of its source, malformed ones included.
2. End to end: the intake stores the same signals and the same dashboard numbers
   (``signal_stats()``) whether the built-in normalisers or the promoted flows (run in the
   sandbox) normalise the batches.
3. Native records (CN-031): the ``defender-xdr`` flow gives the same signals from the
   alerts as Graph lists them, mapped by ``defender-xdr`` version 2 (no annotation, no
   entity ids), as from the annotated events of version 1.
"""

import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from knots.testing import Flow
from psycopg import sql
from pydantic import JsonValue
from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connector_sdk.broker.mapping import map_event
from vibesoar_connector_sdk.content import read_directory
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_db import models as db
from vibesoar_db.engine import sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.seed import run_scenario
from vibesoar_mockworld.native import graph_alerts
from vibesoar_worker.flows.normaliser import SyncRuntime, directory_parameters, install
from vibesoar_worker.flows.pipeline import _portal_items
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.intake import IntakeSettings, SignalIntake, SourceReport
from vibesoar_worker.signals.normalisers import Outcome, SignalRecord, Status
from vibesoar_worker.signals.runtime import FLOORS

from .conftest import FLOWS, ROOT, Repo, Sessions, _server_url, app_rw_sessions, register

XDR_V2 = ROOT / "scripts" / "demo_connectors" / "defender-xdr"

START = datetime(2026, 10, 27, 7, tzinfo=UTC)
HOURS = 3
SOURCES = (
    "sentinel",
    "defender-xdr",
    "defender-office",
    "entra-id-protection",
    "fortianalyzer",
    "dlp-gateway",
    "report-phishing",
    "portal",
)


def batch_of(source_id: str) -> list[ConnectorEvent]:
    if source_id == "portal":
        items = _portal_items()
        broken = dict(items[0], id="portal:broken")
        broken["payload"] = {"reportId": "nope", "category": "gossip"}
        other = dict(items[1], id="portal:other", kind="something_else")
        return [ConnectorEvent.model_validate(i) for i in [*items, broken, other]]
    suite = build_sources(now=lambda: START + timedelta(hours=HOURS + 6))
    source = suite.get(source_id)
    events = [e for h in range(HOURS) for e in source.hour_events(START + timedelta(hours=h))]
    return sorted(events, key=lambda e: (e.occurred_at, e.id))


def comparable(outcome: Outcome) -> tuple[str, str | None, dict[str, JsonValue] | None]:
    record = None
    if outcome.status is Status.EMITTED and outcome.record is not None:
        record = SignalRecord.model_validate(outcome.record).model_dump(mode="json", by_alias=True)
    return (outcome.status.value, outcome.reason, record)


def flow_outcomes(source_id: str, events: list[ConnectorEvent]) -> list[Outcome]:
    flow = Flow.load(FLOWS / source_id / "flow.ipynb")
    items = [e.model_dump(mode="json", by_alias=True) for e in events]
    result = flow.run(items, parameters=directory_parameters())
    found: dict[str, Outcome] = {}
    for emitted in result.emitted:
        assert emitted.item is not None
        found[emitted.item] = Outcome(emitted.item, Status.EMITTED, record=emitted.record)
    for skipped in result.skipped:
        status = Status.IGNORED if skipped.reason is None else Status.REJECTED
        found[skipped.item] = Outcome(skipped.item, status, reason=skipped.reason)
    return [found[e.id] for e in events]


@pytest.mark.parametrize("source_id", SOURCES)
def test_each_flow_gives_the_outcomes_of_the_builtin_normaliser(source_id: str) -> None:
    normalisers.reset()
    builtin = normalisers.normaliser_for(source_id)
    assert builtin is not None
    events = batch_of(source_id)
    assert len(events) >= 5
    expected = [comparable(o) for o in builtin.normalise(events)]
    assert [comparable(o) for o in flow_outcomes(source_id, events)] == expected
    statuses = {status for status, _, _ in expected}
    assert Status.EMITTED.value in statuses


def test_the_defender_xdr_flow_gives_the_same_signals_from_native_records() -> None:
    """Version 1 in a native tenant reads the same alerts, annotated: the same outcomes.
    Every alert whose product record has its own id and time (all but the broken records
    of the rhythm) is the very record version 1 read: the same signal as before."""
    normalisers.reset()
    builtin = normalisers.normaliser_for("defender-xdr")
    assert builtin is not None
    events = batch_of("defender-xdr")
    alerts = graph_alerts(events)
    plan = read_directory(XDR_V2).compile().compiled.source
    assert plan is not None
    assert plan.events is not None
    native = [map_event(plan.events.record, alert.record) for alert in alerts]
    assert len(native) >= 5
    assert all(e.entity_ids == [] and e.kind == "alert" for e in native)
    assert [comparable(o) for o in flow_outcomes("defender-xdr", native)] == [
        comparable(o) for o in builtin.normalise(native)
    ]
    before = {e.id: o for e, o in zip(events, builtin.normalise(events), strict=True)}
    by_alert = {e.id: o for e, o in zip(native, flow_outcomes("defender-xdr", native), strict=True)}
    unchanged = [
        e
        for e in events
        if isinstance(e.payload.get("id"), str)
        and isinstance(e.payload.get("createdDateTime"), str)
    ]
    first: dict[str, ConnectorEvent] = {}
    for event in unchanged:
        first.setdefault(str(event.payload["id"]), event)
    assert len(first) >= 5
    for alert_id, event in first.items():
        assert comparable(by_alert[alert_id]) == comparable(before[event.id]), alert_id
    emitted = [o for o in by_alert.values() if o.status is Status.EMITTED]
    assert emitted


@contextmanager
def fresh_database() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_kn014e_{secrets.token_hex(4)}"
    with psycopg.connect(server, autocommit=True, connect_timeout=3) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        engine = sync_engine(url)
        try:
            with Session(engine) as session, session.begin():
                run_scenario("smoke", session)
        finally:
            engine.dispose()
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


async def ingest_all(sessions: Sessions) -> dict[str, SourceReport]:
    reports: dict[str, SourceReport] = {}
    intake = SignalIntake(
        sessions,
        {},
        settings=IntakeSettings(max_age_days=3650),
        floors=FLOORS,
        now=lambda: START + timedelta(hours=HOURS),
    )
    for source_id in SOURCES:
        events = batch_of(source_id)
        reports[source_id] = await intake.ingest(
            source_id, events, received_at=lambda e: e.occurred_at + timedelta(seconds=1)
        )
    return reports


async def dashboard(
    sessions: Sessions,
) -> tuple[list[tuple[object, ...]], list[tuple[object, ...]]]:
    async with sessions() as session, session.begin():
        stats = await session.execute(
            text(
                "SELECT source_id, bucket_start, received, new, rejected, duplicates "
                "FROM signal_stats(:f, :t, 'hour') ORDER BY 1, 2"
            ),
            {"f": START - timedelta(days=1), "t": START + timedelta(days=1)},
        )
        await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        rows = await session.execute(
            select(
                db.Signal.id,
                db.Signal.source_id,
                db.Signal.external_id,
                db.Signal.kind,
                db.Signal.severity,
                db.Signal.title,
                db.Signal.entity_refs,
                db.Signal.classification,
                db.Signal.disposition,
            ).order_by(db.Signal.id)
        )
        return [tuple(r) for r in stats], [tuple(r) for r in rows]


async def test_the_sources_dashboard_numbers_stay_the_same(
    database_url: str, owner: Sessions, repo: Repo
) -> None:
    """The built-in normalisers in a database of their own, against every source's
    promoted flow in the sandbox."""
    normalisers.reset()
    with fresh_database() as builtin_url:
        builtin_sessions = app_rw_sessions(builtin_url)
        expected_reports = await ingest_all(builtin_sessions)
        expected = await dashboard(builtin_sessions)
        await builtin_sessions.kw["bind"].dispose()

    for source_id in SOURCES:
        repo.copy_flow(source_id)
    commit = repo.commit("Every source flow")
    for source_id in SOURCES:
        await register(owner, repo, source_id, commit, source_id=source_id)
    runtime = SyncRuntime(
        lambda: FlowRunner(app_rw_sessions(database_url), repo.repository(), SandboxSettings())
    )
    install(runtime)
    try:
        flow_sessions = app_rw_sessions(database_url)
        reports = await ingest_all(flow_sessions)
        actual = await dashboard(flow_sessions)
        await flow_sessions.kw["bind"].dispose()
    finally:
        normalisers.reset()

    assert actual == expected
    for source_id in SOURCES:
        got, want = reports[source_id], expected_reports[source_id]
        assert (got.stored, got.rejected, got.ignored, got.duplicates, got.rejections) == (
            want.stored,
            want.rejected,
            want.ignored,
            want.duplicates,
            want.rejections,
        ), source_id
    async with owner() as session:
        runs = list(
            await session.scalars(select(db.FlowRun).where(db.FlowRun.environment == "PROD"))
        )
    assert sorted(r.flow_id for r in runs) == sorted(SOURCES)
    assert all(r.status.value == "succeeded" and r.rejected_count == 0 for r in runs)
    assert sum(r.input_count for r in runs) == sum(r.fetched for r in reports.values())
