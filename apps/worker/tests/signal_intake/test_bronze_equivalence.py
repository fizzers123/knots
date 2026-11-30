"""The one rule of docs/history/layers/LAYERS_BACKLOG.md: with Bronze on or off, the stored
signals, intake counters, cursors, flow origins and work items are the same, **row for row**
(LY-011).

The same scenario runs on two fresh databases with the same clock, once with
``VIBESOAR_BRONZE_ENABLED`` off and once on, and every row of those tables is compared,
column by column (only the columns the database fills with its own ``now()`` or a random
id are left out, and they are named below). The scenario uses the intake's own fixtures
and more: generated traffic of every simulated source, malformed, oversize, too deep,
future and transport-invalid items, a duplicate, a re-read after a restart, a held batch
that is later released, a source whose PROD flow decides (through the real
``FlowNormaliser``, which records the origins), a canary look-alike, and a staff report
linked to its work item.
"""

import hashlib
import uuid
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest
from knots.protocol import RecordKind
from knots.repository import LocalGitRepository
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker

from vibesoar_connector_sdk import Connector, ConnectorEvent
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.flows import FlowRunStatus, FlowStage, FlowVersionStatus, RunEnvironment
from vibesoar_db import models as db
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.flows.lookups import LookupSource
from vibesoar_worker.flows.normaliser import FlowNormaliser, SyncRuntime
from vibesoar_worker.flows.records import JsonObject, RunSink
from vibesoar_worker.flows.runner import FlowRunner, RunOutcome
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.store import RunRecord, VersionRef
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.normalisers import Normaliser, Status

from .bronze_support import (
    OFF,
    ON,
    Clock,
    Database,
    app_rw_engine,
    bronze_rows,
    fresh_database,
    make_intake,
    open_database,
    publish,
    system_scope,
    xdr_alert,
)
from .test_bronze import Holding, RawSource, add_flow_version, add_ticket, deep, reported_mail

FLOW_SOURCE: Final = "sentinel"
HELD_SOURCE: Final = "entra-id-protection"
TABLES: Final[Mapping[str, tuple[str, tuple[str, ...]]]] = {
    "signals": ("SELECT * FROM signals ORDER BY id", ()),
    "signal_intake_counters": (
        "SELECT * FROM signal_intake_counters ORDER BY source_id, bucket_start",
        (),
    ),
    "signal_source_cursors": (
        "SELECT * FROM signal_source_cursors ORDER BY source_id",
        ("updated_at",),
    ),
    "signal_flow_origins": (
        "SELECT * FROM signal_flow_origins ORDER BY signal_id",
        ("created_at",),
    ),
    "tickets": ("SELECT * FROM tickets ORDER BY id", ()),
    "ticket_tags": ("SELECT * FROM ticket_tags ORDER BY ticket_id, tag_id", ("created_at",)),
}
"""The tables compared, and the columns the database fills itself (``now()``)."""


class Recorded(FlowRunner):
    """PROD's flow for :data:`FLOW_SOURCE` without a sandbox: the built-in normaliser's
    verdicts, reported through a ``RunSink`` like a notebook would, and a run id derived
    from the batch (so both databases get the same origins)."""

    builtin: Normaliser

    async def run(
        self,
        ref: VersionRef,
        environment: RunEnvironment,
        batch: list[JsonObject],
        *,
        parameters: JsonObject | None = None,
        lookups: LookupSource | None = None,
        record: bool = True,
        cap: Classification | None = None,
        sandbox: SandboxSettings | None = None,
    ) -> RunOutcome:
        del parameters, lookups, record, cap, sandbox
        events = [ConnectorEvent.model_validate(item) for item in batch]
        sink = RunSink.for_batch(batch)
        for event, outcome in zip(events, self.builtin.normalise(events), strict=True):
            if outcome.status is Status.EMITTED and outcome.record is not None:
                sink.accept(RecordKind.SIGNAL, outcome.record, event.id)
            elif outcome.status is Status.IGNORED:
                sink.skip(event.id, None, [])
            else:
                sink.skip(event.id, outcome.reason or "schema", list(outcome.fields))
        digest = hashlib.sha256(",".join(sorted(e.id for e in events)).encode()).hexdigest()
        at = datetime(2026, 11, 1, tzinfo=UTC)
        return RunOutcome(
            record=RunRecord(
                flow_id=ref.flow_id,
                version=ref.version,
                environment=environment,
                started_at=at,
                ended_at=at,
                status=FlowRunStatus.SUCCEEDED,
                input_count=len(batch),
                output_count=sink.output_count,
                rejected_count=sink.rejected,
                error_summary=None,
            ),
            sink=sink,
            executed=True,
            run_id=uuid.UUID(digest[:32]),
        )


class Pinned(SyncRuntime):
    """A runtime whose PROD version of :data:`FLOW_SOURCE` is fixed (no database read)."""

    def active_versions(self) -> list[VersionRef]:
        return [
            VersionRef(
                flow_id=FLOW_SOURCE,
                version=2,
                commit_sha="a" * 40,
                notebook_sha256="b" * 64,
                test_sha256="c" * 64,
                stage=FlowStage.NORMALISE,
                source_id=FLOW_SOURCE,
                status=FlowVersionStatus.IN_PROD,
            )
        ]


@pytest.fixture(autouse=True)
def builtin_normalisers() -> Iterator[None]:
    normalisers.reset()
    yield
    normalisers.reset()


def start_time() -> datetime:
    """Half past the hour before the current one: a whole hour of generated traffic."""
    now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    return now - timedelta(minutes=30)


async def scenario(database: Database, bronze: BronzeSettings, start: datetime, tmp: Path) -> None:
    """The same polls and ingests, item for item, on ``database``. The flow source and the
    held source deliver at any time of day. After the hold's retry the batch is read; a
    restarted intake reads nothing again, because the cursor lives in the database. The
    reported mail is ingested twice: the second time is a re-read of a stored signal."""
    clock = Clock(start)
    suite = build_sources(now=clock, generate=True, scheduled_outages=False)
    raw = RawSource(now=clock, generate=True, scheduled_outages=False)
    connectors: dict[str, Connector] = {s.connector_id: s for s in suite.all()}
    connectors["defender-xdr"] = raw
    await add_flow_version(database, FLOW_SOURCE, 2)
    ticket_id = await add_ticket(database, "SEC-RPT-0042", created_at=start)

    fallback = normalisers.normaliser_for(FLOW_SOURCE)
    held = normalisers.normaliser_for(HELD_SOURCE)
    assert fallback is not None
    assert held is not None

    def build() -> FlowRunner:
        runner = Recorded(
            async_sessionmaker(app_rw_engine(database.url), expire_on_commit=False),
            LocalGitRepository(tmp),
        )
        runner.builtin = fallback
        return runner

    runtime = Pinned(build)
    normalisers.register(FlowNormaliser(FLOW_SOURCE, fallback, runtime))
    holding = Holding(held)
    normalisers.register(holding)
    try:
        at = clock.at - timedelta(seconds=40)
        broken = xdr_alert("da-eq-broken", at)
        del broken["severity"]
        publish(raw, xdr_alert("da-eq-good", at), at, "eq-good")
        publish(raw, xdr_alert("da-eq-good", at), at + timedelta(seconds=2), "eq-dup")
        publish(raw, broken, at, "eq-broken")
        publish(raw, xdr_alert("da-eq-future", at + timedelta(hours=3)), at, "eq-future")
        publish(raw, xdr_alert("da-eq-huge", at, pad="x" * 70_000), at, "eq-huge")
        publish(raw, xdr_alert("da-eq-deep", at, nested=deep(30)), at, "eq-deep")
        for index in range(3):
            suite.sentinel.publish(
                "alert",
                {
                    "SystemAlertId": f"sa-eq-{index}",
                    "AlertName": "Impossible travel",
                    "AlertSeverity": "Medium",
                    "StartTime": at.isoformat(),
                    "Tactics": "InitialAccess",
                    "Techniques": '["T1078"]',
                    "Entities": '[{"Type":"account","Name":"jmeier",'
                    '"UPNSuffix":"privatbank.example"},{"Type":"ip","Address":"203.0.113.47"}]',
                },
                at=at,
                event_id=f"eq-sentinel-{index}",
            )
            suite.entra_protection.publish(
                "alert",
                {
                    "id": f"eq-entra-risk-{index}",
                    "riskEventType": "unfamiliarFeatures",
                    "riskLevel": "high",
                    "detectedDateTime": at.isoformat(),
                    "userPrincipalName": "jmeier@privatbank.example",
                    "ipAddress": "203.0.113.47",
                },
                at=at,
                event_id=f"eq-entra-{index}",
            )
        lookalike = xdr_alert("da-eq-canary", at)
        lookalike["evidence"] = [
            {
                "@odata.type": "#microsoft.graph.security.deviceEvidence",
                "deviceDnsName": "canary-xdr-09.canary-corp.example",
            }
        ]
        publish(raw, lookalike, at, "eq-lookalike")
        intake = make_intake(database.sessions, connectors, clock, bronze)
        await intake.poll_once()

        clock.advance(seconds=30)
        publish(raw, xdr_alert("da-eq-second", clock.at), clock.at, "eq-second")
        await intake.poll_once()
        holding.fail = False
        clock.advance(seconds=90)
        await intake.poll_once()

        restarted = make_intake(database.sessions, connectors, clock, bronze)
        clock.advance(seconds=20)
        await restarted.poll_once()

        mail_at = clock.at - timedelta(seconds=5)
        reported = ConnectorEvent(
            id="report-phishing:eq-reported",
            kind="reported_mail",
            occurred_at=mail_at,
            payload=reported_mail(mail_at, "eq-reported"),
        )
        for _ in range(2):
            await restarted.ingest(
                "report-phishing",
                [reported],
                received_at=lambda _e: clock.at,
                link_ticket_id=ticket_id,
                correlate=False,
            )
    finally:
        runtime.close()
        normalisers.reset()


async def dump(database: Database) -> dict[str, list[dict[str, object]]]:
    tables: dict[str, list[dict[str, object]]] = {}
    async with database.owner() as session, session.begin():
        await system_scope(session)
        for name, (query, volatile) in TABLES.items():
            rows = (await session.execute(text(query))).mappings()
            tables[name] = [{k: v for k, v in row.items() if k not in volatile} for row in rows]
        events = await session.execute(
            select(
                db.OutboxEvent.event_type,
                db.OutboxEvent.aggregate_type,
                db.OutboxEvent.aggregate_id,
            )
        )
        tables["outbox"] = [
            {"type": t, "aggregate": a, "id": i}
            for t, a, i in sorted(events, key=lambda e: (e[0], e[1], e[2]))
            if not t.startswith("bronze.")
        ]
    return tables


def differences(
    off: Mapping[str, Sequence[Mapping[str, object]]],
    on: Mapping[str, Sequence[Mapping[str, object]]],
) -> list[str]:
    """Where the two databases differ: table, row number and column names only."""
    found: list[str] = []
    for name in off:
        if len(off[name]) != len(on[name]):
            found.append(f"{name}: {len(off[name])} rows off, {len(on[name])} on")
            continue
        for index, (a, b) in enumerate(zip(off[name], on[name], strict=True)):
            columns = sorted(k for k in a if a[k] != b.get(k))
            if columns:
                found.append(f"{name}[{index}]: {', '.join(columns)}")
    return found


async def test_bronze_on_or_off_stores_the_same_rows(tmp_path: Path) -> None:
    """The scenario is not empty: it stored, rejected, correlated, held and flowed. Bronze
    holds the rejected and duplicate items too, and is complete: every stored signal has
    its Bronze item (the same id), no batch lost. Never the transport rejects."""
    start = start_time()
    dumps: list[dict[str, list[dict[str, object]]]] = []
    recorded: list[list[db.BronzeEvent]] = []
    for bronze in (OFF, ON):
        with fresh_database() as url:
            async for database in open_database(url):
                await scenario(database, bronze, start, tmp_path)
                dumps.append(await dump(database))
                recorded.append(await bronze_rows(database.owner))
    off, on = dumps

    assert differences(off, on) == []
    assert off == on
    assert len(off["signals"]) > 20
    assert {r["source_id"] for r in off["signals"]} >= {FLOW_SOURCE, HELD_SOURCE, "defender-xdr"}
    assert off["signal_flow_origins"]
    assert off["tickets"]
    assert off["signal_intake_counters"]
    assert off["signal_source_cursors"]
    assert any(r["type"] == "signal.canary_impersonation" for r in off["outbox"])
    assert recorded[0] == []
    rows = recorded[1]
    assert len(rows) > len(off["signals"])
    assert {r["id"] for r in off["signals"]} <= {r.id for r in rows}
    outcomes = {str(r.outcome) for r in rows}
    assert outcomes >= {"emitted", "rejected", "duplicate"}
    assert {(r.flow_id, r.flow_version) for r in rows if r.step.value == "flow"} == {
        (FLOW_SOURCE, 2)
    }
    assert {r.transport_id for r in rows} >= {"eq-good", "eq-dup", "eq-broken", "eq-future"}
    transport_rejects = {"eq-huge", "eq-deep"}
    assert not {r.transport_id for r in rows} & transport_rejects
