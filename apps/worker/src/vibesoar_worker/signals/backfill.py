"""The 30-day signal history for the sources dashboard (``backfill``).

The simulated sources are generated hour by hour from seeded generators, so the history
is the same on every run. Every item goes through the same intake as the live stream:
size check, the source's normaliser, ``SignalRecord`` and the contract ``Signal``;
malformed items are rejected and counted, re-sent items counted as duplicates.

Two things differ from the live stream:

- ``receivedAt`` is when the item was published plus a few seconds (never past the end of
  that hour), not now, so the lag in the history is the product's own delay.
- Dispositions are history: suppressions apply as they do live; of the remaining alerts
  and reported mails of at least medium severity older than a day, about half were
  triaged as false positives; the rest stay ``new``. Nothing is correlated, so the
  backfill never creates work items (KN-030 links the history's cases).

Idempotent: re-reads of stored items are ignored and the counters of each hour are set to
the larger of the stored and the computed value (``CounterMode.MAX``), never added. The
history ends at the start of the current hour; the live stream covers the rest.

**Bronze** (LY-011): only the history's last ``VIBESOAR_BRONZE_RETENTION_DAYS`` (14) days
are written to Bronze, through the same intake and transaction as the live stream, so the
demo has replayable history; older days would be purged on the next run anyway. At the end
the backfill seals what it wrote up to the hour before last (as the hourly seal task
would), so the history is sealed before anything can write into those hours. A second run
stores nothing twice (de-duplicated per id and day) and never writes into a sealed hour.
"""

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connectors_mock.sources import SourceSuite, build_sources
from vibesoar_connectors_mock.sources.rhythm import floor_hour, rng
from vibesoar_contracts.signals import Signal, SignalDisposition, SignalKind, SignalSeverity
from vibesoar_layers.settings import BronzeSettings, load_settings
from vibesoar_worker.detection.service import utcnow
from vibesoar_worker.detection.signals import (
    CorrelationInput,
    SuppressionTable,
    default_suppressions,
)
from vibesoar_worker.signals.intake import Disposer, SignalIntake, SourceReport
from vibesoar_worker.signals.retention import SealRun, seal_due
from vibesoar_worker.signals.runtime import FLOORS
from vibesoar_worker.signals.store import CounterMode

MAX_DAYS = 31
DAY = timedelta(days=1)
TRIAGED = frozenset({SignalKind.ALERT, SignalKind.REPORTED_MAIL})
TRIAGED_SEVERITIES = frozenset(
    {SignalSeverity.MEDIUM, SignalSeverity.HIGH, SignalSeverity.CRITICAL}
)


@dataclass
class BackfillReport:
    start: datetime
    end: datetime
    sources: dict[str, SourceReport] = field(default_factory=dict)
    bronze_from: datetime | None = None
    """Where the Bronze history starts (``None``: Bronze off)."""
    seals: SealRun | None = None

    @property
    def stored(self) -> int:
        return sum(r.stored for r in self.sources.values())


def received_at(event: ConnectorEvent) -> datetime:
    """Published plus 1 to 8 seconds of processing, within the hour it was published."""
    digest = hashlib.sha256(event.id.encode()).digest()
    received = event.occurred_at + timedelta(seconds=1 + digest[0] % 8)
    hour_end = floor_hour(event.occurred_at) + timedelta(hours=1) - timedelta(milliseconds=1)
    return min(received, hour_end)


def history(suppressions: SuppressionTable, until: datetime) -> Disposer:
    def decide(signal: Signal) -> SignalDisposition:
        rule = suppressions.match(
            CorrelationInput(
                id=signal.id,
                source_id=signal.source_id,
                external_id=signal.external_id,
                kind=signal.kind,
                severity=signal.severity,
                title=signal.title,
                observed_at=signal.observed_at,
                entity_refs=tuple(signal.entity_refs),
                classification=signal.classification,
            )
        )
        if rule is not None:
            return rule.disposition
        triaged = signal.kind in TRIAGED and signal.severity in TRIAGED_SEVERITIES
        if triaged and until - signal.received_at > DAY and rng(signal.id).random() < 0.55:
            return SignalDisposition.FALSE_POSITIVE
        return SignalDisposition.NEW

    return decide


async def backfill(
    sessions: async_sessionmaker[AsyncSession],
    *,
    days: int = 30,
    now: datetime | None = None,
    suite: SourceSuite | None = None,
    suppressions: SuppressionTable | None = None,
    bronze: BronzeSettings | None = None,
) -> BackfillReport:
    """Write ``days`` of history for every generated source, ending at the current hour;
    Bronze for the last ``retention_days`` of it."""
    if not 1 <= days <= MAX_DAYS:
        msg = f"days must be between 1 and {MAX_DAYS}"
        raise ValueError(msg)
    end = floor_hour(now if now is not None else utcnow())
    start = end - days * DAY
    sources = suite if suite is not None else build_sources(now=lambda: end)
    decide = history(suppressions if suppressions is not None else default_suppressions(), end)
    bronze_settings = bronze if bronze is not None else load_settings()
    intake = SignalIntake(sessions, {}, floors=FLOORS, now=lambda: end, bronze=bronze_settings)
    bronze_from = end - bronze_settings.retention_days * DAY
    report = BackfillReport(
        start=start, end=end, bronze_from=bronze_from if intake.bronze_enabled else None
    )
    for source in sources.all():
        if not source.generate:
            continue
        source_report = SourceReport(source.connector_id)
        day = start
        while day < end:
            events = list(source.published_between(day, min(day + DAY, end)))
            await intake.ingest(
                source.connector_id,
                events,
                received_at=received_at,
                report=source_report,
                disposer=decide,
                counter_mode=CounterMode.MAX,
                correlate=False,
                record_metrics=False,
                record_bronze=day >= bronze_from,
            )
            day += DAY
        report.sources[source.connector_id] = source_report
    if intake.bronze_enabled:
        report.seals = await seal_due(sessions, now=now, settings=bronze_settings)
    return report
