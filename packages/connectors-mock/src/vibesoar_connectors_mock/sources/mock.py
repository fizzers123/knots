"""The signal source mocks: one ``MockConnector`` per product, generated on demand.

For a source, ``ConnectorEvent.occurred_at`` is **when the product published the item**
to its API (Sentinel's ``TimeGenerated``, Graph's ``createdDateTime``, FortiAnalyzer's
``itime``). The time the product *saw* it is in the payload, in the product's own field.
``fetch_events(since)`` returns the items published in ``[since, now]``, so an intake can
read a source with a cursor; the difference between the two times is the lag.

Items are generated per hour from a generator seeded with the source and the hour
(``rhythm``), so they are the same whenever they are generated: in the live stream, in
the 30-day backfill or in a test. An outage (``add_outage``, and FortiAnalyzer's
scheduled collector outages) makes ``fetch_events`` fail while it lasts; what the
product saw meanwhile is published when it ends (a backlog with a large lag), and part of
it arrives truncated, as from an overflowing collector buffer.
"""

from abc import abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from random import Random
from typing import ClassVar

from vibesoar_connector_sdk import (
    ConnectorEvent,
    ConnectorUnavailableError,
    InventoryItem,
    PermanentConnectorError,
    SecretsProvider,
)
from vibesoar_connectors_mock.base import Clock, MockConnector, Payload, iso, utcnow
from vibesoar_connectors_mock.sources import products
from vibesoar_connectors_mock.sources.catalog import (
    DEFENDER_OFFICE,
    DEFENDER_XDR,
    DLP_GATEWAY,
    ENTRA_PROTECTION,
    FORTIANALYZER,
    PORTAL,
    REPORT_PHISHING,
    SENTINEL,
    SourceSpec,
)
from vibesoar_connectors_mock.sources.products import RawItem
from vibesoar_connectors_mock.sources.rhythm import floor_hour, hours, items_in_hour, rng
from vibesoar_contracts.enums import Capability

LOOKBEHIND = timedelta(hours=8)
"""Items published after ``since`` were seen at most this much earlier (offline Entra
detections, outage backlogs), so generation starts this far back."""
KEEP = timedelta(hours=48)
"""Generated hours older than this are dropped from memory in the live stream."""
BACKLOG_SPREAD_SECONDS = 300


@dataclass(frozen=True)
class SourceOutage:
    """The product (or its collector) is unreachable in ``[start, end)``."""

    start: datetime
    end: datetime
    truncated_ratio: float = 0.25
    """Share of the backlog that arrives truncated when the outage ends."""

    def __post_init__(self) -> None:
        if self.start.tzinfo is None or self.end.tzinfo is None or self.end <= self.start:
            msg = "an outage needs aware start < end"
            raise ValueError(msg)
        if not 0 <= self.truncated_ratio <= 1:
            msg = "truncated_ratio must be between 0 and 1"
            raise ValueError(msg)

    def covers(self, at: datetime) -> bool:
        return self.start <= at < self.end


class SignalSourceMock(MockConnector):
    """Base class of the source mocks. Subclasses name their spec and build items."""

    spec: ClassVar[SourceSpec]
    required: ClassVar[tuple[str, ...]]
    """Payload fields the product always sends; ``corrupt`` breaks one of them."""
    capabilities = (Capability.DETECTION,)

    def __init__(
        self,
        *,
        secrets: SecretsProvider | None = None,
        now: Clock = utcnow,
        generate: bool = True,
        scheduled_outages: bool = True,
    ) -> None:
        super().__init__(secrets=secrets, now=now)
        self.generate = generate and self.spec.weekday_volume > 0
        self.scheduled_outages = scheduled_outages
        self.outages: list[SourceOutage] = []
        self._hours: dict[datetime, list[ConnectorEvent]] = {}
        self._published: list[ConnectorEvent] = []

    @abstractmethod
    def build(self, g: Random, observed: datetime, published: datetime) -> RawItem: ...

    def delay_seconds(self, g: Random) -> int:
        low, high = self.spec.delay_seconds
        return g.randrange(low, high + 1)

    def scheduled_outages_on(self, day: date) -> list[SourceOutage]:
        """Outages the product has on ``day`` by itself (none by default)."""
        del day
        return []

    def add_outage(
        self, start: datetime, end: datetime, *, truncated_ratio: float = 0.25
    ) -> SourceOutage:
        outage = SourceOutage(start, end, truncated_ratio)
        self.outages.append(outage)
        self._hours.clear()
        return outage

    def clear_outages(self) -> None:
        self.outages.clear()
        self._hours.clear()

    def outage_at(self, at: datetime) -> SourceOutage | None:
        candidates = list(self.outages)
        if self.scheduled_outages:
            day = at.astimezone(UTC).date()
            candidates += self.scheduled_outages_on(day)
            candidates += self.scheduled_outages_on(day - timedelta(days=1))
        return next((o for o in candidates if o.covers(at)), None)

    def hour_events(self, hour_start: datetime) -> list[ConnectorEvent]:
        """Every item the product saw in the hour from ``hour_start`` (deterministic)."""
        if not self.generate:
            return []
        g = rng(self.spec.id, "items", hour_start.isoformat())
        events: list[ConnectorEvent] = []
        for index in range(items_in_hour(self.spec, hour_start)):
            observed = hour_start + timedelta(seconds=g.randrange(3600))
            published = observed + timedelta(seconds=self.delay_seconds(g))
            outage = self.outage_at(observed) or self.outage_at(published)
            truncated = False
            if outage is not None:
                published = outage.end + timedelta(seconds=g.randrange(BACKLOG_SPREAD_SECONDS))
                truncated = g.random() < outage.truncated_ratio
            item = self.build(g, observed, published)
            payload = item.payload
            if truncated:
                payload = products.truncate(payload, self.required)
            elif g.random() < self.spec.malformed_rate:
                payload = products.corrupt(g, payload, self.required)
            event_id = f"{self.spec.id}-{hour_start:%Y%m%d%H}-{index:04d}"
            events.append(self._event(event_id, item, payload, published))
            if g.random() < self.spec.resend_rate:
                again = published + timedelta(seconds=g.randrange(30, 900))
                events.append(self._event(f"{event_id}-r", item, item.payload, again))
        return events

    @staticmethod
    def _event(
        event_id: str, item: RawItem, payload: Payload, published: datetime
    ) -> ConnectorEvent:
        return ConnectorEvent(
            id=event_id,
            kind=item.kind,
            occurred_at=published,
            entity_ids=item.entity_ids,
            payload=payload,
        )

    def published_between(self, start: datetime, end: datetime) -> Iterator[ConnectorEvent]:
        """Items published in ``[start, end)``, generated without caching (the backfill)."""
        for hour in hours(start - LOOKBEHIND, end):
            for event in self.hour_events(hour):
                if start <= event.occurred_at < end:
                    yield event
        for event in self._published:
            if start <= event.occurred_at < end:
                yield event

    def _cached(self, hour: datetime) -> list[ConnectorEvent]:
        found = self._hours.get(hour)
        if found is None:
            found = self.hour_events(hour)
            self._hours[hour] = found
        return found

    def publish(
        self,
        kind: str,
        payload: Payload,
        *,
        entity_ids: list[str] | None = None,
        at: datetime | None = None,
        event_id: str | None = None,
    ) -> ConnectorEvent:
        """Publish one item now (or at ``at``), in the product's shape."""
        published = at if at is not None else self._now()
        identifier = event_id or f"{self.spec.id}-manual-{len(self._published) + 1:06d}"
        if any(e.id == identifier for e in self._published):
            msg = f"{self.connector_id}: event {identifier} already exists"
            raise ValueError(msg)
        event = ConnectorEvent(
            id=identifier,
            kind=kind,
            occurred_at=published,
            entity_ids=entity_ids or [],
            payload=payload,
        )
        self._published.append(event)
        return event

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        if since.tzinfo is None or since.utcoffset() is None:
            msg = "HTTP 400 Bad Request: since must carry a time zone"
            raise PermanentConnectorError(msg)
        await self._enter("fetch_events")
        now = self._now()
        if self.outage_at(now) is not None:
            msg = f"{self.product}: collector unreachable"
            raise ConnectorUnavailableError(msg)
        candidates = list(self._published)
        if self.generate:
            for hour in hours(since - LOOKBEHIND, now):
                candidates.extend(self._cached(hour))
            oldest = floor_hour(now) - KEEP
            for hour in [h for h in self._hours if h < oldest]:
                del self._hours[hour]
        selected = [e for e in candidates if since <= e.occurred_at <= now]
        selected.sort(key=lambda e: (e.occurred_at, e.id))
        return [e.model_copy(deep=True) for e in selected]

    def _inventory(self) -> list[InventoryItem]:
        return []

    def _state(self) -> Payload:
        return {
            "outages": [f"{iso(o.start)}/{iso(o.end)}" for o in self.outages],
            "published": len(self._published),
        }


class SentinelSource(SignalSourceMock):
    spec = SENTINEL
    connector_id = SENTINEL.id
    product = SENTINEL.product
    required = ("SystemAlertId", "AlertName", "AlertSeverity", "StartTime")

    def build(self, g: Random, observed: datetime, published: datetime) -> RawItem:
        return products.sentinel(g, observed, published)


class DefenderXdrSource(SignalSourceMock):
    spec = DEFENDER_XDR
    connector_id = DEFENDER_XDR.id
    product = DEFENDER_XDR.product
    required = ("id", "title", "severity", "firstActivityDateTime")

    def build(self, g: Random, observed: datetime, published: datetime) -> RawItem:
        return products.defender_xdr(g, observed, published)


class DefenderOfficeSource(SignalSourceMock):
    """Alerts of Defender for Office 365. The same product as the ``defender-office``
    action mock of the suite; keep the two in separate registries."""

    spec = DEFENDER_OFFICE
    connector_id = DEFENDER_OFFICE.id
    product = DEFENDER_OFFICE.product
    required = ("AlertId", "Name", "Severity", "AlertTime")

    def build(self, g: Random, observed: datetime, published: datetime) -> RawItem:
        return products.defender_office(g, observed, published)


class EntraProtectionSource(SignalSourceMock):
    spec = ENTRA_PROTECTION
    connector_id = ENTRA_PROTECTION.id
    product = ENTRA_PROTECTION.product
    required = ("id", "riskEventType", "riskLevel", "detectedDateTime", "userPrincipalName")

    def build(self, g: Random, observed: datetime, published: datetime) -> RawItem:
        return products.entra_protection(g, observed, published)

    def delay_seconds(self, g: Random) -> int:
        low, high = self.spec.delay_seconds
        return products.entra_delay(g, low, high)


class FortiAnalyzerSource(SignalSourceMock):
    """FortiAnalyzer, whose log collector is unreachable on roughly one night in eleven
    (01:40 to 03:00 UTC), which the dashboard history shows as lag and errors.

    Every hour it also reports the print server's printer discovery (``PRT-ZH-01``,
    ``198.51.100.110``) as a ``tcp_port_scan``, a few minutes past the hour: the recurring
    noise of the suppressions demo (FT-030, ADR 0025 S9). It has a generator of its own, so
    the other items of the hour stay exactly as they were."""

    spec = FORTIANALYZER
    connector_id = FORTIANALYZER.id
    product = FORTIANALYZER.product
    required = ("alertid", "alerttime", "severity", "logtype")

    def build(self, g: Random, observed: datetime, published: datetime) -> RawItem:
        return products.fortianalyzer(g, observed, published)

    def hour_events(self, hour_start: datetime) -> list[ConnectorEvent]:
        events = super().hour_events(hour_start)
        if not self.generate:
            return events
        g = rng(self.spec.id, "printer-discovery", hour_start.isoformat())
        observed = hour_start + timedelta(minutes=7, seconds=g.randrange(60))
        published = observed + timedelta(seconds=self.delay_seconds(g))
        outage = self.outage_at(observed) or self.outage_at(published)
        if outage is not None:
            published = outage.end + timedelta(seconds=g.randrange(BACKLOG_SPREAD_SECONDS))
        item = products.printer_discovery(g, observed, published)
        event_id = f"{self.spec.id}-{hour_start:%Y%m%d%H}-printer"
        events.append(self._event(event_id, item, item.payload, published))
        return events

    def scheduled_outages_on(self, day: date) -> list[SourceOutage]:
        if rng(self.spec.id, "outage", day.isoformat()).random() >= 1 / 11:
            return []
        start = datetime(day.year, day.month, day.day, 1, 40, tzinfo=UTC)
        return [SourceOutage(start, start + timedelta(minutes=80), truncated_ratio=0.2)]


class DlpGatewaySource(SignalSourceMock):
    spec = DLP_GATEWAY
    connector_id = DLP_GATEWAY.id
    product = DLP_GATEWAY.product
    required = ("incident_id", "detected_at", "policy_name", "severity", "action")

    def build(self, g: Random, observed: datetime, published: datetime) -> RawItem:
        return products.dlp_gateway(g, observed, published)


class ReportPhishingSource(SignalSourceMock):
    spec = REPORT_PHISHING
    connector_id = REPORT_PHISHING.id
    product = REPORT_PHISHING.product
    required = ("messageId", "reportedBy", "reportedAt", "original")

    def build(self, g: Random, observed: datetime, published: datetime) -> RawItem:
        return products.report_phishing(g, observed, published)


class PortalSource(SignalSourceMock):
    """Staff portal reports. Never generated: KN-015 hands them to the intake, and tests
    ``publish`` them here."""

    spec = PORTAL
    connector_id = PORTAL.id
    product = PORTAL.product
    required = ("reportId", "submittedAt", "category")

    def build(self, g: Random, observed: datetime, published: datetime) -> RawItem:
        msg = "the portal is never generated"
        raise NotImplementedError(msg)


SOURCE_CLASSES: tuple[type[SignalSourceMock], ...] = (
    SentinelSource,
    DefenderXdrSource,
    DefenderOfficeSource,
    EntraProtectionSource,
    FortiAnalyzerSource,
    DlpGatewaySource,
    ReportPhishingSource,
    PortalSource,
)
