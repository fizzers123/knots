"""The SOC's suppressions where signals become work items (FT-030, ADR 0025 S2, S4).

Both paths call :class:`OperationalSuppressions`: the signal intake's correlator
(``signals.SignalCorrelator``, after the standing rules) and the VS-020 poll
(``service.DetectionService.ingest``, after the duplicate check). The decision itself is
the pure ``vibesoar_policy.suppressions.match``; this module only reads its inputs and
records what it did.

- **The active set** is a per-instance cache, reloaded when ``max(suppressions.revision_seq)``
  moves (every insert and update draws from a sequence), checked at most every
  ``VIBESOAR_SUPPRESSIONS_CACHE_SECONDS`` (5, bounded 1 to 30), indexed by source. Expiry is
  compared with the caller's clock, never with the cache's age, so a suppression ends at its
  ``expiresAt`` exactly.
- **The guardrails** are the loaded ``detection`` version's (``guardrails_in_force``). Without
  one, nothing matches: signals flow as if no suppression existed (fail visible, S1).
  ``VIBESOAR_SUPPRESSIONS_ENABLED=false`` makes matching a no-op, with
  ``knots_suppressions_enabled 0``.
- **Never silent** (S4): every match writes one ``suppression_matches`` row (insert-only) with
  what it did (``suppressed``, ``downgraded``, ``joined_open_case``, ``canary_not_suppressed``)
  and counts ``knots_suppression_matches_total{source,outcome}`` (no suppression id in a label,
  so the cardinality stays bounded). No audit record per match: the daily digest of step 2b
  chains the day's match ids into the audit trail.

The inventory is read only when the source has an active suppression: the tier of the hosts a
signal names (SG7, again per signal) and the service of a ``service`` scope.
"""

import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime

from prometheus_client import Counter, Gauge
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Classification, EntityKind
from vibesoar_contracts.inventory import HOST_SERVICE_INSTANCE_ATTRIBUTE, ServiceCriticality
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import (
    SuppressionDetectionKey,
    SuppressionMatchOutcome,
    SuppressionScope,
    SuppressionState,
)
from vibesoar_db import models as db
from vibesoar_db.models import Suppression as SuppressionRow
from vibesoar_db.models import SuppressionMatch as MatchRow
from vibesoar_policy.config.detection.active import guardrails_in_force
from vibesoar_policy.suppressions import (
    ActiveSuppression,
    HostService,
    MatchSignal,
    SuppressionMatch,
    match,
)
from vibesoar_worker.inventory import store as inventory_store

MATCHES = Counter(
    "knots_suppression_matches_total",
    "Signals an active SOC suppression matched, by what it did (ADR 0025 S4).",
    ["source", "outcome"],
)
ENABLED = Gauge(
    "knots_suppressions_enabled",
    "1 while the SOC's suppressions may match (VIBESOAR_SUPPRESSIONS_ENABLED), else 0.",
)


class SuppressionSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_SUPPRESSIONS_", env_file=".env", extra="ignore", frozen=True
    )

    enabled: bool = True
    """``false``: matching is a no-op (fail visible, a warning on ``/readyz``)."""
    cache_seconds: int = Field(default=5, ge=1, le=30)


def scope_of(row: SuppressionRow) -> SuppressionScope:
    return SuppressionScope(
        source_id=row.source_id,
        kinds=[SignalKind(k) for k in row.kinds],
        severities=[SignalSeverity(s) for s in row.severities],
        detection=SuppressionDetectionKey(
            category=row.detection_category,
            title=row.detection_title,
            title_prefix=row.detection_title_prefix,
            rule_id=row.detection_rule_id,
        ),
        entities=list(row.entity_ids),
        service_id=row.service_id,
    )


def active_of(row: SuppressionRow) -> ActiveSuppression:
    return ActiveSuppression(
        id=row.id,
        revision=row.revision,
        state=row.state,
        scope=scope_of(row),
        outcome=row.outcome,
        starts_at=row.starts_at,
        expires_at=row.expires_at,
    )


class ActiveSet:
    """The active suppressions by source, reloaded when ``revision_seq`` moves."""

    def __init__(self, cache_seconds: int, clock: Callable[[], float] = time.monotonic) -> None:
        self._cache_seconds = cache_seconds
        self._clock = clock
        self._checked: float | None = None
        self._seq: int | None = None
        self._by_source: dict[str, tuple[ActiveSuppression, ...]] = {}

    def stale(self) -> bool:
        return self._checked is None or self._clock() - self._checked >= self._cache_seconds

    def cached(self, source_id: str) -> bool:
        """Whether the cache (fresh or not) holds an active suppression of ``source_id``."""
        return source_id in self._by_source

    async def for_source(
        self, session: AsyncSession, source_id: str
    ) -> tuple[ActiveSuppression, ...]:
        now = self._clock()
        if self.stale():
            seq = int(
                await session.scalar(
                    select(func.coalesce(func.max(SuppressionRow.revision_seq), 0))
                )
                or 0
            )
            if seq != self._seq:
                rows = await session.scalars(
                    select(SuppressionRow).where(SuppressionRow.state == SuppressionState.ACTIVE)
                )
                found: dict[str, list[ActiveSuppression]] = {}
                for row in rows:
                    found.setdefault(row.source_id, []).append(active_of(row))
                self._by_source = {k: tuple(v) for k, v in found.items()}
                self._seq = seq
            self._checked = now
        return self._by_source.get(source_id, ())


IP_PREFIX = "ip:"
HOST_IP_ATTRIBUTE = "ipAddress"
"""The inventory's address of a host (``attributes.ipAddress``, the CMDB sync)."""


async def tier0_addresses(
    session: AsyncSession, entity_ids: Sequence[str]
) -> dict[str, HostService]:
    """The ``ip:`` entities the signal names that are the address of a host of a tier-0
    service, each with that service (FT-090, FT-R2). Only tier 0: the floor (SG7) is all
    an address stands for; a ``service`` scope still matches the hosts it names."""
    addresses = {e.removeprefix(IP_PREFIX): e for e in entity_ids if e.startswith(IP_PREFIX)}
    if not addresses:
        return {}
    instance = db.Entity.attributes[HOST_SERVICE_INSTANCE_ATTRIBUTE].astext
    address = db.Entity.attributes[HOST_IP_ATTRIBUTE].astext
    rows = await session.execute(
        select(address, db.Service.id)
        .join(db.ServiceInstance, db.ServiceInstance.id == instance)
        .join(db.Service, db.Service.id == db.ServiceInstance.service_id)
        .where(
            address.in_(sorted(addresses)),
            db.Entity.kind == EntityKind.DEVICE,
            db.Service.criticality == ServiceCriticality.TIER0,
        )
    )
    return {
        addresses[str(ip)]: HostService(str(service_id), ServiceCriticality.TIER0)
        for ip, service_id in rows
        if str(ip) in addresses
    }


async def hosts_of(session: AsyncSession, entity_ids: Sequence[str]) -> dict[str, HostService]:
    """The inventory service and tier of each host the signal names; an address of a
    tier-0 host counts as that host for the floor (:func:`tier0_addresses`)."""
    found = await inventory_store.host_services(
        session, [e for e in entity_ids if e.startswith("device:")]
    )
    hosts = {h.host_id: HostService(h.service_id, h.criticality) for h in found}
    return {**hosts, **await tier0_addresses(session, entity_ids)}


@dataclass(frozen=True)
class Matched:
    """A match and the signal it was made on, until its row is written."""

    found: SuppressionMatch
    signal: MatchSignal


class OperationalSuppressions:
    """The matching step of one process (one per correlator or detection service)."""

    def __init__(
        self,
        settings: SuppressionSettings | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.settings = settings if settings is not None else SuppressionSettings()
        self.active = ActiveSet(self.settings.cache_seconds, clock)
        ENABLED.set(1 if self.settings.enabled else 0)

    def may_match(self, source_id: str) -> bool:
        """Without a database read: ``False`` when nothing of ``source_id`` can match now
        (switched off, no guardrails loaded, or a fresh cache without one of its
        suppressions), so the caller needs no transaction and no entity resolution."""
        if not self.settings.enabled or guardrails_in_force() is None:
            return False
        return self.active.stale() or self.active.cached(source_id)

    async def decide(
        self, session: AsyncSession, signal: MatchSignal, now: datetime
    ) -> Matched | None:
        """The suppression that matches ``signal`` at ``now``, or ``None``. In the caller's
        transaction (system scope); reads the inventory only when a candidate exists."""
        if not self.settings.enabled:
            return None
        guardrails = guardrails_in_force()
        if guardrails is None:
            return None
        candidates = await self.active.for_source(session, signal.source_id)
        if not candidates:
            return None
        hosts = await hosts_of(session, signal.entity_ids)
        found = match(signal, candidates, guardrails, now, hosts)
        return None if found is None else Matched(found, signal)


async def record_match(
    session: AsyncSession,
    matched: Matched,
    outcome: SuppressionMatchOutcome,
    *,
    signal_id: uuid.UUID | None,
    external_id: str,
    observed_at: datetime,
    ticket_id: str | None = None,
    now: datetime,
) -> None:
    """One ``suppression_matches`` row and the metric (S4). Ids and enums only."""
    signal = matched.signal
    session.add(
        MatchRow(
            suppression_id=matched.found.suppression_id,
            revision=matched.found.revision,
            signal_id=signal_id,
            source_id=signal.source_id,
            external_id=external_id[:200],
            kind=signal.kind,
            severity=signal.severity,
            observed_at=observed_at,
            matched_at=now,
            entity_ids=list(signal.entity_ids),
            classification=signal.classification,
            outcome=outcome,
            ticket_id=ticket_id,
        )
    )
    await session.flush()
    if not signal.testing:
        MATCHES.labels(signal.source_id, outcome.value).inc()


def match_signal(
    *,
    source_id: str,
    kind: SignalKind,
    severity: SignalSeverity,
    title: str,
    classification: Classification,
    entity_ids: Sequence[str],
    category: str | None = None,
    rule_id: str | None = None,
    testing: bool = False,
) -> MatchSignal:
    return MatchSignal(
        source_id=source_id,
        kind=kind,
        severity=severity,
        title=title,
        classification=classification,
        entity_ids=tuple(entity_ids),
        category=category,
        rule_id=rule_id,
        testing=testing,
    )
