"""The 30-day preview of a scope (ADR 0025 S2, S5): what it would have matched.

A read, written nowhere. The counts cover every stored signal of the scope's source in the
last 30 days, up to ``VIBESOAR_SUPPRESSIONS_PREVIEW_MAX_ROWS`` (newest first; ``truncated``
when the bound cut it). They are read in KNOTS' system scope, because a count over only the
signals the caller may read would understate what a suppression hides; only counts leave
it, plus up to 50 ids of unlinked signals the caller may read (``signal.read``, capped by
their classification). Titles and entities never leave this module.

Each signal is compared with the pure ``vibesoar_policy.suppressions.match``, as the worker
compares it: the floors of the signal itself (never ``high`` or ``critical``, never a
reported mail, a portal report, a DLP hit, a ``cid`` signal or a host of a tier-0 service)
and the scope. The stored signals carry no category and no rule id, so a scope that names
one is compared as if they matched (``uncheckedKeys``: the counts are an upper bound).
Canary signals are never suppressed (SG3) and are counted apart.

The hash (``previewSha256``) covers the counts, not the ids or the approval steps; the
request stores it with the preview, and every decision names it (CF-T15).
"""

import hashlib
import json
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Final
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.inventory import HOST_SERVICE_INSTANCE_ATTRIBUTE, ServiceCriticality
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import (
    MAX_PREVIEW_SIGNAL_IDS,
    PREVIEW_DAYS,
    SuppressionApprovalStep,
    SuppressionOutcome,
    SuppressionPreview,
    SuppressionPreviewCount,
    SuppressionPreviewDay,
    SuppressionRefusalReason,
    SuppressionScope,
    SuppressionState,
    UncheckedKey,
)
from vibesoar_db import models as db
from vibesoar_db.rls import system_writes
from vibesoar_policy import Action, can
from vibesoar_policy.config.detection.compiled import SuppressionGuardrails
from vibesoar_policy.signals import signal_resource
from vibesoar_policy.suppressions import (
    ActiveSuppression,
    HostService,
    MatchSignal,
    match,
)

WINDOW: Final = timedelta(days=PREVIEW_DAYS)
PREVIEW_ID: Final = "SUP-1"
"""The id the scope is matched under: any id; the preview has one suppression only."""


@dataclass(frozen=True)
class StoredSignal:
    """What the preview reads of one stored signal (never leaves this module)."""

    id: UUID
    kind: SignalKind
    severity: SignalSeverity
    title: str
    classification: Classification
    entity_ids: tuple[str, ...]
    received_at: datetime
    disposition: SignalDisposition
    linked: bool
    testing: bool


def unchecked_keys(scope: SuppressionScope) -> list[UncheckedKey]:
    found: list[UncheckedKey] = []
    if scope.detection.category is not None:
        found.append("category")
    if scope.detection.rule_id is not None:
        found.append("ruleId")
    return found


def as_match_signal(source_id: str, scope: SuppressionScope, signal: StoredSignal) -> MatchSignal:
    """The signal as matching reads it; the keys signals do not store are taken as given."""
    return MatchSignal(
        source_id=source_id,
        kind=signal.kind,
        severity=signal.severity,
        title=signal.title,
        classification=signal.classification,
        entity_ids=signal.entity_ids,
        category=scope.detection.category,
        rule_id=scope.detection.rule_id,
        testing=signal.testing,
    )


def counts_sha256(fields: Mapping[str, object]) -> str:
    text = json.dumps(fields, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(text.encode()).hexdigest()


@dataclass(frozen=True)
class PreviewInput:
    scope: SuppressionScope
    outcome: SuppressionOutcome
    since: datetime
    until: datetime
    truncated: bool
    signals: Sequence[StoredSignal]
    hosts: Mapping[str, HostService]


def evaluate(
    facts: PreviewInput,
    guardrails: SuppressionGuardrails | None,
    readable: Mapping[UUID, bool],
    *,
    approval_steps: Sequence[SuppressionApprovalStep] = (),
    refusals: Sequence[SuppressionRefusalReason] = (),
) -> SuppressionPreview:
    """The preview of ``facts`` (pure). ``readable``: the signal ids the caller may read."""
    candidate = ActiveSuppression(
        id=PREVIEW_ID,
        revision=1,
        state=SuppressionState.ACTIVE,
        scope=facts.scope,
        outcome=facts.outcome,
        starts_at=facts.since,
        expires_at=facts.until + timedelta(seconds=1),
    )
    per_day: dict[date, Counter[SignalDisposition]] = defaultdict(Counter)
    ids: list[str] = []
    canaries = 0
    for signal in facts.signals:
        found = match(
            as_match_signal(facts.scope.source_id, facts.scope, signal),
            [candidate],
            guardrails,
            signal.received_at,
            facts.hosts,
        )
        if found is None:
            continue
        if found.canary:
            canaries += 1
            continue
        per_day[signal.received_at.astimezone(UTC).date()][signal.disposition] += 1
        if len(ids) < MAX_PREVIEW_SIGNAL_IDS and readable.get(signal.id, False):
            ids.append(str(signal.id))
    days = [
        SuppressionPreviewDay(
            day=day,
            matched=sum(counter.values()),
            by_disposition=[
                SuppressionPreviewCount(disposition=d, count=counter[d])
                for d in SignalDisposition
                if counter[d]
            ],
        )
        for day, counter in sorted(per_day.items())
    ]
    matched = sum(d.matched for d in days)
    counted = {
        "since": facts.since.isoformat(),
        "until": facts.until.isoformat(),
        "rowsScanned": len(facts.signals),
        "truncated": facts.truncated,
        "matched": matched,
        "days": [d.model_dump(mode="json", by_alias=True) for d in days],
    }
    return SuppressionPreview(
        since=facts.since,
        until=facts.until,
        rows_scanned=len(facts.signals),
        truncated=facts.truncated,
        matched=matched,
        max_per_day=max((d.matched for d in days), default=0),
        days=days,
        canaries_skipped=canaries,
        unchecked_keys=unchecked_keys(facts.scope),
        signal_ids=ids,
        approval_steps=list(approval_steps),
        refusals=list(refusals),
        preview_sha256=counts_sha256(counted),
    )


async def canonical(session: AsyncSession, refs: Sequence[str]) -> dict[str, str]:
    """Each ref resolved through ``entity_aliases`` (read only), as the worker compares."""
    if not refs:
        return {}
    rows = await session.execute(
        select(db.EntityAlias.alias, db.EntityAlias.entity_id).where(
            db.EntityAlias.alias.in_(list(refs))
        )
    )
    return {str(alias): str(entity) for alias, entity in rows}


async def host_services(session: AsyncSession, entity_ids: Sequence[str]) -> dict[str, HostService]:
    """The inventory service and tier of each host (SG7, and ``service`` scopes)."""
    devices = sorted({e for e in entity_ids if e.startswith("device:")})
    if not devices:
        return {}
    instance = db.Entity.attributes[HOST_SERVICE_INSTANCE_ATTRIBUTE].astext
    rows = await session.execute(
        select(db.Entity.id, db.Service.id, db.Service.criticality)
        .join(db.ServiceInstance, db.ServiceInstance.id == instance)
        .join(db.Service, db.Service.id == db.ServiceInstance.service_id)
        .where(db.Entity.id.in_(devices))
    )
    return {
        str(host): HostService(str(service), ServiceCriticality(tier))
        for host, service, tier in rows
    }


async def read_signals(
    session: AsyncSession, source_id: str, now: datetime, max_rows: int
) -> tuple[list[StoredSignal], bool, dict[str, HostService]]:
    """The source's signals of the last 30 days, newest first, at most ``max_rows`` (and
    whether the bound cut them), with their hosts' services. System scope: counts only."""
    since = now - WINDOW
    async with system_writes(session):
        rows = list(
            await session.execute(
                select(
                    db.Signal.id,
                    db.Signal.kind,
                    db.Signal.severity,
                    db.Signal.title,
                    db.Signal.classification,
                    db.Signal.entity_refs,
                    db.Signal.received_at,
                    db.Signal.disposition,
                    db.Signal.ticket_id,
                    db.Signal.testing,
                )
                .where(
                    db.Signal.source_id == source_id,
                    db.Signal.received_at >= since,
                    db.Signal.received_at <= now,
                )
                .order_by(db.Signal.received_at.desc())
                .limit(max_rows + 1)
            )
        )
        truncated = len(rows) > max_rows
        rows = rows[:max_rows]
        refs = sorted({str(r) for row in rows for r in row.entity_refs})
        aliases = await canonical(session, refs)
        hosts = await host_services(session, sorted(set(aliases.values()) | set(refs)))
    signals = [
        StoredSignal(
            id=row.id,
            kind=SignalKind(row.kind),
            severity=SignalSeverity(row.severity),
            title=row.title,
            classification=Classification(row.classification),
            entity_ids=tuple(dict.fromkeys(aliases.get(str(r), str(r)) for r in row.entity_refs)),
            received_at=row.received_at,
            disposition=SignalDisposition(row.disposition),
            linked=row.ticket_id is not None,
            testing=bool(row.testing),
        )
        for row in rows
    ]
    return signals, truncated, hosts


def readable_ids(principal: Principal, signals: Sequence[StoredSignal]) -> dict[UUID, bool]:
    """Unlinked signals the caller may read (``signal.read``, capped by classification);
    a linked signal's id is never sampled (its ticket decides, and the preview reads none)."""
    return {
        s.id: not s.linked
        and bool(
            can(principal, Action.SIGNAL_READ, signal_resource(str(s.id), s.classification, None))
        )
        for s in signals
    }


async def compute(
    session: AsyncSession,
    principal: Principal,
    scope: SuppressionScope,
    outcome: SuppressionOutcome,
    now: datetime,
    *,
    max_rows: int,
    guardrails: SuppressionGuardrails | None,
    approval_steps: Sequence[SuppressionApprovalStep] = (),
    refusals: Sequence[SuppressionRefusalReason] = (),
) -> SuppressionPreview:
    signals, truncated, hosts = await read_signals(session, scope.source_id, now, max_rows)
    facts = PreviewInput(scope, outcome, now - WINDOW, now, truncated, signals, hosts)
    return evaluate(
        facts,
        guardrails,
        readable_ids(principal, signals),
        approval_steps=approval_steps,
        refusals=refusals,
    )
