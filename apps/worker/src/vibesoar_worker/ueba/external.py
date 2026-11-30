"""An external UEBA product's alert risk, imported next to KNOTS Simple UEBA (FT-022).

Exabeam's public API has no per-user score: it scores **alerts** (FT-021). Its alerts
reach UEBA's Gold ``ueba.external_risk`` (``capabilities/ueba/gold.ipynb``), one record per
alert about a user with Exabeam's own risk score and the rules behind it. When the UEBA
``detect`` step provider names the product (``exabeam`` or ``builtin+exabeam``,
``providers.py``), each run reads those records and stores, per user, the product's
**alert risk** on the user entity under ``attributes.uebaExternal.<product>``:

- ``score``: the highest risk score of the product's alerts about the user in the last
  :data:`WINDOW_DAYS` days, the product's own number, unchanged (never a KNOTS judgement,
  never blended with KNOTS Simple UEBA's score);
- ``priority``: the highest priority the product gave one of those alerts;
- ``alerts``: the alerts behind it (at most :data:`MAX_ALERTS`, the riskiest first), each
  with its id, name, score, priority, time, the number of rules and techniques and the
  names of its first rules.

A user without such an alert has no alert risk: an entry from an earlier run is removed.
Nothing is written when the product's Gold is unavailable (no Gold runtime in this
process) or degraded: the previous entries stay and the product goes into ``degraded``
(NFR-12). With ``builtin``, the default, nothing here runs: nothing reads the product's
data. A change emits one ``entity.upserted`` outbox event naming the source, never a value
(NFR-07); an entry that only differs in ``computedAt`` is not written again.
"""

from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Final, Literal, Protocol

import structlog
from pydantic import AwareDatetime, Field
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.enums import Capability, EntityKind
from vibesoar_contracts.ids import ConnectorId
from vibesoar_contracts.notebooks import DatasetInput
from vibesoar_contracts.silver import RiskAlertRecord
from vibesoar_db import models as db
from vibesoar_worker.ueba import weights
from vibesoar_worker.ueba.models import EXTERNAL_ATTRIBUTE
from vibesoar_worker.ueba.store import resolve_user

if TYPE_CHECKING:
    from vibesoar_worker.capability_data.settings import Sessions

log = structlog.get_logger("vibesoar.ueba")

EXTERNAL_RISK: Final = "gold.ueba.external_risk"
WINDOW_DAYS: Final = weights.WINDOW_DAYS
"""The alerts of the last 30 days count, as KNOTS Simple UEBA's window."""
MAX_ALERTS: Final = 20
MAX_RULE_NAMES: Final = 3
RULE_VERSION: Final = "highest alert risk v1"
"""How KNOTS reads the product's alerts as one number per user (the highest)."""
PRIORITY_RANK: Final = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
"""Exabeam's alert priorities, lowest first; an unknown one ranks below ``INFO``."""
_VOLATILE: Final = ("computedAt",)


class ExternalAlert(ContractModel):
    """One alert behind a user's alert risk, as the product sent it."""

    alert_id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=300)
    risk_score: int = Field(ge=0)
    priority: str | None = None
    created_at: AwareDatetime
    rules: int = Field(ge=0)
    techniques: int = Field(ge=0)
    rule_names: list[str] = Field(default_factory=list, max_length=MAX_RULE_NAMES)


class ExternalAlertRisk(ContractModel):
    """``attributes.uebaExternal.<product>``: the product's alert risk of one user."""

    mode: Literal["alert_risk"] = "alert_risk"
    source: ConnectorId
    score: int = Field(ge=0, description="The highest alert risk score, the product's own.")
    priority: str | None = None
    alert_count: int = Field(ge=1)
    alerts: list[ExternalAlert] = Field(min_length=1, max_length=MAX_ALERTS)
    window_days: int = WINDOW_DAYS
    rule_version: str = RULE_VERSION
    complete: bool = True
    computed_at: AwareDatetime


class ExternalRiskGold(Protocol):
    """What the import reads: UEBA's Gold ``external_risk`` and whether a source is
    degraded."""

    async def external_risk(self) -> Sequence[RiskAlertRecord]: ...

    async def degraded(self, source: str, now: datetime) -> bool: ...


@dataclass(frozen=True)
class StoredExternalRisk:
    """The stored Gold records (system scope sessions) and ``scheduled_reads``."""

    sessions: "Sessions"

    async def external_risk(self) -> list[RiskAlertRecord]:
        from vibesoar_layers.datasets import DatasetReader, PageCursor
        from vibesoar_layers.datasets.reader import MAX_PAGE

        reader = DatasetReader(Capability.UEBA, [DatasetInput(dataset=EXTERNAL_RISK)])
        found: list[RiskAlertRecord] = []
        after: PageCursor | None = None
        async with self.sessions() as session, session.begin():
            while True:
                page = await reader.read_as(
                    session, EXTERNAL_RISK, RiskAlertRecord, after=after, limit=MAX_PAGE
                )
                found.extend(r.record for r in page.records)
                if page.next is None:
                    return found
                after = page.next

    async def degraded(self, source: str, now: datetime) -> bool:
        from vibesoar_worker.capability_data.runtime import source_degraded

        return await source_degraded(self.sessions, source, now)


async def external_gold_source() -> ExternalRiskGold | None:
    """The Gold the import reads, or ``None`` where this process runs no Gold runtime
    (``VIBESOAR_CONNECTOR_SOURCE=content``): the product's alerts exist only in Gold, so
    there is no legacy path, and the capability switch (which moves KNOTS Simple UEBA's own
    observations to Gold) does not apply."""
    from vibesoar_worker.capability_data.runtime import consumer_sessions

    sessions = consumer_sessions()
    return None if sessions is None else StoredExternalRisk(sessions)


ExternalSource = Callable[[], Awaitable[ExternalRiskGold | None]]


def _rank(priority: str | None) -> int:
    return PRIORITY_RANK.get(priority or "", -1)


def _alert(record: RiskAlertRecord) -> ExternalAlert:
    return ExternalAlert(
        alert_id=record.alert_id,
        name=record.alert_name,
        risk_score=record.risk_score,
        priority=record.priority,
        created_at=record.created_at,
        rules=len(record.rules),
        techniques=len(record.techniques),
        rule_names=[r.name[:120] for r in record.rules[:MAX_RULE_NAMES]],
    )


def alert_risks(
    records: Sequence[RiskAlertRecord], source: str, now: datetime
) -> dict[str, ExternalAlertRisk]:
    """Per user login, the product's alert risk over the window (pure)."""
    since = now - timedelta(days=WINDOW_DAYS)
    by_user: dict[str, list[RiskAlertRecord]] = {}
    for record in records:
        if record.source_id != source or not since <= record.created_at <= now:
            continue
        login = record.user_id.split(":", 1)[1].lower()
        by_user.setdefault(login, []).append(record)
    found: dict[str, ExternalAlertRisk] = {}
    for login, alerts in sorted(by_user.items()):
        ordered = sorted(
            alerts, key=lambda r: (-r.risk_score, -r.created_at.timestamp(), r.alert_id)
        )
        top = max(alerts, key=lambda r: _rank(r.priority))
        found[login] = ExternalAlertRisk(
            source=source,
            score=ordered[0].risk_score,
            priority=top.priority if _rank(top.priority) >= 0 else None,
            alert_count=len(alerts),
            alerts=[_alert(r) for r in ordered[:MAX_ALERTS]],
            computed_at=now,
        )
    return found


@dataclass
class ExternalOutcome:
    stored: list[str] = field(default_factory=list)
    """Entities whose alert risk was written (new or changed)."""
    unchanged: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    """Entities whose earlier alert risk was removed: no alert in the window any more."""
    not_in_graph: list[str] = field(default_factory=list)
    degraded: bool = False


def _stable(value: object) -> object:
    if isinstance(value, dict):
        return {k: v for k, v in value.items() if k not in _VOLATILE}
    return value


async def _locked(session: AsyncSession, entity_id: str) -> db.Entity | None:
    row = await session.scalar(
        select(db.Entity)
        .where(db.Entity.id == entity_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return row if row is not None and row.kind is EntityKind.USER else None


def _event(entity_id: str, source: str) -> db.OutboxEvent:
    return db.OutboxEvent(
        event_type="entity.upserted",
        aggregate_type="entity",
        aggregate_id=entity_id,
        actor_id=None,
        payload={"source": source, "created": False, "aliasesAdded": 0},
    )


def _entries(row: db.Entity) -> dict[str, object]:
    value = row.attributes.get(EXTERNAL_ATTRIBUTE)
    return dict(value) if isinstance(value, dict) else {}


async def store_alert_risks(
    session: AsyncSession, source: str, risks: dict[str, ExternalAlertRisk]
) -> ExternalOutcome:
    """Write every user's alert risk of ``source`` and remove the ones without an alert
    any more. Only flushes; the caller owns the transaction."""
    outcome = ExternalOutcome()
    kept: set[str] = set()
    for login, risk in risks.items():
        entity_id = await resolve_user(session, login)
        row = None if entity_id is None else await _locked(session, entity_id)
        if entity_id is None or row is None:
            outcome.not_in_graph.append(login)
            continue
        kept.add(entity_id)
        value = risk.model_dump(mode="json", by_alias=True)
        entries = _entries(row)
        if _stable(entries.get(source)) == _stable(value):
            outcome.unchanged.append(entity_id)
            continue
        row.attributes = {**row.attributes, EXTERNAL_ATTRIBUTE: {**entries, source: value}}
        if source not in row.sources:
            row.sources = [*row.sources, source]
        row.updated_at = risk.computed_at
        outcome.stored.append(entity_id)
        session.add(_event(entity_id, source))
    stale = await session.scalars(
        select(db.Entity.id).where(
            db.Entity.kind == EntityKind.USER,
            db.Entity.attributes.has_key(EXTERNAL_ATTRIBUTE),
        )
    )
    for entity_id in sorted(set(stale) - kept):
        row = await _locked(session, entity_id)
        if row is None:
            continue
        entries = _entries(row)
        if source not in entries:
            continue
        del entries[source]
        attributes = {k: v for k, v in row.attributes.items() if k != EXTERNAL_ATTRIBUTE}
        row.attributes = {**attributes, EXTERNAL_ATTRIBUTE: entries} if entries else attributes
        outcome.removed.append(entity_id)
        session.add(_event(entity_id, source))
    await session.flush()
    return outcome


async def import_alert_risk(
    sessions: async_sessionmaker[AsyncSession],
    source: str,
    gold: ExternalRiskGold | None,
    now: datetime,
) -> ExternalOutcome:
    """Read ``source``'s alerts from Gold and store each user's alert risk. Unavailable or
    degraded Gold writes nothing (the previous entries stay)."""
    if gold is None:
        log.warning("ueba.external_unavailable", connector_id=source, error_type="NoGoldRuntime")
        return ExternalOutcome(degraded=True)
    try:
        if await gold.degraded(source, now):
            log.warning("ueba.source_degraded", connector_id=source, error_type="GoldDegraded")
            return ExternalOutcome(degraded=True)
        records = await gold.external_risk()
    except (SQLAlchemyError, OSError, ValueError) as error:
        log.warning("ueba.source_degraded", connector_id=source, error_type=type(error).__name__)
        return ExternalOutcome(degraded=True)
    risks = alert_risks(records, source, now)
    async with sessions() as session, session.begin():
        return await store_alert_risks(session, source, risks)
