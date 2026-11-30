"""One UEBA run: pick the mode, score or import, store on the user entities.

**Built in** (KNOTS Simple UEBA, SM-010) the score is a KNOTS decision (ADR 0016):

1. collect the observations and cut one decision context per user (``context.py``);
2. **request** a decision of ``ueba_user_risk`` for every user in the graph whose
   context changed since the stored score (new activity, or the window moved on);
3. **decide** the pending requests here, in the worker: the promoted decision flow
   ``simple-ueba`` in the flow sandbox, else the KNOTS default (``rules.py``). If that
   cannot run, the decision task (``vibesoar.decisions.ueba``) and the minute sweep
   take the requests over, and a later run stores the result;
4. **store** each finished decision on the user entity with its flow version or the
   fallback reason (``explain.py``); a pending one keeps the previous score.

**Which sources** (FT-022, ``providers.py``): the UEBA ``detect`` step provider. ``builtin``
(the default) runs the above and nothing else; ``builtin+exabeam`` runs it and imports
Exabeam's alert risk next to it (``external.py``); ``exabeam`` imports only that; another
connector id is overlay mode (``overlay.py``).
"""

import math
import uuid
from collections.abc import Callable
from datetime import UTC, datetime

import structlog
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.decisions import Decision, DecisionStatus
from vibesoar_contracts.enums import Capability, Step
from vibesoar_db import models as db
from vibesoar_policy.config.connectors.active import active_connectors
from vibesoar_worker.flows import decisions
from vibesoar_worker.flows.runner import FlowRunner, RepositorySettings
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.ueba import weights
from vibesoar_worker.ueba.collect import Collector, DirectoryUnavailableError, UebaSources
from vibesoar_worker.ueba.context import UebaContext, as_json, build_context, context_sha256
from vibesoar_worker.ueba.decision_spec import POINT
from vibesoar_worker.ueba.explain import to_scored
from vibesoar_worker.ueba.external import ExternalSource, external_gold_source, import_alert_risk
from vibesoar_worker.ueba.models import (
    RESTRICTED_ATTRIBUTE,
    UEBA_ATTRIBUTE,
    Mode,
    Observations,
    ScoredUser,
    UebaDecision,
)
from vibesoar_worker.ueba.overlay import OverlayImporter
from vibesoar_worker.ueba.peer_groups import build_peer_groups
from vibesoar_worker.ueba.providers import choice_of
from vibesoar_worker.ueba.scoring import subject_of
from vibesoar_worker.ueba.store import resolve_user, store_score

log = structlog.get_logger("vibesoar.ueba")

Now = Callable[[], datetime]
BUILTIN_PROVIDER = "builtin"


def _utcnow() -> datetime:
    return datetime.now(UTC)


class RunSummary(ContractModel):
    """What a run did. Ids and counts only, never scores or factors (NFR-15)."""

    mode: Mode
    provider: str
    stored: list[str]
    unchanged: list[str]
    not_in_graph: list[str]
    skipped: list[str]
    degraded: list[str]
    requested: list[str] = Field(default_factory=list)
    """Built in: users whose score was requested (their activity changed)."""
    pending: list[str] = Field(default_factory=list)
    """Built in: users whose decision is still pending; their previous score stays."""
    external_stored: list[str] = Field(default_factory=list)
    """An alert-risk product (FT-022): entities whose alert risk was written."""
    external_removed: list[str] = Field(default_factory=list)
    """An alert-risk product: entities whose earlier alert risk was removed."""


def _empty(mode: Mode) -> RunSummary:
    return RunSummary(
        mode=mode,
        provider=BUILTIN_PROVIDER,
        stored=[],
        unchanged=[],
        not_in_graph=[],
        skipped=[],
        degraded=[],
    )


async def resolve_provider(session: AsyncSession) -> str:
    """The ``ueba``/``detect`` step provider: the loaded ``connectors`` version's (FT-061);
    before the domain's first activation ``step_providers``; ``builtin`` when none is set."""
    version = active_connectors()
    if version is not None:
        return version.provider_for(Capability.UEBA, Step.DETECT)
    provider = await session.scalar(
        select(db.StepProvider.provider).where(
            db.StepProvider.capability == Capability.UEBA, db.StepProvider.step == Step.DETECT
        )
    )
    return provider or BUILTIN_PROVIDER


class UebaService:
    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        registry: ConnectorRegistry,
        *,
        sources: UebaSources | None = None,
        now: Now = _utcnow,
        flows: FlowRunner | None = None,
        external: ExternalSource = external_gold_source,
    ) -> None:
        self._sessions = sessions
        self.registry = registry
        self._collector = Collector(registry, sources)
        self._now = now
        self._flows = flows
        self._external = external

    def flow_runner(self) -> FlowRunner:
        """The runner of the decision flow: the configured flow repository and sandbox,
        on this service's (system scoped) sessions."""
        if self._flows is None:
            self._flows = FlowRunner(self._sessions, RepositorySettings().open(), SandboxSettings())
        return self._flows

    async def run(self, *, provider: str | None = None) -> RunSummary:
        """Score once with the provider. The built-in score needs the directory; a
        product's alert risk does not, so a directory outage still imports the alert risk
        before it raises: one outage does not stop the other source (NFR-12)."""
        now = self._now()
        if provider is None:
            async with self._sessions() as session:
                provider = await resolve_provider(session)
        choice = choice_of(provider)
        if choice.overlay is not None:
            users = await self._collector.directory_users()
            result = await OverlayImporter(self.registry, provider).run(users, now)
            summary = await self._store(
                result.scored, Mode.OVERLAY, provider, result.skipped, result.degraded
            )
        else:
            if choice.builtin:
                try:
                    observations = await self._collector.collect(now)
                except DirectoryUnavailableError:
                    await self._import_alert_risk(_empty(Mode.BUILTIN), choice.alert_risk, now)
                    raise
                summary = await self._delegate(observations, now)
            else:
                summary = _empty(Mode.ALERT_RISK)
            summary = await self._import_alert_risk(summary, choice.alert_risk, now)
            if choice.unsupported:
                log.warning("ueba.provider_unsupported", connector_ids=list(choice.unsupported))
            summary = summary.model_copy(
                update={
                    "provider": provider,
                    "degraded": [*summary.degraded, *choice.unsupported],
                }
            )
        mode = summary.mode
        log.info(
            "ueba.run",
            mode=mode.value,
            provider=provider,
            stored=len(summary.stored),
            unchanged=len(summary.unchanged),
            not_in_graph=len(summary.not_in_graph),
            skipped=len(summary.skipped),
            requested=len(summary.requested),
            pending=len(summary.pending),
            external_stored=len(summary.external_stored),
            external_removed=len(summary.external_removed),
            degraded=summary.degraded,
        )
        return summary

    async def _import_alert_risk(
        self, summary: RunSummary, products: tuple[str, ...], now: datetime
    ) -> RunSummary:
        """Import each product's alert risk, next to the built-in score (FT-022). Not
        called with ``builtin``: then nothing
        reads a product's data (not even whether a Gold runtime exists)."""
        if not products:
            return summary
        gold = await self._external()
        stored = list(summary.external_stored)
        removed = list(summary.external_removed)
        degraded = list(summary.degraded)
        missing = list(summary.not_in_graph)
        for product in products:
            outcome = await import_alert_risk(self._sessions, product, gold, now)
            stored.extend(outcome.stored)
            removed.extend(outcome.removed)
            missing.extend(u for u in outcome.not_in_graph if u not in missing)
            if outcome.degraded:
                degraded.append(product)
        return summary.model_copy(
            update={
                "external_stored": stored,
                "external_removed": removed,
                "degraded": degraded,
                "not_in_graph": missing,
            }
        )

    async def _delegate(self, observations: Observations, now: datetime) -> RunSummary:
        """Built in: a KNOTS decision per user (ADR 0016). A held decision (a failed flow
        run, LR-7) shows the newest finished decision meanwhile, if it is not shown yet;
        the pending one follows later. A failed decision (nothing could decide) keeps the
        old score."""
        groups = build_peer_groups(observations.users)
        contexts = {
            u.user_id: build_context(u, observations, groups, now)
            for u in sorted(observations.users, key=lambda u: u.user_id)
        }
        hashes = {user_id: context_sha256(c) for user_id, c in contexts.items()}
        missing: list[str] = []
        requested: list[str] = []
        asked: dict[str, uuid.UUID] = {}
        async with self._sessions() as session, session.begin():
            for user_id, context in contexts.items():
                entity_id = await resolve_user(session, user_id)
                if entity_id is None:
                    missing.append(user_id)
                    continue
                if await _stored_hash(session, entity_id) == hashes[user_id]:
                    continue
                asked[user_id] = await decisions.request(
                    session, POINT, subject_of(user_id), as_json(context), now=now
                )
                requested.append(user_id)
        if requested:
            await self._decide(len(requested))
        stored: list[str] = []
        unchanged: list[str] = []
        pending: list[str] = []
        async with self._sessions() as session, session.begin():
            for user_id, context in contexts.items():
                if user_id in missing:
                    continue
                entity_id = await resolve_user(session, user_id)
                if entity_id is None:
                    missing.append(user_id)
                    continue
                found = (
                    await decisions.get(session, asked[user_id])
                    if user_id in asked
                    else await decisions.latest(session, POINT, subject_of(user_id))
                )
                if found is not None and found.status is DecisionStatus.PENDING:
                    found = await _latest_finished(session, subject_of(user_id))
                    if found is None or await _stored_decision(session, entity_id) == str(found.id):
                        pending.append(user_id)
                        continue
                if found is None or await _stored_decision(session, entity_id) == str(found.id):
                    unchanged.append(entity_id)
                    continue
                scored = _scored(user_id, found, context, hashes[user_id], now)
                if scored is None:
                    log.warning("ueba.decision_failed", decision_id=str(found.id))
                    unchanged.append(entity_id)
                    continue
                outcome = await store_score(session, scored)
                if outcome.entity_id is None:
                    missing.append(user_id)
                elif outcome.changed:
                    stored.append(outcome.entity_id)
                else:
                    unchanged.append(outcome.entity_id)
        return RunSummary(
            mode=Mode.BUILTIN,
            provider=BUILTIN_PROVIDER,
            stored=stored,
            unchanged=unchanged,
            not_in_graph=sorted(set(missing)),
            skipped=[],
            degraded=observations.degraded,
            requested=requested,
            pending=pending,
        )

    async def _decide(self, count: int) -> None:
        """Decide the pending requests now; if the runner cannot, queue the decision task
        (the minute sweep is the backstop); the requests stay pending meanwhile."""
        try:
            runner = decisions.DecisionRunner(self.flow_runner())
            for _ in range(math.ceil(count / runner.settings.batch) + 1):
                if not await runner.decide_pending(POINT):
                    break
        except Exception as error:
            log.warning("ueba.decide_deferred", error_type=type(error).__name__)
            await decisions.defer(POINT)

    async def _store(
        self,
        scored: list[ScoredUser],
        mode: Mode,
        provider: str,
        skipped: list[str],
        degraded: list[str],
    ) -> RunSummary:
        stored: list[str] = []
        unchanged: list[str] = []
        missing: list[str] = []
        async with self._sessions() as session, session.begin():
            for user in scored:
                outcome = await store_score(session, user)
                if outcome.entity_id is None:
                    missing.append(user.user_id)
                elif outcome.changed:
                    stored.append(outcome.entity_id)
                else:
                    unchanged.append(outcome.entity_id)
        return RunSummary(
            mode=mode,
            provider=provider,
            stored=stored,
            unchanged=unchanged,
            not_in_graph=missing,
            skipped=skipped,
            degraded=degraded,
        )


async def _attribute(session: AsyncSession, entity_id: str, key: str) -> dict[str, object]:
    row = await session.get(db.Entity, entity_id)
    value = row.attributes.get(key) if row is not None else None
    return value if isinstance(value, dict) else {}


async def _stored_hash(session: AsyncSession, entity_id: str) -> str | None:
    value = (await _attribute(session, entity_id, RESTRICTED_ATTRIBUTE)).get("contextSha256")
    return value if isinstance(value, str) else None


async def _stored_decision(session: AsyncSession, entity_id: str) -> str | None:
    decision = (await _attribute(session, entity_id, UEBA_ATTRIBUTE)).get("decision")
    found = decision.get("id") if isinstance(decision, dict) else None
    return found if isinstance(found, str) else None


async def _latest_finished(session: AsyncSession, subject: str) -> Decision | None:
    row = await session.scalar(
        select(db.Decision)
        .where(
            db.Decision.point == POINT,
            db.Decision.subject == subject,
            db.Decision.testing.is_(False),
            db.Decision.status.in_((DecisionStatus.DECIDED, DecisionStatus.FALLBACK)),
        )
        .order_by(db.Decision.decided_at.desc(), db.Decision.id.desc())
        .limit(1)
    )
    return None if row is None else decisions.decision_of(row)


def _scored(
    user_id: str, decision: Decision, context: UebaContext, sha: str, now: datetime
) -> ScoredUser | None:
    """The stored form of a finished decision; ``None`` when it failed."""
    if decision.score is None:
        return None
    if decision.status not in (DecisionStatus.DECIDED, DecisionStatus.FALLBACK):
        return None
    ref = decision.decided_by
    meta = UebaDecision(
        id=str(decision.id),
        status="decided" if decision.status is DecisionStatus.DECIDED else "fallback",
        flow_id=ref.flow_id if ref is not None else None,
        version=ref.version if ref is not None else None,
        commit_sha=ref.commit_sha if ref is not None else None,
        fallback_reason=(
            decision.fallback_reason.value if decision.fallback_reason is not None else None
        ),
    )
    return to_scored(
        user_id,
        decision.score,
        context,
        computed_at=decision.decided_at or now,
        decision=meta,
        weights_version=(
            f"{ref.flow_id} v{ref.version}" if ref is not None else weights.WEIGHTS_VERSION
        ),
        context_sha256=sha,
    )
