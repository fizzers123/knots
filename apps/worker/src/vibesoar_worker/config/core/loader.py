"""The loader: the active version of a domain in this process, verified before it decides.

One ``ConfigLoader`` per domain and process, each with the domain's ``ConfigDomainSpec``.
The RBAC loader (the one the API and the worker create) also creates the loaders of every
other domain (``sla``, FT-040) and answers for all of them: its :meth:`ConfigLoader.snapshot`
carries their loaded versions in ``others``, and is available only when every domain is
(G16). Only RBAC has a shadow evaluation (``ConfigDomainSpec.shadow``).

Every ``poll`` (at most every 5 s) reads the newest ``config_activations`` row of the
domain. A new version is loaded only after every check of ``verify`` passed **in this
process**; only then is the snapshot swapped:

- **Loaded:** one ``config_loads`` row (``loaded``, then a heartbeat on every poll), one
  ``access_test_runs`` row (environment ``PROD``, this process) and one ``config.loaded``
  event.
- **Refused:** the process keeps the version it had, writes one ``config_loads`` row
  (``refused`` with the refusal), one ``config.load_refused`` event, and the version
  becomes ``degraded`` (rollback is then possible). A refused version is not retried by
  this process. With nothing loaded the snapshot is ``config_unavailable`` (G16):
  ``/readyz`` fails and requests are refused.
- **No activation at all** (before CF-020 activates the baseline): the rules of the code
  decide, ``policyVersion`` is ``code``.
- **Not yet verifiable:** the audit record of the promotion is chained by the audit
  writer within seconds; until then (at most ``config_promotion_record_grace_seconds``)
  the process keeps its version and tries again. After that the version is refused.

The audit record the hash is checked against is the record of **this activation**: a
``config.promoted_to_prod``, ``config.baseline_activated``, ``config.rolled_back`` or
``config.break_glass`` record whose payload names the activation's id (``activationId``),
of the kind that matches the activation's kind, for this domain and version
(``toVersion`` and ``toCompiledSha256`` for a rollback, ``version`` and
``compiledSha256`` otherwise). An older genuine record of the same version (its first
promotion) never vouches for a later activation: a version set back to ``in_prod`` with a
new ``config_activations`` row by SQL alone is refused and degraded (CF-T7). While the
activation's event is still in the outbox (not yet chained by the audit writer), the
process waits and refuses nothing.

**Baseline.** A version of ``origin: baseline`` is loaded only when its compiled hash is
the one of the baseline this release ships (``compile_baseline``): a forged baseline row
would otherwise skip the access suite and the recompile from git. The integrity sweep
checks the same.

**Shadow evaluation.** While a version is ``in_test`` (and a version is loaded), it is
verified (its own hash and G1 to G17) and handed to every request as the candidate. The
counts are added to the ``running`` row of ``config_shadow_evaluations`` of the candidate
against the loaded PROD version. The life cycle (CF-020) opens that row at deploy-test and
sets running rows ``aborted`` when the candidate leaves TEST or PROD changes; the loader
never opens a first window. A window that holds ``config_shadow_min_hours`` (24) and
``config_shadow_min_decisions`` (1000) is closed as ``completed`` by the flush that fills
it, and the next window opens at once; the gate counts the completed windows the
promoter reviewed. Counts with no running window are dropped.

**Integrity sweep** (hourly): the stored compiled value is hashed again, and the PROD
commit's documents are recompiled from the content repository; a difference is a
``config.load_refused`` with ``check: integrity_sweep`` and the version ``degraded``
(written once, by the process that degrades it). An unreadable repository is logged,
not a finding.

Events are written as KNOTS (``vibesoar``), on the aggregate ``config_version``: one audit
record each and no activity entry, as for every step of the life cycle (BD-001: there is
no work item); from deploy-test on each one carries the version's justification. Payloads
hold ids, counts, refusal codes and case ids, never a value.
"""

import asyncio
import time
from collections.abc import Awaitable, Callable, Sequence
from contextlib import AbstractAsyncContextManager
from datetime import datetime
from uuid import UUID, uuid4

import structlog
from pydantic import JsonValue
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.config import (
    AUDIT_BASELINE_ACTIVATED,
    AUDIT_BREAK_GLASS,
    AUDIT_LOAD_REFUSED,
    AUDIT_LOADED,
    AUDIT_PROMOTED_TO_PROD,
    AUDIT_ROLLED_BACK,
    IN_PROD_STATUSES,
    POLICY_VERSION_KEY,
    AccessTestEnvironment,
    AccessTestRunStatus,
    ConfigActivationKind,
    ConfigLoadRefusal,
    ConfigLoadStatus,
    ConfigProcessKind,
    ConfigVersionOrigin,
    ConfigVersionStatus,
    ShadowEvaluationStatus,
)
from vibesoar_db.models import (
    AccessTestRun,
    AuditRecord,
    ConfigActivation,
    ConfigLoad,
    ConfigShadowEvaluation,
    ConfigVersion,
    OutboxEvent,
)
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy.config.compiler import compile_baseline
from vibesoar_policy.config.domains import (
    RBAC,
    CompiledValue,
    ConfigDomainSpec,
    rbac_value,
    specs,
)
from vibesoar_policy.config.refusals import ConfigRefusedError

from .content import ContentSource, ContentUnavailableError, content_source
from .metrics import COLLECTOR
from .settings import ConfigRuntimeSettings, process_instance
from .shadow import ShadowRecorder, merge_breakdown
from .state import CODE, UNAVAILABLE, Availability, Candidate, LoadedVersion, Snapshot
from .verify import (
    LoadRefusedError,
    SuiteOutcome,
    access_suite,
    canonical_text,
    sha256_hex,
    sweep,
    verify_compiled,
)

log = structlog.get_logger("vibesoar.config")

type Sessions = Callable[[], AbstractAsyncContextManager[AsyncSession]]

SYSTEM_ACTOR = "vibesoar"
AGGREGATE_TYPE = "config_version"
ACTIVATION_RECORDS = (
    AUDIT_PROMOTED_TO_PROD,
    AUDIT_BASELINE_ACTIVATED,
    AUDIT_ROLLED_BACK,
    AUDIT_BREAK_GLASS,
)
"""Audit records that state the compiled hash of an activated version."""
RECORD_OF_KIND: dict[ConfigActivationKind, str] = {
    ConfigActivationKind.PROMOTE: AUDIT_PROMOTED_TO_PROD,
    ConfigActivationKind.UPGRADE: AUDIT_PROMOTED_TO_PROD,
    ConfigActivationKind.ROLLBACK: AUDIT_ROLLED_BACK,
    ConfigActivationKind.BASELINE: AUDIT_BASELINE_ACTIVATED,
    ConfigActivationKind.BREAK_GLASS: AUDIT_BREAK_GLASS,
}
"""The one record kind that vouches for an activation of each kind."""
INTEGRITY_CHECK = "integrity_sweep"


def _shipped_baseline() -> str:
    """The compiled hash of the RBAC baseline this release ships (compiled once per process)."""
    return compile_baseline().sha256()


def _shipped_baseline_of(spec: ConfigDomainSpec) -> str:
    return _shipped_baseline() if spec is RBAC else spec.baseline().sha256()


class ConfigLoader:
    """Loads one domain's PROD version (and, for RBAC, the other domains' loaders).

    Shadow recorders are kept by (candidate, PROD version) until their counts are flushed.
    """

    def __init__(
        self,
        *,
        sessions: Sessions,
        kind: ConfigProcessKind,
        settings: ConfigRuntimeSettings | None = None,
        content: ContentSource | None = None,
        instance: str | None = None,
        spec: ConfigDomainSpec = RBAC,
        others: Sequence["ConfigLoader"] | None = None,
    ) -> None:
        self.settings = settings if settings is not None else ConfigRuntimeSettings()
        self.spec = spec
        self.domain = spec.domain
        self.folder = f"config/{spec.domain.value}"
        self.kind = kind
        self.instance = instance or process_instance(kind, self.settings.config_process_instance)
        self.content = (
            content if content is not None else content_source(self.settings.flows_repository)
        )
        self._sessions = sessions
        self._snapshot: Snapshot = UNAVAILABLE
        self._refused: set[UUID] = set()
        self._skipped_candidates: set[UUID] = set()
        self._recorders: dict[tuple[UUID, UUID], ShadowRecorder] = {}
        self._candidate_key: tuple[UUID, UUID] | None = None
        self._last_flush = time.monotonic()
        self._last_sweep = time.monotonic()
        COLLECTOR.add(self.own_snapshot, spec.domain)
        if others is None:
            others = (
                [
                    ConfigLoader(
                        sessions=sessions,
                        kind=kind,
                        settings=self.settings,
                        content=self.content,
                        instance=self.instance,
                        spec=other,
                        others=(),
                    )
                    for other in specs()
                    if other is not RBAC
                ]
                if spec is RBAC
                else []
            )
        self.others: tuple[ConfigLoader, ...] = tuple(others)

    def own_snapshot(self) -> Snapshot:
        """This domain's snapshot alone."""
        return self._snapshot

    def snapshot(self) -> Snapshot:
        """This domain's snapshot with every other domain's loaded version. The same object
        as :meth:`own_snapshot` while no other domain has a version or a refusal."""
        own = self._snapshot
        theirs = [o.own_snapshot() for o in self.others]
        loaded = tuple(t.loaded for t in theirs if t.loaded is not None)
        unavailable = tuple(
            o.domain for o, t in zip(self.others, theirs, strict=True) if not t.available
        )
        if not loaded and not unavailable:
            return own
        availability = Availability.UNAVAILABLE if unavailable else own.availability
        return Snapshot(availability, own.loaded, own.candidate, loaded, unavailable)

    @property
    def ready(self) -> bool:
        return self.snapshot().available

    async def start(self) -> None:
        """The first poll, before the process serves (errors leave it unavailable)."""
        await self._safe("poll", self.poll)
        for other in self.others:
            await other.start()

    async def run(self, stop: asyncio.Event) -> None:
        """Poll, flush and sweep until ``stop`` is set; flush once more at the end."""
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=self.settings.config_poll_seconds)
                break
            except TimeoutError:
                pass
            await self.tick()
        await self._safe("flush", self.flush)

    async def tick(self) -> None:
        for other in self.others:
            await other.tick()
        await self._safe("poll", self.poll)
        now = time.monotonic()
        if now - self._last_flush >= self.settings.config_shadow_flush_seconds:
            self._last_flush = now
            await self._safe("flush", self.flush)
        if now - self._last_sweep >= self.settings.config_integrity_sweep_seconds:
            self._last_sweep = now
            await self._safe("integrity_sweep", self.integrity_sweep)

    async def _safe(self, what: str, step: Callable[[], Awaitable[None]]) -> None:
        """Run one step of the loop; a failure (the database may be down) is logged and the
        step runs again on the next tick."""
        try:
            await step()
        except Exception as error:
            log.warning(
                "config.runtime_step_failed",
                step=what,
                error_type=type(error).__name__,
                process=self.instance,
            )

    async def poll(self) -> None:
        """Load the latest activation. A version whose activation record the audit writer
        has not chained yet is not refused: it waits, and nothing is degraded."""
        async with self._sessions() as session:
            found = (
                await session.execute(
                    select(ConfigActivation, ConfigVersion, func.now())
                    .join(ConfigVersion, ConfigVersion.id == ConfigActivation.version_id)
                    .where(ConfigActivation.domain == self.domain)
                    .order_by(ConfigActivation.activated_at.desc(), ConfigActivation.id.desc())
                    .limit(1)
                )
            ).first()
            if found is None:
                self._snapshot = CODE
                return
            activation, row, db_now = found
            loaded = self._snapshot.loaded
            if loaded is not None and loaded.version_id == row.id:
                await self._heartbeat(session, row.id)
                await session.commit()
            elif row.id not in self._refused:
                recorded = await self._recorded_sha256(session, row, activation)
                age = (db_now - activation.activated_at).total_seconds()
                if recorded is None and (
                    age < self.settings.config_promotion_record_grace_seconds
                    or await self._record_pending(activation)
                ):
                    log.info("config.load_waiting_for_record", version=row.version)
                else:
                    await session.commit()
                    await self._load(row, recorded)
        await self._refresh_candidate()

    async def _recorded_sha256(
        self, session: AsyncSession, row: ConfigVersion, activation: ConfigActivation
    ) -> str | None:
        """The compiled hash that the audit record of exactly this activation states, or
        ``None`` (CF-T7): the record names the activation, is of its kind and names this
        domain and version."""
        action = RECORD_OF_KIND.get(activation.kind)
        if action is None:
            return None
        details = (
            await session.execute(
                select(AuditRecord.details)
                .where(
                    AuditRecord.action == action,
                    AuditRecord.details["payload"]["activationId"].astext == str(activation.id),
                )
                .order_by(AuditRecord.seq.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        payload = None if details is None else details.get("payload")
        if not isinstance(payload, dict) or payload.get("domain") != self.domain.value:
            return None
        rollback = action == AUDIT_ROLLED_BACK
        if payload.get("toVersion" if rollback else "version") != row.version:
            return None
        value = payload.get("toCompiledSha256" if rollback else "compiledSha256")
        return value if isinstance(value, str) else None

    async def _record_pending(self, activation: ConfigActivation) -> bool:
        """The activation's event is still in the outbox, not yet chained by the audit
        writer. Its own short transaction in system scope: events without a work item are
        visible to KNOTS' own processes only (migration 0010)."""
        async with self._sessions() as session:
            await apply_system_scope(session)
            found = await session.scalar(
                select(OutboxEvent.id)
                .where(
                    OutboxEvent.event_type.in_(ACTIVATION_RECORDS),
                    OutboxEvent.aggregate_type == AGGREGATE_TYPE,
                    OutboxEvent.audit_processed_at.is_(None),
                    OutboxEvent.payload["activationId"].astext == str(activation.id),
                )
                .limit(1)
            )
            await session.rollback()
        return found is not None

    async def _heartbeat(self, session: AsyncSession, version_id: UUID) -> None:
        await session.execute(
            update(ConfigLoad)
            .where(
                ConfigLoad.process_instance == self.instance,
                ConfigLoad.domain == self.domain,
                ConfigLoad.version_id == version_id,
            )
            .values(last_seen_at=func.now())
        )

    def _suite_files(self, row: ConfigVersion) -> dict[str, bytes]:
        if row.origin is ConfigVersionOrigin.BASELINE or row.commit_sha is None:
            return {}
        try:
            return self.content.documents(row.commit_sha, f"{self.folder}/tests")
        except ContentUnavailableError:
            raise LoadRefusedError(ConfigLoadRefusal.UNREADABLE, "content_unavailable") from None

    async def _load(self, row: ConfigVersion, recorded: str | None) -> None:
        """Verify, sweep and test a version before it serves. A baseline skips the suite
        and the recompile from git, so only the shipped one is a baseline (CF-T7)."""
        started = datetime.now().astimezone()
        compiled: CompiledValue | None = None
        digest: str | None = None
        decisions = 0
        outcome: SuiteOutcome | None = None
        try:
            if row.status not in IN_PROD_STATUSES:
                raise LoadRefusedError(ConfigLoadRefusal.UNREADABLE, "not_in_prod")
            compiled, digest = verify_compiled(
                row.compiled, row.compiled_sha256, recorded, self.spec
            )
            if row.origin is ConfigVersionOrigin.BASELINE and digest != _shipped_baseline_of(
                self.spec
            ):
                raise LoadRefusedError(ConfigLoadRefusal.HASH_MISMATCH, "not_the_shipped_baseline")
            decisions = (await asyncio.to_thread(sweep, compiled, digest, self.spec)).decisions
            files = await asyncio.to_thread(self._suite_files, row)
            outcome = await asyncio.to_thread(access_suite, compiled, files, self.spec)
            if not outcome.result.passed:
                raise LoadRefusedError(
                    ConfigLoadRefusal.ACCESS_SUITE_FAILED,
                    "access_suite",
                    failed_case_ids=outcome.result.failed_case_ids,
                )
        except LoadRefusedError as refused:
            await self._refuse(row, refused, digest, decisions, outcome, started)
            return
        loaded = LoadedVersion(
            version_id=row.id,
            version=row.version,
            compiled_sha256=digest,
            compiled=compiled,
            commit_sha=row.commit_sha,
            domain=self.domain,
        )
        previous = self._snapshot
        async with self._sessions() as session:
            await self._record_run(session, row, digest, decisions, outcome, started)
            await self._record_load(session, row, ConfigLoadStatus.LOADED, None)
            payload: dict[str, JsonValue] = {
                **self._identity(row),
                "compiledSha256": digest,
                "fromPolicyVersion": previous.label if previous.available else None,
                "guardrailDecisions": decisions,
                "casesTotal": outcome.result.cases_total,
                "casesPassed": len(outcome.result.passed_case_ids),
                POLICY_VERSION_KEY: loaded.label,
            }
            self._event(session, AUDIT_LOADED, row, payload)
            await session.commit()
        self._snapshot = Snapshot(Availability.READY, loaded, None)
        self._candidate_key = None
        log.info(
            "config.loaded",
            version=row.version,
            process=self.instance,
            guardrail_decisions=decisions,
            cases=outcome.result.cases_total,
        )

    async def _refuse(
        self,
        row: ConfigVersion,
        refused: LoadRefusedError,
        digest: str | None,
        decisions: int,
        outcome: SuiteOutcome | None,
        started: datetime,
    ) -> None:
        kept = self._snapshot
        async with self._sessions() as session:
            if digest is not None and outcome is not None:
                await self._record_run(session, row, digest, decisions, outcome, started)
            await self._record_load(session, row, ConfigLoadStatus.REFUSED, refused.refusal)
            degraded = await self._degrade(session, row.id)
            payload: dict[str, JsonValue] = {
                **self._identity(row),
                "refusal": refused.refusal.value,
                "check": refused.detail,
                "degraded": degraded,
                "guardrailFailures": refused.guardrail_failures,
                "failedCaseIds": list(refused.failed_case_ids),
                POLICY_VERSION_KEY: kept.label if kept.available else None,
            }
            self._event(session, AUDIT_LOAD_REFUSED, row, payload)
            await session.commit()
        self._refused.add(row.id)
        if kept.loaded is None:
            self._snapshot = UNAVAILABLE
        log.warning(
            "config.load_refused",
            version=row.version,
            refusal=refused.refusal.value,
            check=refused.detail,
            process=self.instance,
            kept=kept.label if kept.available else None,
        )

    async def _degrade(self, session: AsyncSession, version_id: UUID) -> bool:
        changed = await session.execute(
            update(ConfigVersion)
            .where(
                ConfigVersion.id == version_id, ConfigVersion.status == ConfigVersionStatus.IN_PROD
            )
            .values(status=ConfigVersionStatus.DEGRADED, degraded_at=func.now())
            .returning(ConfigVersion.id)
        )
        return changed.scalar_one_or_none() is not None

    async def _record_load(
        self,
        session: AsyncSession,
        row: ConfigVersion,
        status: ConfigLoadStatus,
        refusal: ConfigLoadRefusal | None,
    ) -> None:
        statement = insert(ConfigLoad).values(
            id=uuid4(),
            process_instance=self.instance,
            process_kind=self.kind,
            domain=self.domain,
            version_id=row.id,
            status=status,
            refusal=refusal,
            loaded_at=func.now(),
            last_seen_at=func.now(),
        )
        await session.execute(
            statement.on_conflict_do_update(
                index_elements=["process_instance", "domain", "version_id"],
                set_={"last_seen_at": statement.excluded.last_seen_at},
            )
        )

    async def _record_run(
        self,
        session: AsyncSession,
        row: ConfigVersion,
        digest: str,
        decisions: int,
        outcome: SuiteOutcome | None,
        started: datetime,
    ) -> None:
        if outcome is None:
            return
        result = outcome.result
        session.add(
            AccessTestRun(
                id=uuid4(),
                version_id=row.id,
                environment=AccessTestEnvironment.PROD,
                status=AccessTestRunStatus.PASSED if result.passed else AccessTestRunStatus.FAILED,
                compiled_sha256=digest,
                suite_sha256=outcome.suite_sha256,
                process_instance=self.instance,
                guardrail_decisions=decisions,
                guardrail_failures=0,
                cases_total=result.cases_total,
                cases_passed=len(result.passed_case_ids),
                cases_failed=len(result.failures),
                failed_case_ids=list(result.failed_case_ids),
                started_at=started,
                finished_at=max(started, datetime.now().astimezone()),
            )
        )
        await session.flush()

    def _identity(self, row: ConfigVersion) -> dict[str, JsonValue]:
        return {
            "domain": self.domain.value,
            "version": row.version,
            "versionId": str(row.id),
            "processInstance": self.instance,
            "processKind": self.kind.value,
        }

    def _event(
        self,
        session: AsyncSession,
        event_type: str,
        row: ConfigVersion,
        payload: dict[str, JsonValue],
    ) -> None:
        """From deploy-test on, every record of the version carries its justification."""
        body: dict[str, object] = dict(payload)
        if row.justification is not None:
            body["justification"] = row.justification
        session.add(
            OutboxEvent(
                event_type=event_type,
                aggregate_type=AGGREGATE_TYPE,
                aggregate_id=str(row.id),
                actor_id=SYSTEM_ACTOR,
                payload=body,
            )
        )

    async def _refresh_candidate(self) -> None:
        """Track the TEST candidate for shadow evaluation in requests. A domain without
        that (detection) is left alone: the worker's suppressions sweep fills its window."""
        snapshot = self._snapshot
        loaded = snapshot.loaded
        if loaded is None or self.spec.shadow is not None or not self.spec.shadow_in_requests:
            return
        async with self._sessions() as session:
            row = (
                await session.execute(
                    select(ConfigVersion).where(
                        ConfigVersion.domain == self.domain,
                        ConfigVersion.status == ConfigVersionStatus.IN_TEST,
                    )
                )
            ).scalar_one_or_none()
            current = snapshot.candidate
            if row is None or row.id in self._skipped_candidates:
                if current is not None:
                    self._snapshot = Snapshot(snapshot.availability, loaded, None)
                return
            if current is not None and current.version_id == row.id:
                return
            try:
                compiled, _ = verify_compiled(
                    row.compiled, row.compiled_sha256, row.compiled_sha256
                )
            except LoadRefusedError as refused:
                self._skipped_candidates.add(row.id)
                log.warning("config.candidate_refused", version=row.version, refusal=refused.detail)
                return
        key = (row.id, loaded.version_id)
        recorder = self._recorders.get(key) or ShadowRecorder()
        self._recorders[key] = recorder
        self._candidate_key = key
        candidate = Candidate(row.id, row.version, rbac_value(compiled), recorder)
        if self._snapshot.loaded is loaded:
            self._snapshot = Snapshot(self._snapshot.availability, loaded, candidate)

    async def _running(
        self, session: AsyncSession, key: tuple[UUID, UUID]
    ) -> ConfigShadowEvaluation | None:
        """The running window of ``key`` (candidate, PROD), locked. The life cycle opens
        it at deploy-test (CF-020) and aborts it when the candidate leaves TEST or PROD
        changes; the loader only adds counts and closes full windows. Another process may have
        just closed the window and opened the next one, which the first statement's snapshot
        did not see yet, so it looks once more."""
        statement = (
            select(ConfigShadowEvaluation)
            .where(
                ConfigShadowEvaluation.version_id == key[0],
                ConfigShadowEvaluation.prod_version_id == key[1],
                ConfigShadowEvaluation.status == ShadowEvaluationStatus.RUNNING,
            )
            .order_by(ConfigShadowEvaluation.started_at.desc())
            .limit(1)
            .with_for_update()
        )
        found = (await session.execute(statement)).scalar_one_or_none()
        if found is None:
            found = (await session.execute(statement)).scalar_one_or_none()
        return found

    async def flush(self) -> None:
        """Add the counts since the last flush to the running window of each candidate;
        a window with ``config_shadow_min_hours`` and ``config_shadow_min_decisions`` is
        closed as ``completed`` and the next window opens (the gate counts completed
        windows the promoter reviewed). Counts with no running window belong to no one and
        are dropped."""
        for key, recorder in list(self._recorders.items()):
            batch = recorder.drain()
            if key != self._candidate_key:
                del self._recorders[key]
            if batch.decisions == 0:
                continue
            try:
                async with self._sessions() as session:
                    row = await self._running(session, key)
                    if row is None:
                        log.info("config.shadow_dropped", decisions=batch.decisions)
                        continue
                    breakdown, overflow = merge_breakdown(row.breakdown, batch)
                    decisions = row.same + row.newly_allowed + row.newly_denied + batch.decisions
                    db_now = (await session.execute(select(func.now()))).scalar_one()
                    age_hours = (db_now - row.started_at).total_seconds() / 3600
                    full = (
                        age_hours >= self.settings.config_shadow_min_hours
                        and decisions >= self.settings.config_shadow_min_decisions
                    )
                    await session.execute(
                        update(ConfigShadowEvaluation)
                        .where(ConfigShadowEvaluation.id == row.id)
                        .values(
                            same=ConfigShadowEvaluation.same + batch.counts[0],
                            newly_allowed=ConfigShadowEvaluation.newly_allowed + batch.counts[1],
                            newly_denied=ConfigShadowEvaluation.newly_denied + batch.counts[2],
                            breakdown=breakdown,
                        )
                    )
                    if full:
                        await session.execute(
                            update(ConfigShadowEvaluation)
                            .where(ConfigShadowEvaluation.id == row.id)
                            .values(status=ShadowEvaluationStatus.COMPLETED, ended_at=db_now)
                        )
                        session.add(
                            ConfigShadowEvaluation(
                                id=uuid4(),
                                version_id=key[0],
                                prod_version_id=key[1],
                                status=ShadowEvaluationStatus.RUNNING,
                                started_at=db_now,
                            )
                        )
                    await session.commit()
                if full:
                    log.info("config.shadow_window_completed", decisions=decisions)
                if overflow or batch.overflow or batch.errors:
                    log.info(
                        "config.shadow_flushed",
                        decisions=batch.decisions,
                        errors=batch.errors,
                        overflow=overflow + batch.overflow,
                    )
            except Exception:
                recorder.restore(batch)
                self._recorders[key] = recorder
                raise

    async def integrity_sweep(self) -> None:
        """Hash the stored value again and recompile the PROD commit from git."""
        loaded = self._snapshot.loaded
        if loaded is None:
            return
        async with self._sessions() as session:
            row = await session.get(ConfigVersion, loaded.version_id)
            if row is None:
                return
            stored = (
                sha256_hex(canonical_text(row.compiled)) if isinstance(row.compiled, dict) else None
            )
            problem = None if stored == loaded.compiled_sha256 else "stored_value_changed"
            if problem is None and row.origin is ConfigVersionOrigin.BASELINE:
                if loaded.compiled_sha256 != _shipped_baseline_of(self.spec):
                    problem = "not_the_shipped_baseline"
            elif problem is None and loaded.commit_sha is not None:
                problem = await self._recompile(loaded)
            if problem is None:
                return
            degraded = await self._degrade(session, row.id)
            if degraded:
                payload: dict[str, JsonValue] = {
                    **self._identity(row),
                    "refusal": ConfigLoadRefusal.HASH_MISMATCH.value,
                    "check": INTEGRITY_CHECK,
                    "finding": problem,
                    "degraded": True,
                    POLICY_VERSION_KEY: loaded.label,
                }
                self._event(session, AUDIT_LOAD_REFUSED, row, payload)
            await session.commit()
        log.error("config.integrity_mismatch", version=loaded.version, finding=problem)

    async def _recompile(self, loaded: LoadedVersion) -> str | None:
        commit = loaded.commit_sha
        if commit is None:
            return None
        try:
            files = await asyncio.to_thread(self.content.documents, commit, self.folder)
        except ContentUnavailableError:
            log.warning("config.integrity_sweep_unreadable", version=loaded.version)
            return None
        try:
            compiled = await asyncio.to_thread(self.spec.compile, files)
        except ConfigRefusedError:
            return "git_does_not_compile"
        return None if compiled.sha256() == loaded.compiled_sha256 else "git_differs"
