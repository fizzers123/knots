"""One canary run: inject, then follow the event through PROD step by step.

A run is a small state machine stored in its ``canary_runs`` row, so it never blocks a
worker slot while PROD does its work (the intake polls every 5 s, enrichment and
automations every 10 s, all on the same worker):

1. :meth:`CanaryRunner.start` inserts the run (``running``, every step ``pending``),
   renders the definition's events with the run id and time and hands them to the
   injector. If the injector cannot deliver, the run ends ``error`` (the canary could not
   run), never ``failed``.
2. :meth:`CanaryRunner.advance` (task ``vibesoar.canary.watch``, every 10 s) checks the
   next pending steps, in path order, and records each one's status and duration:

   - ``signal_stored``: every event became a signal, and each is ``testing``;
   - ``bronze_recorded``: every event is in Bronze, written in the signal's transaction,
     with the hash of the event the canary injected (LY-011); a **scheduled** run also
     checks that the hour of the previous scheduled run of its subject, old enough for
     the hourly seal task (``vibesoar.layers.seal``), is sealed. Skipped while Bronze is
     off and for ``portal`` (never recorded). Not a flow step: a Bronze failure fails the
     canary, never degrades a version;
   - ``bronze_sealed`` (NB-024): on notebooks, every event was sealed by the broker (step
     ``intake``) with the hash of what the canary injected, and the intake recorded its
     outcome ``emitted`` (:mod:`vibesoar_worker.canary.sealed`). Skipped while the source
     is not read through an intake notebook in PROD;
   - ``work_item_correlated``: the signals joined one work item, tagged ``testing`` and in
     ``knots-canary`` (never an analyst queue);
   - ``context_sections``: the sections the definition names reached an accepted status
     (and, for the enrich flow, a succeeded PROD run of it since the start);
   - ``automation_dry_run``: every expected rule that is switched on evaluated the canary
     **as a dry run** with an accepted outcome; a started playbook fails the step;
   - ``bronze_shipped``: while an external layer backend is active, every event's Bronze
     row was shipped within the ship interval plus 2 minutes (LY-031,
     :mod:`vibesoar_worker.canary.shipped`); a failure marks the backend degraded, never a
     flow. Skipped without an external backend;
   - ``closed``: the canary closes its item along the workflow (system actor).

   A step that is not there yet waits; after the run's timeout it fails. After a failure
   the rest are ``skipped`` (not reached) and the item is closed anyway.
3. A finished run is audited (``canary.run_finished``). Before a failure counts, the
   intake of the canary's source must have been healthy during the run (no lag alarm,
   no open breaker, no read failure, :mod:`vibesoar_worker.canary.health`); otherwise
   the run is ``error`` (the failing step becomes ``skipped``, "not judged") and nothing
   degrades (security review LR-4).
4. A **failed** flow canary whose failing step is one of the definition's ``flowSteps``
   marks the version PROD runs ``degraded`` (``flow.degraded``), which offers the
   rollback (LIVE L10), but only when its trigger is ``promotion`` or ``rollback``, or
   when it is the ``degradeAfterScheduledFailures``-th (3) consecutive failing
   **scheduled** canary of that version (``error`` runs neither count nor break the
   streak). A single scheduled failure never knocks a healthy PROD version over.
5. A **passing** flow canary of a version that is ``degraded`` and still runs in PROD
   marks it ``in_prod`` again (``flow.recovered``, ``degraded_at`` cleared), so it can be
   a rollback target again later (``previous_prod_version``).

A **decision canary** (SIMPLE S3, a definition with ``decision``) requests one decision
about its canary subject in PROD (``testing``, bound to the run) instead of injecting
events; ``decision_recorded`` passes when the version PROD runs decided it as the
definition expects, and fails when the KNOTS default decided it (the flow failed, said
nothing, or broke its record) or another version did. Its other steps are skipped.

Messages hold step, field and section names and counts only, never values (NFR-07).
"""

import asyncio
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

import structlog
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.content_tests import (
    CANARY_TEAM_ID,
    MAX_SUMMARY,
    CanaryRun,
    CanaryRunStatus,
    CanaryStep,
    CanaryStepName,
    CanaryStepStatus,
    CanaryTrigger,
)
from vibesoar_contracts.decisions import DecisionStatus
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.bronze import hour_of, payload_sha256
from vibesoar_layers.ceilings import recorded
from vibesoar_layers.settings import BronzeSettings, load_settings
from vibesoar_worker.canary import connectors as connector_canaries
from vibesoar_worker.canary import metrics, records, sealed, shipped, store
from vibesoar_worker.canary.definitions import CanaryCatalog, CanaryDefinition, default_catalog
from vibesoar_worker.canary.health import DEFAULT_LAG_ALARM_SECONDS, IntakeHealth, SourceHealth
from vibesoar_worker.canary.injector import CanaryInjector, InjectionError
from vibesoar_worker.canary.records import RecordProducer
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.flows import decisions as flow_decisions
from vibesoar_worker.flows.automations import DRY_RUN_PREFIX
from vibesoar_worker.layers.loader import BackendLoader

log = structlog.get_logger("vibesoar.canary")

Clock = Callable[[], datetime]
Pump = Callable[[], Awaitable[None]]
S = CanaryStepName
PENDING, PASSED, FAILED, SKIPPED = (
    CanaryStepStatus.PENDING,
    CanaryStepStatus.PASSED,
    CanaryStepStatus.FAILED,
    CanaryStepStatus.SKIPPED,
)
NOT_REACHED: Final = "not reached"
SEALED_AFTER: Final = timedelta(hours=2, minutes=15)
"""When an hour's seal is due: ``vibesoar.layers.seal`` seals the hour before last at
minute 7 of every hour, so an hour is sealed at most 2 h 7 min after it began."""
SEAL_LOOKBACK: Final = timedelta(hours=26)
COULD_NOT_RUN: Final = "the canary could not run"
MAX_MESSAGE: Final = 300
RECORD_STEPS: Final = (S.BRONZE_SEALED, S.SILVER_RECORDED, S.GOLD_RECORDED)
"""The steps of a record canary that need work before their check (NB-037)."""


def utcnow() -> datetime:
    return datetime.now(UTC)


class CanarySettings(BaseSettings):
    """``VIBESOAR_CANARY_*``."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_CANARY_", env_file=".env", extra="ignore", frozen=True
    )

    enabled: bool = True
    timeout_seconds: float = Field(default=180.0, gt=0, le=3600)
    """How long a run waits for PROD before a pending step fails."""
    promotion_lookback_minutes: int = Field(default=60, ge=1, le=24 * 60)
    """How far back promotions and rollbacks are looked for (their canary is due)."""
    degrade_after_scheduled_failures: int = Field(default=3, ge=1, le=20)
    """Consecutive failing scheduled canaries of a version before it is degraded."""
    intake_lag_alarm_seconds: float = Field(default=DEFAULT_LAG_ALARM_SECONDS, gt=0, le=3600)
    """A source not read successfully for this long: canary failures are not judged."""
    connector_lookback_minutes: int = Field(default=360, ge=1, le=7 * 24 * 60)
    """How far back connector switches are looked for (CN-024): longer than the flows',
    so the baseline activation of a demo reset, which switches canaries on only at its
    end, still gets its round."""
    ship_interval_seconds: int = Field(default=60, ge=10, le=3600)
    """``bronze_shipped``: the schedule of ``vibesoar.layers.ship``; the items must be
    shipped within it plus 2 minutes (LY-031)."""


DEGRADE_TRIGGERS = frozenset({CanaryTrigger.PROMOTION, CanaryTrigger.ROLLBACK})


def degrades(trigger: CanaryTrigger, scheduled_streak: int, needed: int) -> bool:
    """Whether a failed flow canary (failing in a flow step, intake healthy) degrades the
    version: right away after a promotion or rollback, else after ``needed`` consecutive
    scheduled failures (LR-4)."""
    return trigger in DEGRADE_TRIGGERS or scheduled_streak >= needed


@dataclass(frozen=True)
class Check:
    """A step's verdict; ``status=None`` while PROD has not got there yet. ``error``: the
    canary could not run the step (no runtime, no lease, an outage): the run ends
    ``error`` and nothing is degraded (LR-4)."""

    status: CanaryStepStatus | None
    message: str | None = None
    ticket_id: str | None = None
    error: bool = False


WAIT: Final = Check(None)


def _message(text: str | None) -> str | None:
    return None if text is None else text[:MAX_MESSAGE]


def _record_pending(run: CanaryRun) -> CanaryStepName | None:
    """The first pending step of a record canary that needs work, if any."""
    return next((s.name for s in run.steps if s.status is PENDING and s.name in RECORD_STEPS), None)


def _milliseconds(seconds: float) -> int:
    return int(seconds * 1000)


def _log_round(
    run_id: uuid.UUID,
    due: CanaryStepName | None,
    run: CanaryRun | None,
    work_seconds: float,
    check_seconds: float,
) -> None:
    log.info(
        "canary advanced",
        run=str(run_id),
        flow=run.flow_id if run is not None else None,
        step=due.value if due is not None else "none",
        status=run.status.value if run is not None else "not_running",
        work_ms=_milliseconds(work_seconds),
        check_ms=_milliseconds(check_seconds),
    )


class CanaryRunner:
    """Starts canary runs and advances their steps.

    - ``records``: runs PROD's Silver and Gold versions for record canaries (NB-037).
    - ``layers``: the active external layer backend, as this worker loads it
      (``bronze_shipped``).
    - ``bronze_enabled``: whether the intake of this worker writes Bronze
      (``bronze_recorded``).
    - ``connector_source``: ``VIBESOAR_CONNECTOR_SOURCE``, whether the intake reads
      notebooks (``bronze_sealed``).
    """

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        injector: CanaryInjector,
        *,
        catalog: CanaryCatalog | None = None,
        settings: CanarySettings | None = None,
        health: IntakeHealth | None = None,
        now: Clock = utcnow,
        bronze: BronzeSettings | None = None,
        layers: BackendLoader | None = None,
        connector_source: str | None = None,
        records: RecordProducer | None = None,
    ) -> None:
        self.sessions = sessions
        self.records = records if records is not None else RecordProducer(sessions)
        self.layers = layers if layers is not None else BackendLoader(sessions)
        self.injector = injector
        self.bronze_enabled = (bronze if bronze is not None else load_settings()).enabled
        self.connector_source = (
            connector_source
            if connector_source is not None
            else sealed.SourceSettings().connector_source
        )
        self.catalog = catalog if catalog is not None else default_catalog()
        self.settings = settings if settings is not None else CanarySettings()
        self.health = (
            health
            if health is not None
            else SourceHealth(lag_alarm_seconds=self.settings.intake_lag_alarm_seconds)
        )
        self._now = now

    async def start(
        self, definition: CanaryDefinition, trigger: CanaryTrigger, *, version: int | None
    ) -> uuid.UUID:
        """Insert the run and inject its events. Flow canaries name the PROD version. An
        injector bug is the canary's error, never PROD's."""
        if (definition.flow_id is not None) != (version is not None):
            msg = "a flow canary names the PROD version, an automation canary does not"
            raise ValueError(msg)
        run_id = uuid.uuid4()
        started = self._now()
        steps = [CanaryStep(name=name, status=PENDING) for name in CanaryStepName]
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            await store.insert_run(
                session,
                run_id=run_id,
                flow_id=definition.flow_id,
                version=version,
                automation_id=definition.automation_id,
                trigger=trigger,
                started_at=started,
                steps=steps,
                registered_signal_ids=definition.signal_ids(run_id),
                canary_entity_ids=definition.canary_entity_ids(run_id),
            )
        clock = time.monotonic()
        try:
            if definition.decision is not None:
                await self._request_decision(definition, run_id, started)
            elif definition.source_id is not None:
                await self.injector.inject(definition.source_id, definition.render(run_id, started))
        except InjectionError as error:
            await self._error(run_id, f"injection failed: {error}")
            return run_id
        except Exception as error:
            await self._error(run_id, f"injection failed: {type(error).__name__}")
            return run_id
        injected = int((time.monotonic() - clock) * 1000)
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            row = await store.lock_run(session, run_id)
            if row is not None:
                steps[0] = CanaryStep(name=S.EVENT_INJECTED, status=PASSED, duration_ms=injected)
                row.steps = store.steps_json(steps)
        log.info(
            "canary started",
            run=str(run_id),
            canary=definition.id,
            trigger=trigger.value,
            version=version,
        )
        return run_id

    async def _request_decision(
        self, definition: CanaryDefinition, run_id: uuid.UUID, at: datetime
    ) -> None:
        """A decision canary's "injection": the decision request, bound to the run."""
        spec = definition.decision
        if spec is None:
            return
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            await flow_decisions.request(
                session,
                spec.point,
                definition.decision_subject(run_id),
                definition.decision_context(run_id, at),
                now=at,
                canary_run_id=run_id,
            )
        await flow_decisions.defer(spec.point)

    async def _error(self, run_id: uuid.UUID, summary: str) -> None:
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            row = await store.lock_run(session, run_id)
            if row is None:
                return
            row.steps = store.steps_json(
                [
                    CanaryStep(name=name, status=SKIPPED, message=COULD_NOT_RUN)
                    for name in CanaryStepName
                ]
            )
            await self._finish(session, row, CanaryRunStatus.ERROR, summary[:MAX_SUMMARY], None)

    async def advance_all(self) -> list[CanaryRun]:
        """Advance every running canary; one broken run never holds up the others."""
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            ids = await store.running_ids(session)
        return await self._advance_each(ids)

    async def advance_inline(self) -> list[CanaryRun]:
        """Advance every running canary that is not a record canary (AN-104): their checks
        read the database only, so the watch advances them itself. A record canary starts
        PROD's notebook versions in fresh kernels; it is advanced by a job of its own
        (:func:`vibesoar_worker.canary.tasks.defer_advance`), never here."""
        inline, _ = await self.running_split()
        return await self._advance_each(inline)

    async def running_records(self) -> list[uuid.UUID]:
        """The running record canaries (NB-037), oldest first."""
        _, record = await self.running_split()
        return record

    async def running_split(self) -> tuple[list[uuid.UUID], list[uuid.UUID]]:
        """The running canaries: the ones the watch advances itself, then the record
        canaries."""
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            found = await store.running(session)
        inline: list[uuid.UUID] = []
        record: list[uuid.UUID] = []
        for run_id, flow_id in found:
            (record if self.is_record_flow(flow_id) else inline).append(run_id)
        return inline, record

    def is_record_flow(self, flow_id: str | None) -> bool:
        """Whether the canary of ``flow_id`` is a record canary (a Silver record or Gold
        notebook's, NB-037)."""
        definition = self.catalog.for_flow(flow_id) if flow_id is not None else None
        return definition is not None and definition.is_record

    async def _advance_each(self, ids: list[uuid.UUID]) -> list[CanaryRun]:
        finished: list[CanaryRun] = []
        for run_id in ids:
            try:
                run = await self.advance(run_id)
            except Exception as error:
                log.error("canary not advanced", run=str(run_id), error=type(error).__name__)
                continue
            if run is not None and run.status is not CanaryRunStatus.RUNNING:
                finished.append(run)
        return finished

    async def advance(self, run_id: uuid.UUID) -> CanaryRun | None:
        """Check the pending steps once. Returns the run, ``None`` if it is not running
        (finished, or another worker holds it). A record canary (NB-037) first does the
        work its next step needs outside the run's lock (the testing tick, PROD's Silver
        and Gold runs), and goes on while a step passes and the next one needs work.

        Each round logs ``canary advanced`` (AN-104): the run, the step whose work was
        done (its reason code, or ``none``), the run's status and the time of the work
        and of the checks in ms. Never a notebook's output or a record's value."""
        run: CanaryRun | None = None
        for _ in range(len(RECORD_STEPS) + 1):
            clock = time.monotonic()
            due = await self._prepare(run_id)
            prepared = time.monotonic()
            run = await self._advance_once(run_id)
            _log_round(run_id, due, run, prepared - clock, time.monotonic() - prepared)
            if due is None or run is None or run.status is not CanaryRunStatus.RUNNING:
                break
            if _record_pending(run) == due:
                break
        if run is not None and run.status is not CanaryRunStatus.RUNNING:
            self.records.forget(run_id)
        return run

    async def _prepare(self, run_id: uuid.UUID) -> CanaryStepName | None:
        """The record step that is due, after doing its work (once per run and step)."""
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            row = await session.get(db.CanaryRun, run_id, populate_existing=True)
            if row is None or row.status is not CanaryRunStatus.RUNNING or row.flow_id is None:
                return None
            definition = self.catalog.for_flow(row.flow_id)
            if definition is None or not definition.is_record:
                return None
            due = _record_pending(store.run_of(row))
            started, version, trigger = row.started_at, row.version, row.trigger
        if due is S.BRONZE_SEALED and definition.tick:
            await self.records.tick(definition, run_id, started)
        elif due is S.SILVER_RECORDED:
            await self.records.silver(
                definition,
                run_id,
                started,
                version,
                wait_for_version=self._may_wait(trigger, started),
            )
        elif due is S.GOLD_RECORDED and definition.is_gold:
            await self.records.gold(definition, run_id, version)
        return due

    def _may_wait(self, trigger: CanaryTrigger, started: datetime) -> bool:
        """A promotion or rollback canary may start before the switched version is
        visible to PROD's runtime (a Silver flow is enabled after its promotion, the
        catalog caches 10 s): it waits for it within its timeout and the promotion
        lookback, whichever ends first; after that no PROD version is ``error`` as
        before. A scheduled canary never waits."""
        if trigger not in (CanaryTrigger.PROMOTION, CanaryTrigger.ROLLBACK):
            return False
        bound = min(
            timedelta(seconds=self.settings.timeout_seconds),
            timedelta(minutes=self.settings.promotion_lookback_minutes),
        )
        return self._now() < started + bound

    async def _advance_once(self, run_id: uuid.UUID) -> CanaryRun | None:
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            row = await store.lock_run(session, run_id)
            if row is None:
                return None
            subject = row.flow_id or row.automation_id or ""
            definition = (
                self.catalog.for_flow(subject)
                if row.flow_id is not None
                else self.catalog.for_automation(subject)
            )
            if definition is None:
                await self._finish(
                    session, row, CanaryRunStatus.ERROR, "no canary definition", None
                )
                return store.run_of(row)
            return await self._advance(session, row, definition)

    async def _advance(
        self, session: AsyncSession, row: db.CanaryRun, definition: CanaryDefinition
    ) -> CanaryRun:
        """Judge the pending steps in order. A failed canary's item is closed
        automatically whatever happened (LIVE L9). When PROD could not read the source,
        the failure says nothing about the flow: the run is an error, not judged."""
        now = self._now()
        deadline = row.started_at + timedelta(seconds=self.settings.timeout_seconds)
        steps = [CanaryStep.model_validate(s) for s in row.steps]
        done_at = row.started_at + timedelta(
            milliseconds=sum(s.duration_ms or 0 for s in steps if s.status is PASSED)
        )
        failed_step: CanaryStepName | None = None
        for index, step in enumerate(steps):
            if step.status is not PENDING:
                continue
            check = await self._check(session, row, definition, step.name)
            if check.ticket_id is not None:
                row.ticket_id = check.ticket_id
            verdict, message = check.status, check.message
            if check.error:
                return await self._could_not_run(session, row, steps, index, message or "")
            if verdict is None:
                if now < deadline:
                    break
                waited = f" ({message})" if message else ""
                verdict = FAILED
                message = f"timeout after {int(self.settings.timeout_seconds)} s{waited}"
            duration = max(0, int((now - done_at).total_seconds() * 1000))
            steps[index] = CanaryStep(
                name=step.name,
                status=verdict,
                duration_ms=duration if verdict is not SKIPPED else None,
                message=_message(message),
            )
            if verdict is PASSED:
                done_at = now
            if verdict is FAILED:
                failed_step = step.name
                steps = [
                    s
                    if s.status is not PENDING
                    else CanaryStep(name=s.name, status=SKIPPED, message=NOT_REACHED)
                    for s in steps
                ]
                break
        row.steps = store.steps_json(steps)
        if any(s.status is PENDING for s in steps):
            await session.flush()
            return store.run_of(row)
        if failed_step is not None and row.ticket_id is not None:
            await store.close_ticket(session, row.ticket_id, now)
        if (
            failed_step is not None
            and definition.source_id is not None
            and not definition.is_record
        ):
            problem = await self.health.problem(session, definition.source_id, row.started_at)
            if problem is not None:
                row.steps = store.steps_json(
                    [
                        s
                        if s.status is not FAILED
                        else CanaryStep(
                            name=s.name,
                            status=SKIPPED,
                            duration_ms=None,
                            message=_message(f"not judged, intake {problem}: {s.message or ''}"),
                        )
                        for s in steps
                    ]
                )
                await self._finish(
                    session, row, CanaryRunStatus.ERROR, f"intake not healthy: {problem}", None
                )
                return store.run_of(row)
        status = CanaryRunStatus.FAILED if failed_step is not None else CanaryRunStatus.PASSED
        await self._finish(session, row, status, None, (definition, failed_step))
        return store.run_of(row)

    async def _could_not_run(
        self,
        session: AsyncSession,
        row: db.CanaryRun,
        steps: list[CanaryStep],
        index: int,
        reason: str,
    ) -> CanaryRun:
        """A step the canary could not run: the run is ``error``, the step and the rest
        ``skipped``, nothing degrades (LR-4)."""
        steps[index] = CanaryStep(
            name=steps[index].name, status=SKIPPED, message=_message(f"not judged: {reason}")
        )
        row.steps = store.steps_json(
            [
                s
                if s.status is not PENDING
                else CanaryStep(name=s.name, status=SKIPPED, message=COULD_NOT_RUN)
                for s in steps
            ]
        )
        summary = f"{steps[index].name.value}: {reason}"[:MAX_SUMMARY]
        await self._finish(session, row, CanaryRunStatus.ERROR, summary, None)
        return store.run_of(row)

    async def _finish(
        self,
        session: AsyncSession,
        row: db.CanaryRun,
        status: CanaryRunStatus,
        error_summary: str | None,
        failure: tuple[CanaryDefinition, CanaryStepName | None] | None,
    ) -> None:
        """End the run. A flow canary of a connector round judges the connector version
        (CN-024)."""
        now = max(self._now(), row.started_at)
        row.status, row.ended_at, row.error_summary = status, now, error_summary
        await session.flush()
        run = store.run_of(row)
        store.emit_finished(session, run)
        degraded = False
        judged = await connector_canaries.flow_run_round(session, row.id)
        if judged is not None:
            if failure is not None and status is CanaryRunStatus.FAILED:
                definition, step = failure
                if step is not None and step in definition.flow_steps:
                    await connector_canaries.degrade(
                        session,
                        judged.connector_id,
                        judged.version,
                        now,
                        activation_id=judged.activation_id,
                        flow_run_id=str(row.id),
                    )
        elif failure is not None and status is CanaryRunStatus.FAILED:
            definition, step = failure
            if (
                step is not None
                and step in definition.flow_steps
                and row.flow_id is not None
                and row.version is not None
            ):
                streak = 0
                if row.trigger is CanaryTrigger.SCHEDULE:
                    streak = await store.scheduled_failure_streak(
                        session, row.flow_id, row.version, definition.flow_steps
                    )
                if degrades(row.trigger, streak, self.settings.degrade_after_scheduled_failures):
                    degraded = await store.degrade(
                        session, row.flow_id, row.version, row.id, step.value, now
                    )
                else:
                    log.warning(
                        "canary failed, version not degraded yet",
                        flow=row.flow_id,
                        version=row.version,
                        streak=streak,
                    )
        elif status is CanaryRunStatus.PASSED and row.flow_id is not None and row.version:
            await store.recover(session, row.flow_id, row.version, row.id, now)
        await session.flush()
        metrics.record(run, degraded=degraded)
        log.info(
            "canary finished",
            run=run.id,
            flow=run.flow_id,
            automation=run.automation_id,
            version=run.version,
            status=run.status.value,
            degraded=degraded,
        )

    async def _check(
        self,
        session: AsyncSession,
        row: db.CanaryRun,
        definition: CanaryDefinition,
        name: CanaryStepName,
    ) -> Check:
        """One step's check. ``event_injected`` is set by ``start``: still pending, the
        injection never returned."""
        if name is S.EVENT_INJECTED:
            return WAIT
        if definition.is_record and name is not S.CLOSED:
            return await self._record_step(session, row, definition, name)
        if name in (S.SILVER_RECORDED, S.GOLD_RECORDED):
            return Check(SKIPPED, "no Silver or Gold record expected")
        if name is S.DECISION_RECORDED:
            return await self._decision(session, row, definition)
        if definition.decision is not None and name is not S.CLOSED:
            return Check(SKIPPED, "decision canary")
        if name is S.SIGNAL_STORED:
            return await self._signal_stored(session, row, definition)
        if name is S.BRONZE_RECORDED:
            return await self._bronze_recorded(session, row, definition)
        if name is S.BRONZE_SEALED:
            return await self._bronze_sealed(session, row, definition)
        if name is S.WORK_ITEM_CORRELATED:
            return await self._work_item(session, row, definition)
        if name is S.CONTEXT_SECTIONS:
            return await self._context(session, row, definition)
        if name is S.AUTOMATION_DRY_RUN:
            return await self._dry_run(session, row, definition)
        if name is S.BRONZE_SHIPPED:
            return await self._bronze_shipped(session, row, definition)
        return await self._closed(session, row, definition)

    def _signal_ids(self, row: db.CanaryRun, definition: CanaryDefinition) -> list[uuid.UUID]:
        source = definition.source_id
        if source is None:
            return []
        return [signal_id(source, e) for e in definition.event_ids(row.id)]

    async def _decision(
        self, session: AsyncSession, row: db.CanaryRun, definition: CanaryDefinition
    ) -> Check:
        spec = definition.decision
        if spec is None:
            return Check(SKIPPED, "no decision expected")
        found = await session.scalar(select(db.Decision).where(db.Decision.canary_run_id == row.id))
        if found is None or found.status is DecisionStatus.PENDING:
            return Check(None, "decision pending")
        if found.status is not DecisionStatus.DECIDED:
            reason = found.fallback_reason.value if found.fallback_reason is not None else "-"
            return Check(FAILED, f"not decided by the flow ({found.status.value}: {reason})")
        if (found.flow_id, found.flow_version) != (row.flow_id, row.version):
            return Check(FAILED, "decided by another version")
        wrong = spec.expect.mismatches(flow_decisions.decision_of(found))
        if wrong:
            return Check(FAILED, f"decision mismatch (fields: {', '.join(wrong)})")
        return Check(PASSED, f"decided by version {found.flow_version}")

    async def _signal_stored(
        self, session: AsyncSession, row: db.CanaryRun, definition: CanaryDefinition
    ) -> Check:
        """A signal that is not ``testing`` means the flow named an entity outside the
        canary namespace, or none at all."""
        expected = self._signal_ids(row, definition)
        found = await store.signals(session, expected)
        if len(found) < len(expected):
            return WAIT
        if not all(s.testing for s in found):
            return Check(FAILED, "signal not testing (fields: entityRefs)")
        return Check(PASSED, f"{len(found)} signal(s), testing")

    async def _bronze_recorded(
        self, session: AsyncSession, row: db.CanaryRun, definition: CanaryDefinition
    ) -> Check:
        """Bronze is written in the transaction of the signals, which are stored by now:
        an item missing from it fails the step at once."""
        source = definition.source_id
        if source is None:
            return Check(SKIPPED, "no event")
        if not self.bronze_enabled:
            return Check(SKIPPED, "Bronze off")
        if not recorded(source):
            return Check(SKIPPED, "source not recorded in Bronze")
        expected = {
            sid: payload_sha256(payload)
            for sid, payload in zip(
                self._signal_ids(row, definition),
                definition.render_payloads(row.id, row.started_at),
                strict=True,
            )
        }
        found: dict[uuid.UUID, str] = {}
        for fact in await store.bronze_rows(session, list(expected)):
            found.setdefault(fact.id, fact.payload_sha256)
        if len(found) < len(expected):
            return Check(FAILED, f"not in Bronze ({len(found)} of {len(expected)} item(s))")
        differing = sum(1 for sid, sha in expected.items() if found[sid] != sha)
        if differing:
            return Check(FAILED, f"Bronze hash differs ({differing} item(s), fields: payload)")
        message = f"{len(found)} item(s), hash ok"
        if row.trigger is CanaryTrigger.SCHEDULE:
            sealed = await self._earlier_sealed(session, row, definition, source)
            if sealed is False:
                return Check(FAILED, f"{message}; an earlier canary's hour is not sealed")
            if sealed is True:
                message += "; earlier hour sealed"
        return Check(PASSED, message)

    async def _bronze_sealed(
        self, session: AsyncSession, row: db.CanaryRun, definition: CanaryDefinition
    ) -> Check:
        source = definition.source_id
        expected = (
            {
                sid: payload_sha256(payload)
                for sid, payload in zip(
                    self._signal_ids(row, definition),
                    definition.render_payloads(row.id, row.started_at),
                    strict=True,
                )
            }
            if source is not None
            else {}
        )
        found = await sealed.bronze_sealed(
            session, source, expected, connector_source=self.connector_source
        )
        return Check(found.status, found.message)

    async def _record_step(
        self,
        session: AsyncSession,
        row: db.CanaryRun,
        definition: CanaryDefinition,
        name: CanaryStepName,
    ) -> Check:
        if name is S.BRONZE_SEALED:
            return await self._record_sealed(session, row, definition)
        if name is S.SILVER_RECORDED:
            return await self._recorded(session, row, definition, records.SILVER)
        if name is S.GOLD_RECORDED:
            if not definition.is_gold:
                return Check(SKIPPED, "Silver canary")
            return await self._recorded(session, row, definition, records.GOLD)
        return Check(SKIPPED, "record canary")

    async def _record_sealed(
        self, session: AsyncSession, row: db.CanaryRun, definition: CanaryDefinition
    ) -> Check:
        """The items PROD's Silver version reads: sealed by the source's caller (step
        ``intake``) or by the canary's testing tick, with the hash the canary published.
        After the testing tick an item without a ``testing`` seal that a PROD read sealed
        first (a scheduled read, NB-041, where the tick's seal was a duplicate of that row:
        a Bronze writer before NB-037b) counts with that seal, its hash checked the same
        way (``records.sealed_keys``); one never sealed fails."""
        if definition.synthetic:
            return Check(SKIPPED, "synthetic batch: no product read")
        if self.connector_source not in (sealed.NOTEBOOKS, sealed.NOTEBOOKS_BASELINE):
            return Check(None, "source not read through a notebook", error=True)
        if definition.tick:
            if not self.records.has_ticked(row.id):
                return Check(None, "testing tick pending")
            code = self.records.tick_code(row.id)
            if code is not None:
                return Check(None, f"testing tick not run ({code})", error=True)
        source = definition.source_id or ""
        expected = records.expected_seals(definition, row.id, row.started_at)
        found = await records.sealed_keys(session, source, list(expected), tick=definition.tick)
        if len(found) < len(expected):
            text = f"not sealed ({len(found)} of {len(expected)} item(s))"
            return Check(FAILED, text) if definition.tick else Check(None, text)
        differing = sum(1 for i, sha in expected.items() if found[i].sha256 != sha)
        if differing:
            return Check(FAILED, f"seal hash differs ({differing} item(s), fields: payload)")
        hows = [
            how
            for how, present in (
                ("testing tick", any(found[i].testing for i in expected)),
                ("the source's read", not all(found[i].testing for i in expected)),
            )
            if present
        ]
        return Check(PASSED, f"{len(found)} item(s) sealed by {' and '.join(hows)}, hash ok")

    async def _recorded(
        self,
        session: AsyncSession,
        row: db.CanaryRun,
        definition: CanaryDefinition,
        layer: str,
    ) -> Check:
        """The expected records of this run in ``canary_records``, of the version PROD runs.
        A run still waiting for the PROD version at the deadline is an error, never a
        timeout failure: nothing degrades."""
        expected_records = definition.records
        if expected_records is None:
            return Check(SKIPPED, "no record expected")
        produced = self.records.produced(row.id, layer)
        if produced is not None and produced.outcome is records.Outcome.ERROR:
            return Check(None, f"{layer} not run ({produced.code})", error=True)
        waiting = self.records.waiting(row.id, layer)
        if produced is None and waiting is not None:
            deadline = row.started_at + timedelta(seconds=self.settings.timeout_seconds)
            if self._now() >= deadline:
                return Check(None, f"{layer} not run ({waiting})", error=True)
            return Check(None, f"{layer} waits for the PROD version ({waiting})")
        if produced is not None and produced.outcome is records.Outcome.FAILED:
            return Check(FAILED, f"the PROD {layer} version failed ({produced.code})")
        wanted = expected_records.gold if layer == records.GOLD else expected_records.silver
        expected = [
            (
                layer,
                e.dataset.rsplit(".", 1)[1],
                None if layer == records.GOLD else (e.source_id or definition.source_id),
                e.min_count,
            )
            for e in wanted
        ]
        found = await records.stored(session, row.id)
        subject = layer == records.GOLD or not definition.is_gold
        versions = (
            {definition.notebook_id or "": row.version or 0}
            if subject
            else {r.notebook_id: r.notebook_version for r in found if r.layer == layer}
        )
        gaps = records.missing(expected, found, versions)
        if gaps and produced is None:
            return Check(None, f"{layer} run pending")
        if gaps:
            return Check(FAILED, f"no record of the PROD version (datasets: {', '.join(gaps)})")
        count = sum(1 for r in found if r.layer == layer)
        return Check(PASSED, f"{count} {layer} record(s) of the PROD version")

    async def _bronze_shipped(
        self, session: AsyncSession, row: db.CanaryRun, definition: CanaryDefinition
    ) -> Check:
        found = await shipped.bronze_shipped(
            session,
            self._signal_ids(row, definition),
            definition.source_id,
            await self.layers.refresh(),
            now=self._now(),
            ship_interval=timedelta(seconds=self.settings.ship_interval_seconds),
        )
        return Check(found.status, found.message)

    async def _earlier_sealed(
        self,
        session: AsyncSession,
        row: db.CanaryRun,
        definition: CanaryDefinition,
        source: str,
    ) -> bool | None:
        """Whether the Bronze hour of the previous scheduled run of this subject, old
        enough for the seal task, is sealed; ``None`` when there is none to check (the
        first run, a run before Bronze, canary rows purged after 2 days)."""
        now = self._now()
        earlier = await store.earlier_scheduled_run(
            session, row, started_before=now - SEALED_AFTER, since=now - SEAL_LOOKBACK
        )
        if earlier is None:
            return None
        facts = await store.bronze_rows(session, self._signal_ids(earlier, definition))
        hours = sorted({hour_of(f.received_at) for f in facts if f.source_id == source})
        hours = [h for h in hours if h + SEALED_AFTER <= now]
        if not hours:
            return None
        return set(hours) <= await store.sealed_hours(session, source, hours)

    async def _work_item(
        self, session: AsyncSession, row: db.CanaryRun, definition: CanaryDefinition
    ) -> Check:
        if not definition.work_item:
            return Check(SKIPPED, "no work item expected")
        found = await store.signals(session, self._signal_ids(row, definition))
        tickets = {s.ticket_id for s in found}
        if None in tickets or not tickets:
            return WAIT
        if len(tickets) > 1:
            return Check(FAILED, f"signals on {len(tickets)} work items")
        ticket_id = str(next(iter(tickets)))
        ticket = await store.ticket(session, ticket_id)
        if ticket is None:
            return WAIT
        wrong: list[str] = []
        if TESTING_TAG not in await store.tags(session, ticket_id):
            wrong.append("tags")
        if ticket.assignment_group_id != CANARY_TEAM_ID:
            wrong.append("assignmentGroupId")
        if wrong:
            return Check(FAILED, f"work item mismatch (fields: {', '.join(wrong)})", ticket_id)
        return Check(PASSED, "tagged testing, in knots-canary", ticket_id)

    async def _context(
        self, session: AsyncSession, row: db.CanaryRun, definition: CanaryDefinition
    ) -> Check:
        if not definition.context_sections and not definition.require_flow_run:
            return Check(SKIPPED, "no context section expected")
        if row.ticket_id is None:
            return Check(SKIPPED, "no work item")
        stored = {s.kind: s.status for s in await store.sections(session, row.ticket_id)}
        missing = [
            f"{e.kind.value}={stored[e.kind].value}" if e.kind in stored else e.kind.value
            for e in definition.context_sections
            if stored.get(e.kind) not in e.statuses
        ]
        if missing:
            return Check(None, f"not ready: {', '.join(missing)}")
        if definition.require_flow_run and row.flow_id is not None and row.version is not None:
            runs = await store.prod_flow_runs(session, row.flow_id, row.version, row.started_at)
            if not runs.succeeded:
                if runs.failed:
                    return Check(FAILED, "the flow's PROD run failed")
                return WAIT
        kinds = ", ".join(e.kind.value for e in definition.context_sections)
        return Check(PASSED, f"sections ok: {kinds}" if kinds else "flow run succeeded")

    async def _dry_run(
        self, session: AsyncSession, row: db.CanaryRun, definition: CanaryDefinition
    ) -> Check:
        if not definition.automations:
            return Check(SKIPPED, "no automation expected")
        if row.ticket_id is None:
            return Check(SKIPPED, "no work item")
        refs = [str(i) for i in self._signal_ids(row, definition)]
        outcomes: list[str] = []
        off: list[str] = []
        for expected in definition.automations:
            if not await store.rule_enabled(session, expected.rule_id):
                off.append(expected.rule_id)
                continue
            runs = await store.automation_runs(session, expected.rule_id, row.ticket_id, refs)
            if any(r.playbook_run_id is not None for r in runs):
                return Check(FAILED, f"{expected.rule_id}: a real playbook run started")
            if not runs:
                return WAIT
            for run in runs:
                message = run.message or ""
                if not message.startswith(DRY_RUN_PREFIX):
                    return Check(FAILED, f"{expected.rule_id}: not a dry run")
                outcome = message.removeprefix(DRY_RUN_PREFIX)
                if outcome not in expected.outcomes:
                    return Check(FAILED, f"{expected.rule_id}: outcome {outcome[:60]}")
                outcomes.append(f"{expected.rule_id}: {outcome}")
        if not outcomes:
            return Check(SKIPPED, f"rules off: {', '.join(off)}")
        return Check(PASSED, "; ".join(outcomes))

    async def _closed(
        self, session: AsyncSession, row: db.CanaryRun, definition: CanaryDefinition
    ) -> Check:
        del definition
        if row.ticket_id is None:
            return Check(SKIPPED, "no work item")
        state = await store.close_ticket(session, row.ticket_id, self._now())
        if state is None:
            return Check(FAILED, "work item missing")
        return Check(PASSED, f"state {state}")

    async def run(
        self,
        definition: CanaryDefinition,
        trigger: CanaryTrigger,
        *,
        version: int | None,
        pump: Pump | None = None,
        poll_seconds: float = 0.05,
        max_rounds: int = 10_000,
    ) -> CanaryRun:
        """Start and advance until finished. ``pump`` drives PROD between checks (tests
        run the intake, enrichment and automations there)."""
        run_id = await self.start(definition, trigger, version=version)
        for _ in range(max_rounds):
            if pump is not None:
                await pump()
            current = await self.advance(run_id)
            if current is None:
                break
            if current.status is not CanaryRunStatus.RUNNING:
                return current
            await asyncio.sleep(poll_seconds)
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            found = await session.get(db.CanaryRun, run_id, populate_existing=True)
            if found is None:
                msg = "canary run vanished"
                raise RuntimeError(msg)
            return store.run_of(found)
