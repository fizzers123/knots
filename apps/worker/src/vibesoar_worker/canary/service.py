"""When canaries run: every 15 minutes, and right after a promotion or a rollback.

- :meth:`CanaryService.schedule` (``vibesoar.canary.schedule``, ``*/15``): one run per
  subject that has a definition: every enabled flow with a version in PROD (``in_prod``
  or ``degraded``), every Gold notebook's version in PROD (its flow is never enabled,
  ND11, and the Gold runtime computes it whatever the switch says), and every switched-on
  automation rule. A subject whose last run is still going is skipped, so runs never pile
  up.
  The schedule also purges the canary records older than 2 days (``canary_records``,
  NB-037).
- :meth:`CanaryService.watch` (``vibesoar.canary.watch``, every 10 s): promotions are
  recorded by the flows API as ``flow.promoted_to_prod`` in the outbox (KN-014, LV-012),
  rollbacks as ``flow.rolled_back`` (``vibesoar_api.canary``). Each one of the last
  ``promotionLookbackMinutes`` without a canary of that trigger for that version after it
  gets one, for the promoted (or restored) version if PROD still runs it. The flow
  normaliser's cache of the active versions is dropped first, so the canary already goes
  through the new version. A switch of a notebook whose versions are flow versions
  (``notebook.promoted_to_prod``, ``notebook.rolled_back``: Silver, Gold, Decide, Enrich;
  a moved notebook keeps its legacy flow) gets the canary of its flow the same way, once
  per change even when a ``flow.*`` event tells it too (NB-037). Then every running canary is
  advanced: in the watch itself when its checks only read the database, and through one job
  per record canary (``vibesoar.canary.advance``, AN-104) when its next step starts PROD's
  Silver or Gold version in a fresh kernel.
- **Connector switches** (CN-024, :mod:`vibesoar_worker.canary.connectors`), in the same
  watch: every promotion, rollback and baseline activation of a connector version gets
  one round of dry-run canaries for its actions and, after a promotion or rollback, the
  canaries of the flows its source serves (:meth:`CanaryService.start_source_flows`).
  Those flow runs judge the connector version, so they never count as the flow's own
  promotion canary. While a canary of one of those flows is still running, the round
  waits for a later watch (``FlowsBusy``, NB-026) instead of leaving the flow out.
- **Bronze and Act notebook switches** (NB-024, NB-037c,
  :mod:`vibesoar_worker.canary.notebooks`), in the same watch: every promotion, rollback
  and baseline activation of an intake, requests or Act notebook gets one round: the flow
  canaries of the intake's source (with ``bronze_sealed``), one ``request_answered``
  canary query of the requests notebook, or CN-024's dry-run canary of the Act notebook's
  action through the Act version PROD runs (:mod:`vibesoar_worker.canary.acts`).
"""

import uuid
from collections.abc import Awaitable, Callable
from datetime import timedelta

import structlog
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.content_tests import CanaryTrigger
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.canary import store
from vibesoar_worker.canary.connectors import (
    ConnectorCanaries,
    FlowsBusy,
    Round,
    round_flow_run_ids,
)
from vibesoar_worker.canary.notebooks import NotebookCanaries, NotebookRound
from vibesoar_worker.canary.runner import CanaryRunner, CanarySettings, Clock, utcnow

log = structlog.get_logger("vibesoar.canary")

AdvanceDeferrer = Callable[[uuid.UUID], Awaitable[bool]]
"""Queue one advance of a record canary; ``False`` when one already waits (AN-104)."""


def _no_cache() -> None:
    return None


class CanaryService:
    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        runner: CanaryRunner,
        *,
        settings: CanarySettings | None = None,
        forget_active_versions: Callable[[], None] = _no_cache,
        now: Clock = utcnow,
        connectors: ConnectorCanaries | None = None,
        notebooks: NotebookCanaries | None = None,
    ) -> None:
        self.sessions = sessions
        self.runner = runner
        self.settings = settings if settings is not None else runner.settings
        self._forget = forget_active_versions
        self._now = now
        self.connectors = connectors
        self.notebooks = notebooks

    async def schedule(self) -> list[str]:
        """Start the scheduled canaries; returns the run ids started. Canary records are
        purged first (NB-037: kept 2 days)."""
        if not self.settings.enabled:
            return []
        catalog = self.runner.catalog
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            purged = await store.purge_records(session)
            flows = await store.flows_in_prod(session)
            rules = await store.enabled_rules(session)
            busy_flows = {
                f.flow_id
                for f in flows
                if await store.has_running(session, flow_id=f.flow_id, automation_id=None)
            }
            busy_rules = {
                r for r in rules if await store.has_running(session, flow_id=None, automation_id=r)
            }
        started: list[str] = []
        for flow in flows:
            definition = catalog.for_flow(flow.flow_id)
            if definition is None or flow.flow_id in busy_flows:
                continue
            run_id = await self.runner.start(
                definition, CanaryTrigger.SCHEDULE, version=flow.version
            )
            started.append(str(run_id))
        for rule_id in rules:
            definition = catalog.for_automation(rule_id)
            if definition is None or rule_id in busy_rules:
                continue
            run_id = await self.runner.start(definition, CanaryTrigger.SCHEDULE, version=None)
            started.append(str(run_id))
        log.info("canaries scheduled", started=len(started), canary_records_purged=purged)
        return started

    async def on_prod_changes(self) -> list[str]:
        """A canary for every recent promotion and rollback that has none yet."""
        if not self.settings.enabled:
            return []
        since = self._now() - timedelta(minutes=self.settings.promotion_lookback_minutes)
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            judged = await round_flow_run_ids(session, since)
            changes = await store.prod_changes(session, since, not_runs=judged)
            in_prod = {(f.flow_id, f.version) for f in await store.flows_in_prod(session)}
        started: list[str] = []
        for change in changes:
            definition = self.runner.catalog.for_flow(change.flow_id)
            if definition is None or (change.flow_id, change.version) not in in_prod:
                continue
            self._forget()
            run_id = await self.runner.start(definition, change.trigger, version=change.version)
            started.append(str(run_id))
            log.info(
                "canary after a PROD change",
                flow=change.flow_id,
                version=change.version,
                trigger=change.trigger.value,
            )
        return started

    async def start_source_flows(self, connector_id: str, trigger: CanaryTrigger) -> list[str]:
        """The canaries of every flow whose source is ``connector_id`` (CN-024), for the
        version PROD runs. While a canary of one of them is still running (the 15-minute
        schedule's, or another round's) nothing is started and :class:`FlowsBusy` is
        raised: the round waits for a later watch, so it never leaves a flow out (NB-026)."""
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            in_prod = {f.flow_id: f.version for f in await store.flows_in_prod(session)}
            definitions = [
                d
                for d in self.runner.catalog.canaries
                if d.source_id == connector_id and d.flow_id is not None and d.flow_id in in_prod
            ]
            busy = [
                d.flow_id
                for d in definitions
                if d.flow_id is not None
                and await store.has_running(session, flow_id=d.flow_id, automation_id=None)
            ]
        if busy:
            raise FlowsBusy(connector_id, busy)
        started: list[str] = []
        if definitions:
            self._forget()
        for definition in definitions:
            flow_id = definition.flow_id or ""
            run_id = await self.runner.start(definition, trigger, version=in_prod[flow_id])
            started.append(str(run_id))
        return started

    async def on_connector_switches(self) -> list[Round]:
        """One round for every connector switch that has none yet (CN-024)."""
        if not self.settings.enabled or self.connectors is None:
            return []
        return await self.connectors.run_due()

    async def on_notebook_switches(self) -> list[NotebookRound]:
        """One round for every Bronze or Act notebook switch that has none yet (NB-024,
        NB-037c)."""
        if not self.settings.enabled or self.notebooks is None:
            return []
        return await self.notebooks.run_due()

    async def watch(self, defer_advance: AdvanceDeferrer) -> list[str]:
        """Promotions and rollbacks of flows, connectors and Bronze and Act notebooks, then
        advance every running canary that is not a record canary, and hand every running
        record canary to ``defer_advance`` (AN-104): one job of its own per canary, so no
        single job of the main loop holds all their kernel starts."""
        started = await self.on_prod_changes()
        for done in await self.on_connector_switches():
            started += done.flow_run_ids
        for notebook_round in await self.on_notebook_switches():
            started += notebook_round.flow_run_ids
        await self.runner.advance_inline()
        deferred = 0
        for run_id in await self.runner.running_records():
            deferred += int(await defer_advance(run_id))
        if deferred:
            log.info("record canaries deferred", deferred=deferred)
        return started

    async def advance(self, run_id: uuid.UUID) -> None:
        """The job of one record canary (``vibesoar.canary.advance``): one advance, as the
        watch did for every canary before AN-104. One broken run never fails its job: the
        error is logged by type, and the next watch defers the canary again."""
        try:
            await self.runner.advance(run_id)
        except Exception as error:
            log.error("canary not advanced", run=str(run_id), error=type(error).__name__)
