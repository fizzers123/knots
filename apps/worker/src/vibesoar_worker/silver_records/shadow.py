"""The shadow of a Silver candidate (NB-036, ADR 0015 level 3): the version in TEST runs
on the same PROD batch, its records are **prepared, never written**, and compared with
PROD's by dataset and key.

While an admin's shadow run of the record notebook's flow is ``running`` (``shadow_runs``,
``startFlowShadowRun``; not a recorded one), every committed PROD batch is also given to
the candidate, in a background task, after PROD's own commit:

- the candidate is the flow's version in TEST, read at its commit with its hash checked
  (``catalog.candidates``), with its own memory limit and a stricter descriptor reserve;
  only while the process has descriptors to spare (``flows.shadow.pressure``), at most
  ``VIBESOAR_SILVER_RECORDS_SHADOW_MAX_BATCHES`` waiting, else the batch is dropped;
- **compared** (``flows.shadow.compare``): each record by ``<dataset>:<key>`` (``same``,
  ``changed`` with the names of the changed fields, ``new``, ``missing``) and each
  rejected item by its id (``rejected:<item>`` with its reason): a candidate that drops an
  item PROD kept is ``missing``;
- **counted** on the shadow run's row (``flows.shadow.record_batch``: published coarse on
  completion, ``failed`` when the candidate fails, leaves TEST or PROD changes version).
  The completed run is the promotion gate's evidence, as for every flow (100 % same, or a
  reviewer's confirmation).

Nothing of the candidate reaches a store, a log or the API but counts and field names.
"""

import asyncio
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

import structlog

from vibesoar_worker.flows import shadow as flow_shadow
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.silver_records.batch import JsonObject, SilverBatch
from vibesoar_worker.silver_records.catalog import RecordCatalog, RecordNotebook, Sessions
from vibesoar_worker.silver_records.runner import RecordRun, run_records

log = structlog.get_logger(__name__)


def snapshot(run: RecordRun) -> flow_shadow.Snapshot:
    """A run's records by ``<dataset>:<key>`` and its rejected items by ``rejected:<id>``."""
    records: dict[str, JsonObject] = {}
    for prepared in run.prepared:
        records[f"{prepared.target.name}:{prepared.key}"] = dict(prepared.valid.document)
    for skip in run.skips:
        records[f"rejected:{skip.item}"] = {"reason": skip.reason}
    return flow_shadow.Snapshot(records, {})


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass
class SilverShadow:
    sessions: Sessions
    catalog: RecordCatalog
    sandbox: SandboxSettings
    settings: flow_shadow.ShadowSettings = field(default_factory=flow_shadow.ShadowSettings)
    max_batches: int = 4
    now: Callable[[], datetime] = _utcnow
    clock: Callable[[], float] = time.monotonic
    _active: dict[str, list[flow_shadow.ActiveShadow]] = field(default_factory=dict)
    _at: float | None = None
    _tasks: set["asyncio.Task[None]"] = field(default_factory=set)

    async def _shadows(self, flow_id: str) -> list[flow_shadow.ActiveShadow]:
        if self._at is None or self.clock() - self._at > self.settings.refresh_seconds:
            async with self.sessions() as session, session.begin():
                self._active = await flow_shadow.active_shadows(session)
            self._at = self.clock()
        return self._active.get(flow_id, [])

    async def offer(self, prod: RecordNotebook, batch: SilverBatch, run: RecordRun) -> int:
        """Hand the batch to every running shadow of ``prod``'s flow; never raises, never
        waits for a candidate, so the shadow never fails PROD. Returns how many candidates
        were started."""
        try:
            shadows = await self._shadows(prod.flow_id)
        except Exception as error:
            log.warning("silver.shadow_unavailable", error=type(error).__name__)
            return 0
        started = 0
        for shadow in shadows:
            if shadow.prod_version != prod.version:
                continue
            if len(self._tasks) >= self.max_batches or flow_shadow.pressure(self.settings):
                log.info("silver.shadow_dropped", flow=prod.flow_id)
                continue
            task = asyncio.create_task(self._compare(shadow, prod, batch, snapshot(run)))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
            started += 1
        return started

    async def _compare(
        self,
        shadow: flow_shadow.ActiveShadow,
        prod: RecordNotebook,
        batch: SilverBatch,
        prod_view: flow_shadow.Snapshot,
    ) -> None:
        """Run one candidate against PROD's view; one candidate never stops the others."""
        try:
            await self._candidate(shadow.run_id, shadow.candidate.version, prod, batch, prod_view)
        except Exception as error:
            log.warning("silver.shadow_failed", flow=prod.flow_id, error=type(error).__name__)

    async def _candidate(
        self,
        run_id: uuid.UUID,
        version: int,
        prod: RecordNotebook,
        batch: SilverBatch,
        prod_view: flow_shadow.Snapshot,
    ) -> None:
        found = [c for c in await self.catalog.candidates(prod.flow_id) if c.version == version]
        if not found:
            await flow_shadow.fail(self.sessions, run_id, "CandidateUnavailable", self.now())
            return
        limits = self.sandbox.model_copy(
            update={
                "memory_mb": self.settings.memory_mb,
                "fd_reserve": max(self.sandbox.fd_reserve, self.settings.fd_reserve),
            }
        )
        candidate = await run_records(
            found[0],
            batch,
            sandbox=limits,
            max_records=max(len(prod_view.records), 1) * 2 + 100,
            configured=True,
        )
        if not candidate.succeeded:
            await flow_shadow.fail(
                self.sessions, run_id, f"CandidateFailed: {candidate.status.value}", self.now()
            )
            return
        diff = flow_shadow.compare(prod_view, snapshot(candidate))
        await flow_shadow.record_batch(self.sessions, run_id, diff, self.now())

    async def drain(self) -> None:
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)


__all__ = ["SilverShadow", "snapshot"]
