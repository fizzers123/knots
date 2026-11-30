"""Procrastinate tasks of decision flows (queue ``decisions``, SIMPLE S5).

- ``vibesoar.decisions.<capability>``: one task per capability (``detection``,
  ``firewall_policy``, ``identity``, ``ueba``, ``ticketing``, ...), queued by
  ``decisions.defer(point)`` after a request, with a queueing lock per decision point
  (one waiting job per point is enough: it takes every due request). It decides the
  point's due requests (``DecisionRunner.decide_pending``).
- ``vibesoar.decisions.sweep`` (every minute): every point with due requests: a lost
  job, a held batch after its backoff, a request made where no queue was open.

Job arguments are validated here, at the queue boundary (NFR-11).
"""

from typing import Final

import structlog
from procrastinate import exceptions as procrastinate_exceptions
from pydantic import ValidationError

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.decisions import DECISION_POINTS
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_worker.app import app
from vibesoar_worker.flows import runtime
from vibesoar_worker.flows.decisions import DecisionRunner

QUEUE: Final = "decisions"
SWEEP_TASK: Final = "vibesoar.decisions.sweep"

log = structlog.get_logger("vibesoar.flows.decisions")


class PointJob(ContractModel):
    point: DecisionPoint


async def runner() -> DecisionRunner:
    return DecisionRunner(await runtime.get_runner())


def task_name(capability: Capability) -> str:
    return f"vibesoar.decisions.{capability.value}"


async def _decide(capability: Capability, point: str) -> None:
    try:
        job = PointJob.model_validate({"point": point})
    except ValidationError:
        log.warning("decision job rejected")
        return
    if DECISION_POINTS[job.point].capability is not capability:
        log.warning("decision job for another capability", point=job.point.value)
        return
    done = await (await runner()).decide_pending(job.point)
    log.info("decisions decided", point=job.point.value, count=done)


@app.task(name=task_name(Capability.DETECTION), queue=QUEUE)
async def decide_detection(point: str) -> None:
    await _decide(Capability.DETECTION, point)


@app.task(name=task_name(Capability.FIREWALL_POLICY), queue=QUEUE)
async def decide_firewall_policy(point: str) -> None:
    await _decide(Capability.FIREWALL_POLICY, point)


@app.task(name=task_name(Capability.IDENTITY), queue=QUEUE)
async def decide_identity(point: str) -> None:
    await _decide(Capability.IDENTITY, point)


@app.task(name=task_name(Capability.UEBA), queue=QUEUE)
async def decide_ueba(point: str) -> None:
    await _decide(Capability.UEBA, point)


@app.task(name=task_name(Capability.TICKETING), queue=QUEUE)
async def decide_ticketing(point: str) -> None:
    await _decide(Capability.TICKETING, point)


TASKS: Final = {
    Capability.DETECTION: decide_detection,
    Capability.FIREWALL_POLICY: decide_firewall_policy,
    Capability.IDENTITY: decide_identity,
    Capability.UEBA: decide_ueba,
    Capability.TICKETING: decide_ticketing,
}
"""The capability's queue task (a capability gaining decision points adds one here)."""


async def defer_point(point: DecisionPoint) -> None:
    task = TASKS[DECISION_POINTS[point].capability]
    try:
        await task.configure(queueing_lock=f"decisions-{point.value}").defer_async(
            point=point.value
        )
    except procrastinate_exceptions.AlreadyEnqueued:
        return


@app.periodic(cron="* * * * *", periodic_id="decisions-sweep")
@app.task(name=SWEEP_TASK, queue=QUEUE, lock="decisions-sweep")
async def sweep(timestamp: int) -> None:
    done = await (await runner()).decide_all()
    if done:
        log.info("decisions swept", count=done)
