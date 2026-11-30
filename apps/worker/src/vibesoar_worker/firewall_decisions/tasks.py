"""Procrastinate tasks of KNOTS Simple Firewall Rule Management (queue ``decisions``).

- ``vibesoar.firewall.assess_changes``: queued by the API when a change is proposed
  (queueing lock ``firewall-assess-changes``). Decides the pending change assessments
  (``firewall_change_risk``) and copies them into the change records.
- ``vibesoar.firewall.select_rules``: queued by the API after a rulebase import with
  ``force``, and every 10 minutes without: requests the recertification selection of the
  rules not asked about within a day, decides them and puts them on the rules.
- ``vibesoar.firewall.project`` (every minute): copies decisions the decision sweep
  finished (``vibesoar.decisions.sweep``) into the records, so nothing waits for a job
  that was lost.

Job arguments are validated at the queue boundary (NFR-11).
"""

from typing import Final

import structlog
from pydantic import ValidationError

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_worker.app import app
from vibesoar_worker.firewall_decisions import projection, selection
from vibesoar_worker.flows import decision_tasks

QUEUE: Final = "decisions"
ASSESS_TASK: Final = "vibesoar.firewall.assess_changes"
SELECT_TASK: Final = "vibesoar.firewall.select_rules"
PROJECT_TASK: Final = "vibesoar.firewall.project"

log = structlog.get_logger("vibesoar.firewall.decisions")


class SelectJob(ContractModel):
    force: bool = False


async def assess_pending() -> int:
    """Decide the pending change assessments, then project every finished one."""
    runner = await decision_tasks.runner()
    decided = await runner.decide_pending(DecisionPoint.FIREWALL_CHANGE_RISK)
    projected = await projection.project_changes(runner.sessions, runner.now())
    log.info("firewall changes assessed", decided=decided, projected=projected)
    return projected


async def select_due(*, force: bool) -> int:
    runner = await decision_tasks.runner()
    requested = await selection.request_selections(runner.sessions, runner.now(), force=force)
    decided = await runner.decide_pending(DecisionPoint.FIREWALL_RECERTIFICATION)
    projected = await projection.project_selections(runner.sessions)
    log.info("firewall rules selected", requested=requested, decided=decided, projected=projected)
    return projected


@app.task(name=ASSESS_TASK, queue=QUEUE, queueing_lock="firewall-assess-changes")
async def assess_changes() -> None:
    await assess_pending()


@app.task(name=SELECT_TASK, queue=QUEUE, lock="firewall-select-rules")
async def select_rules(force: bool = False) -> None:
    try:
        job = SelectJob.model_validate({"force": force})
    except ValidationError:
        log.warning("firewall selection job rejected")
        return
    await select_due(force=job.force)


@app.periodic(cron="*/10 * * * *", periodic_id="firewall-select-rules")
@app.task(name="vibesoar.firewall.select_rules_periodic", queue=QUEUE, lock="firewall-select-rules")
async def select_rules_periodic(timestamp: int) -> None:
    await select_due(force=False)


@app.periodic(cron="* * * * *", periodic_id="firewall-project")
@app.task(name=PROJECT_TASK, queue=QUEUE, lock="firewall-project")
async def project(timestamp: int) -> None:
    runner = await decision_tasks.runner()
    await projection.project_changes(runner.sessions, runner.now())
    await projection.project_selections(runner.sessions)
