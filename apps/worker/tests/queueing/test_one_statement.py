"""AN-089: the worker's quiet deferrals run ``vibesoar_db.queueing``'s statement, the one the
API's deferrals run, so there is one copy of the check and the insert."""

from vibesoar_db import queueing as shared
from vibesoar_worker import queueing


def test_the_worker_runs_the_shared_statement() -> None:
    assert queueing.DEFER_IN_SESSION == shared.DEFER_UNLESS_QUEUED
    assert shared.psycopg_form() == queueing.DEFER_JOB_UNLESS_QUEUED
    assert queueing.WAITING_CHECK == shared.WAITING_CHECK


def test_the_periodic_statement_asks_the_same_check() -> None:
    assert shared.WAITING_CHECK.format("%(queueing_lock)s") in (
        queueing.DEFER_PERIODIC_UNLESS_QUEUED
    )
