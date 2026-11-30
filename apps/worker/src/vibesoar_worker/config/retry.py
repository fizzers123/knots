"""A job refused for ``config_unavailable`` is never lost (AN-049, NFR-12).

:func:`install` wraps the retry strategy of every task of the app in
:class:`RefusalRetry`:

- a :class:`~vibesoar_worker.config.runtime.ConfigUnavailableError` (the job was refused
  before it ran, or a fenced reader raised inside it) is retried while the domain is
  down: after 5 s, doubling, at most every :data:`MAX_WAIT_SECONDS`, with **no attempt
  limit**;
- every other error goes to the task's own strategy, unchanged (none: not retried);
- a **periodic** task is not retried for a refusal: its next scheduled run is the retry,
  and a retried copy next to the next run would only pile up.

Procrastinate counts every retry in the job's ``attempts`` (its ``retry_job`` raises it in
the database), so the refusals of a task with its own ``max_attempts`` count against that
limit. Avoiding that would need a counter of our own next to procrastinate's; it is not
built (AN-049 decision): a task's own limit sees the refusals.
"""

import importlib
import importlib.util
from datetime import timedelta
from typing import Final

from procrastinate import App
from procrastinate.jobs import Job
from procrastinate.retry import BaseRetryStrategy, RetryDecision

from vibesoar_worker.config.runtime import ConfigUnavailableError

FIRST_WAIT_SECONDS: Final = 5
MAX_WAIT_SECONDS: Final = 300


def refusal_wait(attempts: int) -> timedelta:
    """5 s, 10 s, 20 s, ... at most 300 s (``attempts``: the job's attempts so far)."""
    exponent = min(max(attempts, 0), 16)
    return timedelta(seconds=min(FIRST_WAIT_SECONDS * 2**exponent, MAX_WAIT_SECONDS))


class RefusalRetry(BaseRetryStrategy):
    """Retries a configuration refusal; hands everything else to ``inner``."""

    def __init__(self, inner: BaseRetryStrategy | None, *, periodic: bool) -> None:
        self.inner = inner
        self.periodic = periodic

    def get_retry_decision(self, *, exception: BaseException, job: Job) -> RetryDecision | None:
        if isinstance(exception, ConfigUnavailableError):
            if self.periodic:
                return None
            return RetryDecision(
                retry_in={"seconds": int(refusal_wait(job.attempts).total_seconds())}
            )
        if self.inner is None:
            return None
        retry = self.inner.get_retry_exception(exception=exception, job=job)
        return None if retry is None else retry.retry_decision


def import_tasks(app: App) -> None:
    """Import every module of ``app.import_paths`` (what ``perform_import_paths`` does,
    typed) and its ``tasks`` submodule when the package does not import it itself
    (``vibesoar_worker.silver_records.tasks`` is otherwise imported only when the Silver
    wiring first runs), so every task is registered before :func:`install` wraps them."""
    for path in app.import_paths:
        importlib.import_module(path)
        if importlib.util.find_spec(f"{path}.tasks") is not None:
            importlib.import_module(f"{path}.tasks")


def install(app: App) -> int:
    """Wrap every task of ``app`` (its imports performed first) once; the number wrapped."""
    import_tasks(app)
    periodic = {p.task.name for p in app.periodic_registry.periodic_tasks.values()}
    wrapped = 0
    for task in {id(t): t for t in app.tasks.values()}.values():
        if isinstance(task.retry_strategy, RefusalRetry):
            continue
        task.retry_strategy = RefusalRetry(task.retry_strategy, periodic=task.name in periodic)
        wrapped += 1
    return wrapped


__all__ = ["FIRST_WAIT_SECONDS", "MAX_WAIT_SECONDS", "RefusalRetry", "install", "refusal_wait"]
