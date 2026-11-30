"""Is the intake of a source healthy enough that a failing canary says something about the
flow (security review LR-4)?

A canary that fails while PROD's intake cannot read the source (a lag alarm, an open
circuit breaker, a mock-world or product outage) says nothing about the flow: the run is
``error`` and nothing is degraded. Two views, both consulted:

- **the database** (every worker): ``signal_source_cursors.updated_at`` is refreshed on
  every successful read of a source. Older than ``lagAlarmSeconds`` (or never read) is
  ``intake_lag``.
- **the intake of this process** (when it reads the source): ``breaker_open`` while its
  breaker is not closed, ``source_outage`` when a read failed since the run started
  (:meth:`vibesoar_worker.signals.intake.SignalIntake.read_problem`).

Problems are fixed reason codes, never values.
"""

from datetime import datetime
from typing import Protocol

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import SignalSourceCursor

DEFAULT_LAG_ALARM_SECONDS = 120.0


class ReadProblems(Protocol):
    """What the in-process intake tells about a source (``SignalIntake.read_problem``)."""

    def read_problem(self, source_id: str, since: datetime) -> str | None: ...


class IntakeHealth(Protocol):
    async def problem(self, session: AsyncSession, source_id: str, since: datetime) -> str | None:
        """Why the intake of ``source_id`` was not healthy since ``since``, or ``None``."""
        ...


class SourceHealth:
    def __init__(
        self,
        intake: ReadProblems | None = None,
        *,
        lag_alarm_seconds: float = DEFAULT_LAG_ALARM_SECONDS,
    ) -> None:
        self.intake = intake
        self.lag_alarm_seconds = lag_alarm_seconds

    async def problem(self, session: AsyncSession, source_id: str, since: datetime) -> str | None:
        if self.intake is not None:
            found = self.intake.read_problem(source_id, since)
            if found is not None:
                return found
        age = await session.scalar(
            select(func.extract("epoch", func.now() - SignalSourceCursor.updated_at)).where(
                SignalSourceCursor.source_id == source_id
            )
        )
        if age is None or float(age) > self.lag_alarm_seconds:
            return "intake_lag"
        return None
