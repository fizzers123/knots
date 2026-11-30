"""Automatic revocation: the loop that ends sessions nobody ended.

Every ``sweep_interval_seconds`` (at most 30, default 15) one sweep ends, with PAM
deprovisioning first:

- sessions whose ticket left the states that allow access (``resolved``, ``closed``, ...)
  with ``ticket_resolved``, also those still waiting for an approver,
- active sessions past ``expiresAt`` with ``expired``,
- requests waiting longer than ``approval_timeout_minutes`` with ``expired``,
- sessions stuck in ``activating`` past ``activation_grace_minutes`` with ``failed``,
- sessions whose requester is no longer entitled (``can(access_session.request)`` with the
  roles and clearance from request time and the directory's current group memberships:
  reassignment, group removal, classification raise, deactivated user) with ``revoked``,
- auto-approved sessions that would no longer be auto-approved (changed facts) with
  ``revoked``,
- and it retries every session that is *revocation pending* (the PAM did not confirm).

So a resolved ticket loses all its sessions within one interval. Each session is handled
in its own transaction under ``FOR UPDATE SKIP LOCKED``, so several API replicas can run
the loop side by side and a PAM outage on one session never blocks the others. A
session ends only after the PAM confirmed the cleanup; until then it stays revocation
pending (one alert event) and every sweep tries again. The PAM side also expires on its
own, because every activation and check-out was requested for the session's duration.
"""

import asyncio
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import datetime
from uuid import UUID

from fastapi import FastAPI
from sqlalchemy import select

from vibesoar_api.access.runtime import STATE_KEY, AccessRuntime
from vibesoar_api.access.service import OPEN_STATUSES, revocation_reason, revoke
from vibesoar_api.authz import apply_system_row_security
from vibesoar_db.models import AccessSession as SessionRow
from vibesoar_db.models import Ticket as TicketRow

log = logging.getLogger(__name__)
LOOP_KEY = "vibesoar_access_loop"


async def sweep(runtime: AccessRuntime, now: datetime | None = None) -> int:
    """One pass. Returns how many sessions it ended or moved to revocation pending.

    One broken session never stops the others: its failure is logged and the pass goes on.
    """
    at = now if now is not None else runtime.clock()
    async with runtime.sessions() as session:
        await apply_system_row_security(session)
        candidates = list(
            await session.scalars(
                select(SessionRow.id).where(
                    SessionRow.ended_at.is_(None), SessionRow.status.in_(OPEN_STATUSES)
                )
            )
        )
        await session.rollback()
    handled = 0
    for session_id in candidates:
        try:
            handled += await _sweep_one(runtime, session_id, at)
        except Exception as error:
            log.warning(
                "access session sweep failed",
                extra={"session_id": str(session_id), "error_type": type(error).__name__},
            )
    return handled


async def _sweep_one(runtime: AccessRuntime, session_id: UUID, now: datetime) -> int:
    async with runtime.sessions() as session:
        await apply_system_row_security(session)
        row = await session.scalar(
            select(SessionRow)
            .where(SessionRow.id == session_id, SessionRow.ended_at.is_(None))
            .with_for_update(skip_locked=True)
        )
        if row is None or row.status not in OPEN_STATUSES:
            await session.rollback()
            return 0
        ticket = await session.scalar(select(TicketRow).where(TicketRow.id == row.ticket_id))
        reason = await revocation_reason(session, runtime, row, ticket, now)
        if reason is None:
            await session.rollback()
            return 0
        await revoke(session, runtime.gateway, row, None, reason, now)
        if row.ended_at is None:
            log.warning(
                "access session revocation pending",
                extra={"session_id": str(row.id), "end_reason": reason.value},
            )
        await session.commit()
        return 1


async def run_forever(runtime: AccessRuntime, stop: asyncio.Event) -> None:
    """Sweep every interval until ``stop`` is set. The first sweep runs after one interval.

    A failed sweep (the database may be down) is logged and tried again next interval.
    """
    interval = runtime.settings.sweep_interval_seconds
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
            return
        except TimeoutError:
            pass
        try:
            await sweep(runtime)
        except Exception as error:
            log.warning(
                "access revocation sweep failed", extra={"error_type": type(error).__name__}
            )


Lifespan = Callable[[FastAPI], AbstractAsyncContextManager[None]]


def install_loop(app: FastAPI) -> None:
    """Run ``run_forever`` for the lifetime of ``app`` (wraps its lifespan, once)."""
    if getattr(app.state, LOOP_KEY, False):
        return
    setattr(app.state, LOOP_KEY, True)
    previous = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        runtime = getattr(application.state, STATE_KEY, None)
        stop = asyncio.Event()
        task: asyncio.Task[None] | None = None
        if isinstance(runtime, AccessRuntime) and runtime.settings.revocation_loop:
            task = asyncio.create_task(run_forever(runtime, stop), name="access-revocation")
        try:
            async with previous(application):
                yield
        finally:
            stop.set()
            if task is not None:
                await task

    app.router.lifespan_context = lifespan
