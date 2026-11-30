"""Shared steps of the JIT tests."""

from datetime import datetime
from uuid import UUID

import httpx
from fastapi import FastAPI, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.access import service
from vibesoar_api.access.runtime import AccessRuntime
from vibesoar_api.authz import apply_row_security, apply_system_row_security
from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.enums import ApprovalDecision
from vibesoar_db.models import AccessSession, OutboxEvent
from vibesoar_db.rls import end_kept_scope

from .conftest import NOW, PRINCIPALS, Caller


async def as_knots_writers(session: AsyncSession) -> None:
    """History written by KNOTS' own writers: append it in system scope, as they do. Called
    before the append, not on its autoflush."""
    await apply_system_row_security(session)


async def connect(
    client: httpx.AsyncClient, ticket_id: str, target: str, **body: object
) -> httpx.Response:
    return await client.post(
        f"/tickets/{ticket_id}/access-sessions", json={"targetEntityId": target, **body}
    )


def fake_request(app: FastAPI) -> Request:
    return Request(
        {
            "type": "http",
            "app": app,
            "method": "POST",
            "path": "/",
            "headers": [],
            "query_string": b"",
        }
    )


async def decide(
    app: FastAPI,
    session: AsyncSession,
    runtime: AccessRuntime,
    caller: Caller,
    session_id: str,
    decision: ApprovalDecision = ApprovalDecision.APPROVE,
    *,
    approver: str = "pfrei",
    now: datetime = NOW,
    step_up: bool = True,
) -> AccessSession:
    """Decide as ``approver`` and restore the original caller afterwards. Scoped as the
    request path scopes (kept over the decision's rollback of an audited refusal), and the
    kept scope ends with the decision, as with a request (FT-080). It commits like the end
    of a request."""
    previous = caller.principal
    caller.use(approver, step_up=step_up)
    try:
        await apply_row_security(session, caller.principal, keep=True)
        row = await service.decide(
            session,
            caller.principal,
            runtime,
            fake_request(app),
            UUID(session_id),
            decision,
            "",
            now,
        )
        await session.commit()
        return row
    finally:
        end_kept_scope(session)
        caller.principal = previous


async def decide_error(
    app: FastAPI,
    session: AsyncSession,
    runtime: AccessRuntime,
    caller: Caller,
    session_id: str,
    decision: ApprovalDecision = ApprovalDecision.APPROVE,
    *,
    approver: str = "pfrei",
    now: datetime = NOW,
    step_up: bool = True,
) -> ApiError:
    """The error a decision raises; its partial work is rolled back like a request."""
    nested = await session.begin_nested()
    try:
        await decide(
            app,
            session,
            runtime,
            caller,
            session_id,
            decision,
            approver=approver,
            now=now,
            step_up=step_up,
        )
    except ApiError as error:
        if nested.is_active:
            await nested.rollback()
        return error
    raise AssertionError("expected an ApiError")


async def events_of(session: AsyncSession, session_id: str) -> list[OutboxEvent]:
    rows = await session.scalars(
        select(OutboxEvent)
        .where(
            OutboxEvent.aggregate_type == "access_session", OutboxEvent.aggregate_id == session_id
        )
        .order_by(OutboxEvent.id)
    )
    return list(rows)


__all__ = ["PRINCIPALS", "connect", "decide", "decide_error", "events_of", "fake_request"]
