"""GP-008: the audit record of a sign-in, step-up or sign-out carries the client address.

The address is the one uvicorn resolved (``X-Forwarded-For`` only from
``VIBESOAR_TRUSTED_PROXIES``). It goes to the audit meta of the outbox event, which the
audit writer moves into the record's ``source_ip`` column; never into the log line.
"""

from contextvars import copy_context

from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import Request
from structlog.testing import capture_logs

from vibesoar_api.auth.events import (
    AuthEvent,
    AuthEventType,
    add_to_outbox,
    bind_source_ip,
    log_event,
)
from vibesoar_audit.writer import AUDIT_META_KEY
from vibesoar_db.models import OutboxEvent

from .fakes import Harness

CLIENT = "198.51.100.7"


def _request(host: str | None) -> Request:
    scope: dict[str, object] = {"type": "http", "method": "GET", "path": "/", "headers": []}
    if host is not None:
        scope["client"] = (host, 50000)
    return Request(scope)


def _outbox_row(host: str | None) -> OutboxEvent:
    def run() -> OutboxEvent:
        bind_source_ip(_request(host))
        session = AsyncSession()
        add_to_outbox(session, AuthEvent(AuthEventType.LOGIN_SUCCEEDED, "rkeller", "sid-1"))
        (row,) = list(session.new)
        assert isinstance(row, OutboxEvent)
        return row

    return copy_context().run(run)


def test_the_bound_client_address_goes_to_the_audit_meta() -> None:
    row = _outbox_row(CLIENT)

    assert row.payload == {"sessionId": "sid-1", AUDIT_META_KEY: {"sourceIp": CLIENT}}


def test_no_client_no_address() -> None:
    row = _outbox_row(None)

    assert row.payload == {"sessionId": "sid-1"}


def test_the_client_address_never_reaches_the_log_line() -> None:
    def run() -> str:
        bind_source_ip(_request(CLIENT))
        with capture_logs() as logs:
            log_event(AuthEvent(AuthEventType.LOGIN_SUCCEEDED, "rkeller", "sid-1"))
        assert logs
        return repr(logs)

    assert CLIENT not in copy_context().run(run)


async def test_sign_in_and_sign_out_record_the_client_address(harness: Harness) -> None:
    response = await harness.login()
    assert response.status_code == 303
    assert (await harness.client.post("/api/v1/auth/logout")).status_code == 303

    recorded = dict(
        zip((e.type for e in harness.sink.events), harness.sink.source_ips, strict=True)
    )
    httpx_asgi_transport_address = "127.0.0.1"
    assert recorded[AuthEventType.LOGIN_SUCCEEDED] == httpx_asgi_transport_address
    assert recorded[AuthEventType.LOGOUT] == httpx_asgi_transport_address
