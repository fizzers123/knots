"""``/readyz`` and a metric show when MFA is off on a demo stack (review RR-2).

With ``VIBESOAR_AUTH_DEMO_PASSWORD_ONLY`` on, every ``/readyz`` answer carries
``"demoPasswordOnly": true`` and the gauge ``vibesoar_auth_demo_password_only`` is ``1``,
so monitoring sees the mode, not only one start-up log line. ``/readyz`` itself belongs
to ``vibesoar_api.health``; this middleware only adds the field to its JSON body.
"""

import json
from collections.abc import Callable

from prometheus_client import Gauge
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from vibesoar_api.auth.settings import AuthSettings

READYZ_PATH = "/readyz"
FIELD = "demoPasswordOnly"
DEMO_PASSWORD_ONLY = Gauge(
    "vibesoar_auth_demo_password_only",
    "1 while the API accepts sign-ins and step-ups without a second factor (demo stacks)",
)


def publish_mode(settings: AuthSettings) -> None:
    DEMO_PASSWORD_ONLY.set(1 if settings.auth_demo_password_only else 0)


class DemoModeReadiness:
    """Adds ``demoPasswordOnly: true`` to ``/readyz`` while the switch is on."""

    def __init__(self, app: ASGIApp, *, settings: Callable[[], AuthSettings]) -> None:
        self.app = app
        self.settings = settings

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            scope["type"] != "http"
            or scope.get("path") != READYZ_PATH
            or not self.settings().auth_demo_password_only
        ):
            await self.app(scope, receive, send)
            return
        start: Message | None = None
        chunks: list[bytes] = []

        async def capture(message: Message) -> None:
            nonlocal start
            if message["type"] == "http.response.start":
                start = message
                return
            if message["type"] != "http.response.body":
                await send(message)
                return
            chunks.append(bytes(message.get("body", b"")))
            if not message.get("more_body", False) and start is not None:
                await _emit(send, start, b"".join(chunks))

        await self.app(scope, receive, capture)


async def _emit(send: Send, start: Message, body: bytes) -> None:
    try:
        data = json.loads(body)
    except ValueError:
        data = None
    if isinstance(data, dict):
        data[FIELD] = True
        body = json.dumps(data, separators=(",", ":")).encode()
    headers = [(k, v) for k, v in start.get("headers", []) if k.lower() != b"content-length"]
    headers.append((b"content-length", str(len(body)).encode()))
    await send({**start, "headers": headers})
    await send({"type": "http.response.body", "body": body})
