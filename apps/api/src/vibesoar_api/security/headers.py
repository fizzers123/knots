"""Security headers on every API response, including errors (NFR-11).

The API serves JSON and redirects only, so its CSP denies everything. The web app's
policy lives in ``apps/web/index.html`` (meta) and ``infra/docker/nginx.conf`` (header,
adds ``frame-ancestors``, which a meta tag cannot set).
"""

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

PERMISSIONS_POLICY = ", ".join(
    f"{feature}=()"
    for feature in (
        "accelerometer",
        "autoplay",
        "camera",
        "display-capture",
        "fullscreen",
        "geolocation",
        "gyroscope",
        "magnetometer",
        "microphone",
        "midi",
        "payment",
        "picture-in-picture",
        "publickey-credentials-get",
        "screen-wake-lock",
        "serial",
        "usb",
        "xr-spatial-tracking",
    )
)

ENFORCED: dict[str, str] = {
    "Content-Security-Policy": API_CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": PERMISSIONS_POLICY,
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-Permitted-Cross-Domain-Policies": "none",
}
"""Always overwritten: no route may weaken them."""

SANDBOX_CSP = f"sandbox; {API_CSP}"
"""A route that serves stored files (``getAttachment``, ADR 0023 A7) may only strengthen
the policy: a CSP starting with ``sandbox`` becomes the API policy plus ``sandbox``."""


def sandboxes(route_csp: str | None) -> bool:
    return route_csp is not None and route_csp.split(";", 1)[0].strip() == "sandbox"


def is_no_store(cache_control: str | None) -> bool:
    """A route's own ``Cache-Control`` that already forbids storing (``private, no-store``)."""
    return cache_control is not None and "no-store" in (
        d.strip() for d in cache_control.lower().split(",")
    )


DEFAULTS: dict[str, str] = {"Cache-Control": "no-store"}
"""Set unless the route chose its own value. API answers may hold classified data."""

SESSION_COOKIE = "__Host-vibesoar_session"
"""Same name as ``vibesoar_api.auth.runtime.SESSION_COOKIE`` (asserted in the tests)."""


def is_authenticated_request(scope: Scope) -> bool:
    """A request that carries credentials: its answer is never cacheable (review L5)."""
    for key, value in scope.get("headers", ()):
        if key == b"authorization":
            return True
        if key == b"cookie" and f"{SESSION_COOKIE}=".encode() in bytes(value):
            return True
    return False


LEAKY = ("server", "x-powered-by", "x-aspnet-version", "x-backend-server", "x-debug-token")
"""Headers that disclose the stack. Uvicorn's own ``server`` header is added after the
app and needs ``server_header=False`` in ``__main__`` (reported to the orchestrator)."""


def hsts_value(max_age_seconds: int) -> str:
    return f"max-age={max_age_seconds}; includeSubDomains"


class SecurityHeadersMiddleware:
    """Pure ASGI: wraps ``send`` so streaming and error responses get the headers too."""

    def __init__(self, app: ASGIApp, *, hsts: str | None) -> None:
        self.app = app
        self.hsts = hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        credentialed = is_authenticated_request(scope)

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name in LEAKY:
                    del headers[name]
                sandboxed = sandboxes(headers.get("Content-Security-Policy"))
                for name, value in ENFORCED.items():
                    headers[name] = value
                if sandboxed:
                    headers["Content-Security-Policy"] = SANDBOX_CSP
                for name, value in DEFAULTS.items():
                    headers.setdefault(name, value)
                if credentialed and not is_no_store(headers.get("Cache-Control")):
                    headers["Cache-Control"] = "no-store"
                if self.hsts is not None:
                    headers["Strict-Transport-Security"] = self.hsts
            await send(message)

        await self.app(scope, receive, send_with_headers)
