"""Cross-origin protection for cookie sessions (NFR-11, CSRF defence in depth).

The session cookie is ``SameSite=Strict`` already. On top, a state-changing request
(POST, PUT, PATCH, DELETE) from a browser must come from the API's own origin or an
allowed web origin:

- ``Origin`` present: it must be allowed or equal the request's own origin. ``null``
  (sandboxed frames, some redirects) is refused.
- no ``Origin``: ``Sec-Fetch-Site`` must not be ``cross-site`` or ``same-site``.
- neither header: not a browser (curl, service clients). Allowed; such clients carry no
  ambient cookies.
"""

from starlette.types import ASGIApp, Receive, Scope, Send

from vibesoar_api.security.responses import error_asgi
from vibesoar_contracts.enums import ErrorCode

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _header(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers", ()):
        if key == name:
            return bytes(value).decode("latin-1")
    return None


def own_origin(scope: Scope) -> str | None:
    host = _header(scope, b"host")
    if not host:
        return None
    return f"{scope.get('scheme', 'http')}://{host.lower()}"


def is_cross_origin_write(scope: Scope, allowed: frozenset[str]) -> bool:
    if scope.get("method", "GET") not in UNSAFE_METHODS:
        return False
    origin = _header(scope, b"origin")
    if origin is not None:
        origin = origin.strip().lower().rstrip("/")
        return origin not in allowed and origin != own_origin(scope)
    site = (_header(scope, b"sec-fetch-site") or "").strip().lower()
    return site in {"cross-site", "same-site"}


class OriginGuardMiddleware:
    def __init__(self, app: ASGIApp, *, allowed_origins: tuple[str, ...]) -> None:
        self.app = app
        self.allowed = frozenset(allowed_origins)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and is_cross_origin_write(scope, self.allowed):
            await error_asgi(send, 403, ErrorCode.FORBIDDEN, "Cross-origin request refused", {})
            return
        await self.app(scope, receive, send)
