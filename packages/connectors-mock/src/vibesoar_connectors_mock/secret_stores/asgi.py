"""A minimal ASGI layer for the secret store mocks, without a web framework.

The mocks are plain ASGI apps, so tests drive them through ``httpx.ASGITransport`` and the
mock world (or any ASGI server) can mount or serve them unchanged. The layer parses the
method, the path (below the mount's ``root_path``), the query, the headers and a body of at
most ``MAX_BODY_BYTES``, and answers JSON. It never logs.
"""

import json
from collections.abc import Awaitable, Callable, Mapping, MutableMapping
from dataclasses import dataclass, field
from typing import Final
from urllib.parse import parse_qsl

from pydantic import JsonValue

MAX_BODY_BYTES: Final = 64 * 1024

Message = MutableMapping[str, object]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
Scope = MutableMapping[str, object]


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    query: Mapping[str, str]
    headers: Mapping[str, str]
    """Lower-case names; the last value wins."""
    body: bytes

    def json(self) -> JsonValue:
        """The JSON body, or ``None`` when it is empty or not JSON."""
        try:
            loaded: JsonValue = json.loads(self.body) if self.body else None
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None
        return loaded

    def form(self) -> dict[str, str]:
        try:
            text = self.body.decode("utf-8")
        except UnicodeDecodeError:
            return {}
        return dict(parse_qsl(text, keep_blank_values=True))

    def bearer(self) -> str | None:
        value = self.headers.get("authorization", "")
        scheme, _, token = value.partition(" ")
        return token.strip() or None if scheme.lower() == "bearer" else None


@dataclass(frozen=True)
class Response:
    status: int
    body: JsonValue
    headers: Mapping[str, str] = field(default_factory=dict)


Handler = Callable[[Request], Awaitable[Response]]


def _text(value: object) -> str:
    if isinstance(value, bytes):
        return value.decode("latin-1")
    return value if isinstance(value, str) else ""


def _headers(scope: Scope) -> dict[str, str]:
    raw = scope.get("headers")
    found: dict[str, str] = {}
    if isinstance(raw, list | tuple):
        for pair in raw:
            if isinstance(pair, list | tuple) and len(pair) == 2:
                found[_text(pair[0]).lower()] = _text(pair[1])
    return found


async def _body(receive: Receive) -> bytes | None:
    """The body, ``None`` when it is larger than ``MAX_BODY_BYTES``."""
    chunks: list[bytes] = []
    size = 0
    while True:
        message = await receive()
        if message.get("type") != "http.request":
            return b"".join(chunks)
        chunk = message.get("body", b"")
        if isinstance(chunk, bytes):
            size += len(chunk)
            if size > MAX_BODY_BYTES:
                return None
            chunks.append(chunk)
        if not message.get("more_body", False):
            return b"".join(chunks)


async def _send(send: Send, response: Response) -> None:
    payload = json.dumps(response.body, separators=(",", ":")).encode("utf-8")
    headers = [
        (b"content-type", b"application/json; charset=utf-8"),
        (b"content-length", str(len(payload)).encode("ascii")),
        *((k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in response.headers.items()),
    ]
    await send({"type": "http.response.start", "status": response.status, "headers": headers})
    await send({"type": "http.response.body", "body": payload})


class AsgiApp:
    """Wraps a ``Handler`` as an ASGI 3 application (HTTP only)."""

    def __init__(self, handler: Handler) -> None:
        self._handler = handler

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            return
        path = _text(scope.get("path"))
        root = _text(scope.get("root_path"))
        if root and path.startswith(root):
            path = path[len(root) :] or "/"
        body = await _body(receive)
        if body is None:
            await _send(send, Response(413, {"errors": ["request too large"]}))
            return
        request = Request(
            method=_text(scope.get("method")).upper(),
            path=path,
            query=dict(parse_qsl(_text(scope.get("query_string")), keep_blank_values=True)),
            headers=_headers(scope),
            body=body,
        )
        await _send(send, await self._handler(request))


class PrefixRouter:
    """Dispatches by path prefix (``{"/vault": app, "/entra": app}``), like a mount."""

    def __init__(self, apps: Mapping[str, AsgiApp]) -> None:
        self._apps = sorted(apps.items(), key=lambda item: len(item[0]), reverse=True)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = _text(scope.get("path"))
        outer = _text(scope.get("root_path"))
        relative = path[len(outer) :] if outer and path.startswith(outer) else path
        for prefix, app in self._apps:
            if relative == prefix or relative.startswith(f"{prefix}/"):
                await app({**scope, "root_path": f"{outer}{prefix}"}, receive, send)
                return
        await _send(send, Response(404, {"errors": ["not found"]}))


__all__ = ["MAX_BODY_BYTES", "AsgiApp", "Handler", "PrefixRouter", "Request", "Response"]
