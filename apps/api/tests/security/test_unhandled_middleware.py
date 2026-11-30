"""AN-069 in process: the outermost layer logs each unhandled error once, without its text."""

import asyncio
import uuid
from collections.abc import Mapping, Sequence

import pytest
import structlog
from fastapi.testclient import TestClient
from starlette.types import Message, Receive, Scope, Send
from starlette.websockets import WebSocketDisconnect

from vibesoar_api.security.headers import ENFORCED
from vibesoar_api.security.unhandled import (
    MAX_CHAIN,
    MAX_FRAMES,
    UnhandledErrorMiddleware,
    class_chain,
    frame_places,
)

from .conftest import build_app

LEAKED = "row-value-an069-7f3a"
"""Stands for what an error message may carry: a row value, SQL, a parameter."""
GENERIC = {"code": "internal", "message": "Internal server error", "details": {}}
KEYS = {"event", "log_level", "error", "chain", "frames", "request_id", "method", "route"}


class OuterLayerError(RuntimeError):
    pass


async def _fails_before_answering(scope: Scope, receive: Receive, send: Send) -> None:
    raise OuterLayerError(LEAKED)


def _unhandled(logs: Sequence[Mapping[str, object]]) -> list[Mapping[str, object]]:
    return [line for line in logs if line.get("event") == "unhandled error"]


def test_a_route_error_is_logged_once_with_its_request_id() -> None:
    client = TestClient(build_app())
    with structlog.testing.capture_logs() as logs:
        response = client.get("/api/v1/boom")
    assert response.status_code == 500
    assert response.json() == GENERIC
    (line,) = _unhandled(logs)
    assert set(line) == KEYS
    assert line["error"] == "RuntimeError"
    assert line["chain"] == ["builtins.RuntimeError"]
    assert line["request_id"] == response.headers["x-request-id"]
    assert line["method"] == "GET"
    assert line["route"] == "/api/v1/boom"
    assert LEAKED not in repr(logs)


def test_the_request_id_is_a_fresh_uuid4_per_answer() -> None:
    client = TestClient(build_app())
    first = client.get("/api/v1/boom").headers["x-request-id"]
    second = client.get("/api/v1/boom", headers={"X-Request-Id": "chosen"}).headers["x-request-id"]
    assert first != second
    for value in (first, second):
        assert str(uuid.UUID(value, version=4)) == value


def test_a_successful_answer_carries_no_request_id() -> None:
    response = TestClient(build_app()).get("/healthz")
    assert response.status_code == 200
    assert "x-request-id" not in response.headers


def test_an_error_outside_the_starlette_stack_gets_the_generic_500() -> None:
    client = TestClient(UnhandledErrorMiddleware(_fails_before_answering))
    with structlog.testing.capture_logs() as logs:
        response = client.get("/api/v1/anything?q=cid-value")
    assert response.status_code == 500
    assert response.json() == GENERIC
    for name, value in ENFORCED.items():
        assert response.headers[name] == value
    assert response.headers["cache-control"] == "no-store"
    (line,) = _unhandled(logs)
    assert line["error"] == "OuterLayerError"
    assert line["request_id"] == response.headers["x-request-id"]
    assert line["route"] is None, "no route matched: the path itself is never logged"
    assert "cid-value" not in repr(logs)
    assert LEAKED not in repr(logs)


def test_an_error_after_the_answer_started_is_only_logged() -> None:
    async def streams_then_fails(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"[", "more_body": True})
        raise OuterLayerError(LEAKED)

    sent: list[Message] = []

    async def receive() -> Message:
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    scope: Scope = {"type": "http", "method": "GET", "path": "/", "headers": []}
    app = UnhandledErrorMiddleware(streams_then_fails)
    with structlog.testing.capture_logs() as logs:
        asyncio.run(app(scope, receive, send))
    assert [m["type"] for m in sent] == ["http.response.start", "http.response.body"]
    assert len(_unhandled(logs)) == 1
    assert LEAKED not in repr(logs)


def test_a_websocket_error_closes_with_1011_and_is_logged_once() -> None:
    client = TestClient(UnhandledErrorMiddleware(_fails_before_answering))
    with (
        structlog.testing.capture_logs() as logs,
        pytest.raises(WebSocketDisconnect) as closed,
        client.websocket_connect("/ws"),
    ):
        pass
    assert closed.value.code == 1011
    (line,) = _unhandled(logs)
    assert line["method"] == "websocket"


def test_the_lifespan_passes_through() -> None:
    seen: list[str] = []

    async def lifespan_app(scope: Scope, receive: Receive, send: Send) -> None:
        seen.append(scope["type"])
        raise OuterLayerError("startup reason")

    async def receive() -> Message:
        return {"type": "lifespan.startup"}

    async def send(_: Message) -> None:
        return None

    with pytest.raises(OuterLayerError, match="startup reason"):
        asyncio.run(UnhandledErrorMiddleware(lifespan_app)({"type": "lifespan"}, receive, send))
    assert seen == ["lifespan"]


def test_the_chain_follows_causes_contexts_and_groups_without_looping() -> None:
    try:
        try:
            raise KeyError(LEAKED)
        except KeyError as inner:
            raise ExceptionGroup("g", [ValueError(LEAKED), TypeError(LEAKED)]) from inner
    except ExceptionGroup as group:
        chain = class_chain(group)
    assert [type(e).__name__ for e in chain] == [
        "ExceptionGroup",
        "KeyError",
        "ValueError",
        "TypeError",
    ]

    looping = RuntimeError("a")
    other = RuntimeError("b")
    looping.__cause__ = other
    other.__cause__ = looping
    assert class_chain(looping) == [looping, other]

    deep = ValueError("0")
    current = deep
    for index in range(MAX_CHAIN * 2):
        current.__cause__ = ValueError(str(index))
        current = current.__cause__
    assert len(class_chain(deep)) == MAX_CHAIN


def test_frames_name_module_and_line_only() -> None:
    def recurse(depth: int) -> None:
        if depth == 0:
            raise RuntimeError(LEAKED)
        recurse(depth - 1)

    try:
        recurse(MAX_FRAMES * 2)
    except RuntimeError as error:
        places = frame_places(error)
    assert len(places) == MAX_FRAMES
    module = __name__
    assert all(place.startswith(f"{module}:") for place in places), places
    assert all(place.rsplit(":", 1)[1].isdigit() for place in places)
