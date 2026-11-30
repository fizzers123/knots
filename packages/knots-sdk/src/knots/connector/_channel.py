"""The sandbox's end of an action script's channel: the connected socket the launcher
hands over, one request and one answer at a time (``knots.connector.protocol``).
Standard library only."""

import json
import socket
from dataclasses import dataclass

from knots.connector.protocol import (
    MAX_ANSWER_BYTES,
    ActionOp,
    Json,
    JsonObject,
)


class ChannelClosed(BaseException):
    """The worker ended the run (a guardrail stop, a timeout) or broke the protocol. A
    ``BaseException``: a script's ``except Exception`` does not keep it running."""


@dataclass(frozen=True)
class Start:
    params: JsonObject
    dry_run: bool
    timeout_seconds: float


class ChannelClient:
    """The ``Backend`` of a live run."""

    def __init__(self, fd: int) -> None:
        self._sock = socket.socket(fileno=fd)
        self._buffer = b""

    def __repr__(self) -> str:
        return "ChannelClient()"

    def send(self, message: JsonObject) -> None:
        try:
            self._sock.sendall(json.dumps(message, separators=(",", ":")).encode() + b"\n")
        except OSError:
            raise ChannelClosed from None

    def _line(self) -> bytes:
        while b"\n" not in self._buffer:
            try:
                chunk = self._sock.recv(65536)
            except OSError:
                raise ChannelClosed from None
            if not chunk:
                raise ChannelClosed
            self._buffer += chunk
            if len(self._buffer) > MAX_ANSWER_BYTES:
                raise ChannelClosed
        line, self._buffer = self._buffer.split(b"\n", 1)
        return line

    def call(self, message: JsonObject) -> JsonObject:
        self.send(message)
        try:
            answer: Json = json.loads(self._line())
        except ValueError:
            raise ChannelClosed from None
        if not isinstance(answer, dict) or (answer.get("ok") is not True and "error" not in answer):
            raise ChannelClosed
        return answer

    def hello(self, token: str) -> Start:
        answer = self.call({"op": ActionOp.HELLO.value, "token": token})
        params = answer.get("params")
        dry_run = answer.get("dryRun")
        timeout = answer.get("timeoutSeconds")
        if (
            answer.get("ok") is not True
            or not isinstance(params, dict)
            or not isinstance(dry_run, bool)
            or not isinstance(timeout, int | float)
        ):
            raise ChannelClosed
        return Start(params=params, dry_run=dry_run, timeout_seconds=float(timeout))

    def request(self, name: str, params: dict[str, str]) -> JsonObject:
        payload: dict[str, Json] = dict(params)
        return self.call({"op": ActionOp.REQUEST.value, "name": name, "params": payload})

    def wait(self, seconds: float) -> None:
        if self.call({"op": ActionOp.WAIT.value, "seconds": seconds}).get("ok") is not True:
            raise ChannelClosed

    def result(self, targets: list[str], message: str | None, data: JsonObject) -> None:
        found: list[Json] = list(targets)
        answer = self.call(
            {"op": ActionOp.RESULT.value, "targets": found, "message": message, "data": data}
        )
        if answer.get("ok") is not True:
            raise ChannelClosed

    def close(self) -> None:
        self._sock.close()
