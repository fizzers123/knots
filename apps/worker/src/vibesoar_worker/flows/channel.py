"""The worker's end of the SDK channel (``knots.protocol``): one connection per run.

The kernel (or the test runner) connects once, before any flow code runs. Its first
message must be the launcher's ``sandbox`` status; until it says ``ready`` nothing else
is answered, and ``failed`` (or anything else) ends the run before it starts. Then:

- run mode: ``hello`` with the run token, then ``batch``, ``emit``, ``skip``, ``lookup``;
  a Silver notebook's run (NB-036, :class:`RecordPort`) also gets its declaration in the
  ``hello`` answer and ``read`` (its source's sealed items, ``bronze.<source>``), ``page``
  and ``emit_record`` (a record of a declared output, validated by the port);
- test mode: only ``report``, exactly once (review L2): a second one fails the run.

Every message is size-limited and parsed as JSON; an unknown operation, a wrong token, a
second connection or a broken message closes the channel and fails the run. Emitted
records go to the run's :class:`RecordSink`, which validates them against the contract;
a broken record is answered ``accepted: false`` (rejected and counted), so the flow goes
on. Nothing received here is logged.
"""

import asyncio
import contextlib
import json
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from knots.protocol import (
    BATCH_PAGE_ITEMS,
    ITEMS_PAGE,
    MAX_LINE_BYTES,
    MAX_RECORD_BYTES,
    Lookup,
    Mode,
    Op,
    RecordKind,
)
from pydantic import JsonValue

type JsonObject = dict[str, JsonValue]
MAX_OP_BYTES = 64 * 1024
"""Longest message of any operation but ``emit`` (review M2)."""
MAX_EMIT_BYTES = 2 * MAX_RECORD_BYTES
OPS_PER_SECOND = 5000
"""A run that sends more operations in one second than this is stopped."""
PAGE_BYTES = MAX_LINE_BYTES // 2
"""A batch page stays well under the line limit; an item is at most 64 KiB (the intake's
``max_payload_bytes``), so a page always holds at least one."""
LookupHandler = Callable[[Lookup, JsonObject], Awaitable[JsonValue]]


class RecordSink(Protocol):
    def accept(self, kind: RecordKind, record: JsonObject, item: str | None) -> bool:
        """Validate and keep one record; ``False`` if it was rejected (and counted)."""
        ...

    def skip(self, item: str, reason: str | None, fields: list[str]) -> None: ...

    @property
    def full(self) -> bool:
        """The run emitted as many records as it may."""
        ...


class RecordPort(Protocol):
    """The Silver runtime's side of one run of a Silver notebook (NB-036, ND10)."""

    @property
    def declared(self) -> JsonObject:
        """``metadata.knots`` as the kernel's ``Declared`` reads it: kind, inputs, outputs."""
        ...

    def items(self, dataset: str, source: str | None) -> list[JsonObject] | None:
        """The sealed items of a declared ``bronze.<source>`` input, ``None`` otherwise."""
        ...

    @property
    def item_count(self) -> int:
        """How many sealed items the run reads: its ``skip`` budget follows it."""
        ...

    def accept_record(self, dataset: str, record: JsonObject, item: str | None) -> bool:
        """Validate and keep one record of a declared output; ``False`` if refused."""
        ...

    @property
    def full(self) -> bool:
        """The run emitted as many records as it may."""
        ...


READS_PER_RUN = 32
"""``read`` calls of one Silver run (the kernel's ``TICK_BUDGETS``)."""
SKIPS_PER_ITEM = 4
"""``skip`` calls of one Silver run per sealed item it reads."""


def _page(items: list[JsonObject], offset: int) -> tuple[list[JsonValue], int | None]:
    """Items from ``offset``: at most ``ITEMS_PAGE`` and half a line, at least one."""
    page: list[JsonValue] = []
    size = 0
    for entry in items[offset : offset + ITEMS_PAGE]:
        size += len(json.dumps(entry, separators=(",", ":"), ensure_ascii=False).encode())
        if page and size > PAGE_BYTES:
            break
        page.append(entry)
    following = offset + len(page)
    return page, following if following < len(items) else None


def _call_budget(size: int, records: RecordPort | None) -> dict[str, int]:
    """Calls a run may make per operation; ``emit`` is bounded by the sink.

    A Silver run may reject an item once per dataset it feeds, so its ``skip`` budget
    grows with the sealed items it reads.
    """
    budget = {
        Op.BATCH.value: size // BATCH_PAGE_ITEMS + size + 20,
        Op.SKIP.value: size + 20,
        Op.LOOKUP.value: 10 * size + 100,
        Op.READ.value: READS_PER_RUN,
    }
    if records is not None:
        budget[Op.SKIP.value] += SKIPS_PER_ITEM * records.item_count
    return budget


class ChannelError(Exception):
    """The peer broke the protocol."""


@dataclass
class ChannelState:
    sandbox: str | None = None
    """``ready``, or the failed step reported by the launcher."""
    landlock_abi: int | None = None
    report: JsonObject | None = None
    error: str | None = None
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    done: asyncio.Event = field(default_factory=asyncio.Event)
    closed: asyncio.Event = field(default_factory=asyncio.Event)


class Channel:
    """A Unix socket server in the run's private directory, for exactly one client."""

    def __init__(
        self,
        workdir: Path,
        mode: Mode,
        *,
        batch: list[JsonObject] | None = None,
        parameters: JsonObject | None = None,
        sink: RecordSink | None = None,
        lookups: LookupHandler | None = None,
        records: RecordPort | None = None,
    ) -> None:
        self.path = workdir / "knots.sock"
        self.mode = mode
        self.token = secrets.token_urlsafe(32)
        self.state = ChannelState()
        self._batch = batch or []
        self._parameters = parameters or {}
        self._sink = sink
        self._lookups = lookups
        self._records = records
        self._handles: dict[int, list[JsonObject]] = {}
        self._server: asyncio.Server | None = None
        self._connected = False
        self._greeted = False
        self._task: asyncio.Task[None] | None = None
        self._budget = _call_budget(len(self._batch), records)
        self._window: tuple[float, int] = (0.0, 0)

    async def __aenter__(self) -> "Channel":
        self._server = await asyncio.start_unix_server(
            self._client, path=str(self.path), limit=MAX_EMIT_BYTES + 1
        )
        self.path.chmod(0o600)
        return self

    async def __aexit__(self, *_: object) -> None:
        if self._server is not None:
            self._server.close()
            with contextlib.suppress(Exception):
                await self._server.wait_closed()
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
        with contextlib.suppress(FileNotFoundError):
            self.path.unlink()

    async def wait_ready(self, seconds: float) -> bool:
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(seconds):
                await self.state.ready.wait()
        return self.state.sandbox == "ready"

    async def wait_closed(self, seconds: float) -> None:
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(seconds):
                await self.state.closed.wait()

    async def wait_done(self, seconds: float) -> None:
        with contextlib.suppress(TimeoutError):
            async with asyncio.timeout(seconds):
                await self.state.done.wait()

    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._connected:
            writer.close()
            self.state.error = "second_connection"
            return
        self._connected = True
        self._task = asyncio.current_task()
        try:
            while True:
                try:
                    line = await reader.readuntil(b"\n")
                except asyncio.IncompleteReadError:
                    break
                except asyncio.LimitOverrunError:
                    raise ChannelError("message_too_long") from None
                if len(line) > MAX_EMIT_BYTES:
                    raise ChannelError("message_too_long")
                self._rate()
                answer = await self._handle(line)
                if answer is not None:
                    writer.write(json.dumps(answer, separators=(",", ":")).encode() + b"\n")
                    await writer.drain()
        except ChannelError as error:
            self.state.error = str(error)
            with contextlib.suppress(Exception):
                writer.write(b'{"ok":false,"error":"protocol"}\n')
                await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            self.state.ready.set()
            self.state.done.set()
            self.state.closed.set()
            writer.close()

    def _object(self, line: bytes) -> JsonObject:
        try:
            message: JsonValue = json.loads(line)
        except (ValueError, RecursionError):
            raise ChannelError("not_json") from None
        if not isinstance(message, dict):
            raise ChannelError("not_an_object")
        return message

    def _rate(self) -> None:
        now = asyncio.get_running_loop().time()
        start, count = self._window
        if now - start >= 1.0:
            self._window = (now, 1)
            return
        if count + 1 > OPS_PER_SECOND:
            raise ChannelError("rate_limited")
        self._window = (start, count + 1)

    def _spend(self, op: str) -> bool:
        left = self._budget.get(op)
        if left is None:
            return True
        if left <= 0:
            return False
        self._budget[op] = left - 1
        return True

    async def _handle(self, line: bytes) -> JsonObject | None:
        message = self._object(line)
        op = message.get("op")
        if op not in (Op.EMIT.value, Op.EMIT_RECORD.value) and len(line) > MAX_OP_BYTES:
            raise ChannelError("message_too_long")
        if self.state.sandbox is None:
            if op != Op.SANDBOX.value:
                raise ChannelError("sandbox_status_missing")
            status = message.get("status")
            abi = message.get("landlockAbi")
            step = message.get("step")
            self.state.sandbox = "ready" if status == "ready" else f"failed:{step}"[:80]
            self.state.landlock_abi = abi if isinstance(abi, int) else None
            self.state.ready.set()
            if self.state.sandbox != "ready":
                raise ChannelError("sandbox_failed")
            return None
        if self.state.sandbox != "ready":
            raise ChannelError("sandbox_failed")
        if self.mode is Mode.TEST:
            if op != Op.REPORT.value or not isinstance(message.get("report"), dict):
                raise ChannelError("unexpected_operation")
            if self.state.report is not None:
                self.state.report = None
                raise ChannelError("second_report")
            report = message["report"]
            self.state.report = report if isinstance(report, dict) else None
            self.state.done.set()
            return None
        if not self._greeted:
            if op != Op.HELLO.value or message.get("token") != self.token:
                raise ChannelError("bad_hello")
            self._greeted = True
            hello: JsonObject = {
                "ok": True,
                "parameters": self._parameters,
                "batchSize": len(self._batch),
            }
            if self._records is not None:
                hello.update(self._records.declared)
            return hello
        if isinstance(op, str) and not self._spend(op):
            return {"ok": False, "error": "budget exhausted"}
        if op == Op.BATCH.value:
            offset = message.get("offset")
            if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
                raise ChannelError("bad_offset")
            items: list[JsonValue] = []
            size = 0
            for entry in self._batch[offset : offset + BATCH_PAGE_ITEMS]:
                size += len(json.dumps(entry, separators=(",", ":")).encode())
                if items and size > PAGE_BYTES:
                    break
                items.append(entry)
            following = offset + len(items)
            return {
                "ok": True,
                "items": items,
                "next": following if following < len(self._batch) else None,
            }
        if op == Op.EMIT.value:
            return self._emit(message)
        if op == Op.SKIP.value:
            item, reason, fields = message.get("item"), message.get("reason"), message.get("fields")
            if not isinstance(item, str) or not (reason is None or isinstance(reason, str)):
                raise ChannelError("bad_skip")
            names = [f for f in fields if isinstance(f, str)] if isinstance(fields, list) else []
            if self._sink is not None:
                self._sink.skip(item, reason, names[:50])
            return {"ok": True}
        if op == Op.LOOKUP.value:
            return await self._lookup(message)
        if self._records is not None and op in (
            Op.READ.value,
            Op.PAGE.value,
            Op.EMIT_RECORD.value,
        ):
            return self._record_call(self._records, op, message)
        raise ChannelError("unexpected_operation")

    def _record_call(self, port: RecordPort, op: str, message: JsonObject) -> JsonObject:
        """A Silver notebook's ``read``, ``page`` or ``emit_record`` (NB-036)."""
        if op == Op.READ.value:
            dataset, source = message.get("dataset"), message.get("source")
            if not isinstance(dataset, str) or not (source is None or isinstance(source, str)):
                raise ChannelError("bad_read")
            items = port.items(dataset, source)
            if items is None:
                return {"ok": False, "error": "input_undeclared"}
            handle = len(self._handles) + 1
            self._handles[handle] = items
            page, following = _page(items, 0)
            return {
                "ok": True,
                "handle": handle,
                "count": len(items),
                "items": page,
                "next": following,
            }
        if op == Op.PAGE.value:
            wanted, offset = message.get("handle"), message.get("offset")
            found = self._handles.get(wanted) if isinstance(wanted, int) else None
            if found is None or not isinstance(offset, int) or not 0 < offset < len(found):
                raise ChannelError("bad_page")
            page, following = _page(found, offset)
            return {"ok": True, "items": page, "next": following}
        dataset, record, item = message.get("dataset"), message.get("record"), message.get("item")
        if not isinstance(dataset, str) or not isinstance(record, dict):
            raise ChannelError("bad_emit")
        if not (item is None or isinstance(item, str)):
            raise ChannelError("bad_emit")
        if port.full:
            return {"ok": False, "error": "too many records"}
        return {"ok": True, "accepted": port.accept_record(dataset, record, item)}

    def _emit(self, message: JsonObject) -> JsonObject:
        kind_raw, record, item = message.get("kind"), message.get("record"), message.get("item")
        try:
            kind = RecordKind(str(kind_raw))
        except ValueError:
            raise ChannelError("bad_record_kind") from None
        if not isinstance(record, dict) or not (item is None or isinstance(item, str)):
            raise ChannelError("bad_emit")
        if self._sink is None:
            raise ChannelError("unexpected_operation")
        if self._sink.full:
            return {"ok": False, "error": "too many records"}
        return {"ok": True, "accepted": self._sink.accept(kind, record, item)}

    async def _lookup(self, message: JsonObject) -> JsonObject:
        try:
            what = Lookup(str(message.get("what")))
        except ValueError:
            raise ChannelError("bad_lookup") from None
        args = message.get("args")
        if not isinstance(args, dict):
            raise ChannelError("bad_lookup")
        if self._lookups is None:
            return {"ok": False, "error": "no lookups in this stage"}
        return {"ok": True, "result": await self._lookups(what, args)}
