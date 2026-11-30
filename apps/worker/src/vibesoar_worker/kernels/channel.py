"""The host's end of a long-lived kernel's channel (``knots.protocol``, ``knots.kernel``).

One connection per kernel process, kept open across ticks. The kernel asks and the host
answers, strictly in turn:

1. the launcher's ``sandbox`` status (``ready``, else the kernel never runs);
2. ``hello`` with the run token, answered with the parameters and the declaration;
3. ``next`` with ``done: null``: the kernel waits for its first tick.

A tick is the host's answer to a waiting ``next``. Until the kernel's next ``next`` (the
tick's ``done``), every message belongs to that tick and is checked here again, whatever
the SDK checked: the operation must be one of the kernel's kind, a fetched name declared,
a dataset declared, the tick's budget (``TICK_BUDGETS``) not spent, the message within its
size (``MESSAGE_LIMITS``), an answer given once and citing only items this tick fetched.
A refusal with a guardrail code (``knots.protocol.REFUSAL_CODES``) fails the tick, even
if the notebook catches the exception. Anything that is not the protocol (an unknown
operation, a broken message, a message too long) is a :class:`ProtocolError`: the host
kills the kernel.

**A missed tick.** When the tick's timeout passes, the caller gets ``tick_timeout`` at
once. The kernel may still be running that tick: a drain answers each of its further
calls with ``no_tick`` until it sends ``next``, and the next tick waits for that drain
within its own timeout. Two missed ticks in a row restart the kernel (the host's rule).

Nothing received here is logged; errors carry codes only.
"""

import asyncio
import contextlib
import json
from dataclasses import dataclass, field
from typing import Final

from knots.protocol import (
    ITEM_FIELDS,
    ITEMS_PAGE,
    MAX_ANSWER_BYTES,
    MAX_EMIT_BATCH,
    MAX_FETCH_PARAMS,
    MAX_GOLD_KEYS,
    MAX_LINE_BYTES,
    MAX_OP_BYTES,
    MAX_PARAM_CHARS,
    MAX_REFS,
    MESSAGE_LIMITS,
    REFUSAL_CODES,
    Kind,
    Op,
    TickBudget,
    TickOperation,
)
from pydantic import JsonValue

from vibesoar_worker.kernels.spec import KernelSpec
from vibesoar_worker.kernels.tick import (
    PARAM_NAME,
    JsonObject,
    PortRefusedError,
    TickAnswer,
    TickError,
    TickPort,
    TickRequest,
    error_of,
)

READ_LIMIT: Final = MAX_ANSWER_BYTES + MAX_OP_BYTES
"""The stream's line limit: the longest message (an ``answer``) and some room."""
PAGE_BYTES: Final = MAX_LINE_BYTES // 2
NO_TICK: Final = "no_tick"
REFUSED_TICK: Final = "NotebookRefused"
KERNEL_OPS: Final[dict[Op, frozenset[Kind]]] = {
    Op.FETCH: frozenset({Kind.BRONZE_INTAKE, Kind.BRONZE_REQUESTS}),
    Op.PAGE: frozenset({Kind.BRONZE_INTAKE, Kind.BRONZE_REQUESTS, Kind.GOLD}),
    Op.ADVANCE: frozenset({Kind.BRONZE_INTAKE}),
    Op.ANSWER: frozenset({Kind.BRONZE_REQUESTS}),
    Op.READ: frozenset({Kind.GOLD}),
    Op.EMIT_RECORD: frozenset({Kind.GOLD}),
    Op.EMIT_RECORDS: frozenset({Kind.GOLD}),
    Op.GOLD_RECORDS: frozenset({Kind.GOLD}),
}
"""The notebook calls of each kernel kind; ``next`` is every kind's."""


class ProtocolError(Exception):
    """The kernel broke the protocol: the host kills it. ``code`` names the rule."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass
class TickState:
    """One tick on the host's side: the authority over what the kernel did."""

    number: int
    request: TickRequest
    port: TickPort
    budget: TickBudget = field(default_factory=TickBudget)
    fetched: list[str] = field(default_factory=list)
    fetched_set: set[str] = field(default_factory=set)
    handles: dict[int, list[JsonObject]] = field(default_factory=dict)
    answer: TickAnswer | None = None
    advanced: str | None = None
    refused: str | None = None
    """The first guardrail code the tick was refused with: it fails the tick."""


@dataclass(frozen=True)
class Done:
    """A tick's ``done`` from the kernel, with the host's own verdict."""

    error: TickError | None
    state: TickState


def _encode(message: JsonObject) -> bytes:
    return json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"


def _int(value: JsonValue) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _params(raw: JsonValue) -> JsonObject:
    """A fetch's params as the SDK sends them; anything else is a broken protocol."""
    if not isinstance(raw, dict) or len(raw) > MAX_FETCH_PARAMS:
        raise ProtocolError("bad_params")
    for name, value in raw.items():
        if not PARAM_NAME.fullmatch(name):
            raise ProtocolError("bad_params")
        if isinstance(value, str):
            if len(value) > MAX_PARAM_CHARS:
                raise ProtocolError("bad_params")
        elif not isinstance(value, int):
            raise ProtocolError("bad_params")
    return raw


def _page(items: list[JsonObject], offset: int) -> tuple[list[JsonValue], int | None]:
    """Items from ``offset``: at most ``ITEMS_PAGE`` and half a line, at least one."""
    page: list[JsonValue] = []
    size = 0
    for item in items[offset : offset + ITEMS_PAGE]:
        size += len(json.dumps(item, separators=(",", ":"), ensure_ascii=False).encode())
        if page and size > PAGE_BYTES:
            break
        page.append(item)
    following = offset + len(page)
    return page, following if following < len(items) else None


def _items(items: list[JsonObject]) -> list[JsonObject]:
    """The port's sealed items must be in their wire form; a port that answers otherwise
    is refused (``invalid_response``), never passed on half checked."""
    for item in items:
        if set(item) != set(ITEM_FIELDS) or not isinstance(item.get("id"), str):
            raise PortRefusedError("invalid_response")
    return items


class KernelConnection:
    """The open channel of one kernel process (after the handshake)."""

    waiting: bool
    """The kernel waits for the answer to its ``next``."""
    _owed: bool
    """The kernel waits for the answer to another call (a cut-off tick's)."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        spec: KernelSpec,
    ) -> None:
        self._reader = reader
        self._writer = writer
        self.spec = spec
        self.kind = spec.meta.kind
        self.declared = spec.meta.declared()
        self.waiting = False
        self._owed = False
        self._drain: asyncio.Task[None] | None = None
        self.broken: str | None = None
        self.landlock_abi: int | None = None

    async def _read(self) -> tuple[Op, JsonObject, int]:
        try:
            line = await self._reader.readuntil(b"\n")
        except asyncio.IncompleteReadError:
            raise ProtocolError("closed") from None
        except asyncio.LimitOverrunError:
            raise ProtocolError("message_too_long") from None
        try:
            message: JsonValue = json.loads(line)
        except (ValueError, RecursionError):
            raise ProtocolError("not_json") from None
        if not isinstance(message, dict):
            raise ProtocolError("not_an_object")
        try:
            op = Op(str(message.get("op")))
        except ValueError:
            raise ProtocolError("unexpected_operation") from None
        size = len(line) - 1
        if size > MESSAGE_LIMITS.get(op, MAX_OP_BYTES):
            raise ProtocolError("message_too_long")
        return op, message, size

    async def _write(self, message: JsonObject) -> None:
        self._writer.write(_encode(message))
        await self._writer.drain()

    async def handshake(self, token: str) -> None:
        """Sandbox status, ``hello``, then the first ``next``; ``ProtocolError`` with the
        failed step otherwise (``sandbox:<step>``, ``notebook_invalid``, ...)."""
        try:
            line = await self._reader.readuntil(b"\n")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            raise ProtocolError("sandbox_status_missing") from None
        try:
            status: JsonValue = json.loads(line)
        except ValueError:
            raise ProtocolError("sandbox_status_missing") from None
        if not isinstance(status, dict) or status.get("op") != Op.SANDBOX.value:
            raise ProtocolError("sandbox_status_missing")
        if status.get("status") != "ready":
            step = status.get("step")
            raise ProtocolError(f"sandbox:{step}"[:60] if isinstance(step, str) else "sandbox")
        self.landlock_abi = _int(status.get("landlockAbi"))
        op, hello, _ = await self._read()
        if op is not Op.HELLO or hello.get("token") != token:
            raise ProtocolError("bad_hello")
        await self._write(self.spec.hello())
        op, first, _ = await self._read()
        if op is not Op.NEXT:
            raise ProtocolError("unexpected_operation")
        done = first.get("done")
        if done is not None:
            if isinstance(done, dict) and isinstance(done.get("error"), dict):
                error = error_of(done.get("error"))
                if error is not None and error.code == "notebook_invalid":
                    raise ProtocolError("notebook_invalid")
            raise ProtocolError("bad_done")
        self.waiting = True

    async def settled(self) -> None:
        """Wait until a cut-off tick has drained (the kernel waits at ``next`` again)."""
        drain = self._drain
        if drain is not None:
            await asyncio.shield(drain)
            self._drain = None
        if self.broken is not None:
            raise ProtocolError(self.broken)
        if not self.waiting:
            raise ProtocolError("not_waiting")

    def cut_off(self) -> None:
        """The tick in progress missed its timeout: drain it in the background."""
        if self._drain is None and not self.waiting and self.broken is None:
            self._drain = asyncio.create_task(self._drain_tick(), name="kernel-drain")

    async def _drain_tick(self) -> None:
        try:
            if self._owed:
                await self._write({"ok": False, "error": NO_TICK})
                self._owed = False
            while True:
                op, message, _ = await self._read()
                if op is Op.NEXT:
                    done = message.get("done")
                    if not isinstance(done, dict):
                        raise ProtocolError("bad_done")
                    error_of(done.get("error"))
                    self.waiting = True
                    return
                if op not in KERNEL_OPS:
                    raise ProtocolError("unexpected_operation")
                await self._write({"ok": False, "error": NO_TICK})
        except (ProtocolError, ValueError, OSError) as error:
            self.broken = error.code if isinstance(error, ProtocolError) else "drain_failed"

    async def tick(self, number: int, request: TickRequest, port: TickPort) -> Done:
        """Send tick ``number`` and serve its calls until its ``done``. The caller bounds
        it with its timeout and calls :meth:`cut_off` when it passes."""
        await self.settled()
        state = TickState(number=number, request=request, port=port)
        self.waiting = False
        await self._write({"ok": True, "tick": request.wire(number)})
        while True:
            op, message, size = await self._read()
            if op is Op.NEXT:
                return self._done(message, state)
            self._owed = True
            answer = await self._call(op, message, size, state)
            await self._write(answer)
            self._owed = False

    def _done(self, message: JsonObject, state: TickState) -> Done:
        done = message.get("done")
        if not isinstance(done, dict) or set(done) != {"tick", "error"}:
            raise ProtocolError("bad_done")
        if _int(done.get("tick")) != state.number:
            raise ProtocolError("bad_done")
        try:
            error = error_of(done.get("error"))
        except ValueError:
            raise ProtocolError("bad_done") from None
        self.waiting = True
        if error is None and state.refused is not None:
            error = TickError(type=REFUSED_TICK, cell=None, line=None, code=state.refused)
        return Done(error=error, state=state)

    async def stop(self) -> bool:
        """Tell a waiting kernel to stop; ``False`` if it is not waiting."""
        if not self.waiting or self.broken is not None:
            return False
        with contextlib.suppress(OSError):
            await self._write({"ok": True, "stop": True})
            return True
        return False

    def close(self) -> None:
        if self._drain is not None:
            self._drain.cancel()
        with contextlib.suppress(Exception):
            self._writer.close()

    async def _call(self, op: Op, message: JsonObject, size: int, state: TickState) -> JsonObject:
        kinds = KERNEL_OPS.get(op)
        if kinds is None:
            raise ProtocolError("unexpected_operation")
        if self.kind not in kinds:
            return self._refuse(state, "not_in_this_kind")
        if not state.budget.spend(op):
            return self._refuse(state, "budget_exhausted")
        try:
            if op is Op.FETCH:
                return await self._fetch(message, state)
            if op is Op.PAGE:
                return self._next_page(message, state)
            if op is Op.ADVANCE:
                return await self._advance(message, state)
            if op is Op.ANSWER:
                return self._answer(message, state, size)
            if op is Op.READ:
                return await self._read_dataset(message, state)
            if op is Op.EMIT_RECORDS:
                return await self._emit_many(message, state)
            if op is Op.GOLD_RECORDS:
                return await self._gold_records(message, state)
            return await self._emit(message, state)
        except PortRefusedError as refusal:
            return self._refuse(state, refusal.code)

    def _refuse(self, state: TickState, code: str) -> JsonObject:
        if code in REFUSAL_CODES and state.refused is None:
            state.refused = code
        return {"ok": False, "error": code}

    def _handle(self, state: TickState, items: list[JsonObject]) -> JsonObject:
        handle = len(state.handles) + 1
        state.handles[handle] = items
        page, following = _page(items, 0)
        return {"ok": True, "handle": handle, "count": len(items), "items": page, "next": following}

    async def _fetch(self, message: JsonObject, state: TickState) -> JsonObject:
        name = message.get("name")
        params = _params(message.get("params"))
        if not isinstance(name, str) or name not in self.declared.requests:
            raise PortRefusedError("request_undeclared")
        fetched = await state.port.fetch(name, params)
        items = _items(fetched.items)
        for item in items:
            item_id = str(item["id"])
            if item_id not in state.fetched_set:
                state.fetched_set.add(item_id)
                state.fetched.append(item_id)
        answer = self._handle(state, items)
        answer["truncated"] = fetched.truncated
        return answer

    def _next_page(self, message: JsonObject, state: TickState) -> JsonObject:
        handle, offset = _int(message.get("handle")), _int(message.get("offset"))
        items = state.handles.get(handle) if handle is not None else None
        if items is None or offset is None or not 0 < offset < len(items):
            raise ProtocolError("bad_page")
        page, following = _page(items, offset)
        return {"ok": True, "items": page, "next": following}

    async def _advance(self, message: JsonObject, state: TickState) -> JsonObject:
        to = message.get("to")
        if state.request.operation is not TickOperation.EVENTS:
            raise PortRefusedError("not_in_this_kind")
        if not isinstance(to, str) or not 1 <= len(to) <= 64:
            raise ProtocolError("bad_advance")
        await state.port.advance(to)
        state.advanced = to
        return {"ok": True}

    def _answer(self, message: JsonObject, state: TickState, size: int) -> JsonObject:
        if state.request.operation is not TickOperation.QUERY:
            raise PortRefusedError("not_in_this_kind")
        if state.answer is not None:
            raise PortRefusedError("answer_repeated")
        records, refs, truncated = (
            message.get("records"),
            message.get("refs"),
            message.get("truncated"),
        )
        if not isinstance(records, list) or not isinstance(refs, list):
            raise ProtocolError("bad_answer")
        if not all(isinstance(r, dict) for r in records) or not all(
            isinstance(r, str) for r in refs
        ):
            raise ProtocolError("bad_answer")
        if size > MAX_ANSWER_BYTES:
            raise PortRefusedError("answer_too_large")
        cited = list(dict.fromkeys(str(r) for r in refs))
        if len(cited) > MAX_REFS:
            raise PortRefusedError("too_many_refs")
        if any(ref not in state.fetched_set for ref in cited):
            raise PortRefusedError("answer_ref_unknown")
        state.answer = TickAnswer(
            records=[r for r in records if isinstance(r, dict)],
            refs=tuple(cited),
            truncated=truncated is True,
        )
        return {"ok": True}

    async def _read_dataset(self, message: JsonObject, state: TickState) -> JsonObject:
        dataset, source = message.get("dataset"), message.get("source")
        if not isinstance(dataset, str) or not (source is None or isinstance(source, str)):
            raise ProtocolError("bad_read")
        if not self.declared.reads(dataset, source):
            raise PortRefusedError("input_undeclared")
        records = await state.port.read(dataset, source)
        return self._handle(state, records)

    async def _emit(self, message: JsonObject, state: TickState) -> JsonObject:
        dataset, record, item = message.get("dataset"), message.get("record"), message.get("item")
        if not isinstance(dataset, str) or not isinstance(record, dict):
            raise ProtocolError("bad_emit")
        if not (item is None or isinstance(item, str)):
            raise ProtocolError("bad_emit")
        if dataset not in self.declared.outputs:
            raise PortRefusedError("output_undeclared")
        accepted = await state.port.emit_record(dataset, record, item)
        return {"ok": True, "accepted": accepted is True}

    async def _emit_many(self, message: JsonObject, state: TickState) -> JsonObject:
        """A batch of ``emit_record`` (NB-035): each record checked and spent as one, one
        ``accepted`` flag per record, in order."""
        records = message.get("records")
        if not isinstance(records, list) or not 1 <= len(records) <= MAX_EMIT_BATCH:
            raise ProtocolError("bad_emit")
        accepted: list[JsonValue] = []
        for entry in records:
            if not isinstance(entry, dict):
                raise ProtocolError("bad_emit")
            if not state.budget.spend(Op.EMIT_RECORD):
                return self._refuse(state, "budget_exhausted")
            answer = await self._emit({**entry, "op": Op.EMIT_RECORD.value}, state)
            accepted.append(answer.get("accepted") is True)
        return {"ok": True, "accepted": accepted}

    async def _gold_records(self, message: JsonObject, state: TickState) -> JsonObject:
        """The capability's own stored Gold records of a declared output, by key."""
        dataset, keys = message.get("dataset"), message.get("keys")
        if not isinstance(dataset, str) or not isinstance(keys, list):
            raise ProtocolError("bad_gold_records")
        if len(keys) > MAX_GOLD_KEYS or not all(isinstance(k, dict) for k in keys):
            raise ProtocolError("bad_gold_records")
        if dataset not in self.declared.outputs:
            raise PortRefusedError("output_undeclared")
        found = await state.port.gold_records(dataset, [k for k in keys if isinstance(k, dict)])
        records: list[JsonValue] = list(found)
        return {"ok": True, "records": records}
