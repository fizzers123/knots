"""Where the SDK functions go: the worker's channel in a sandboxed run or kernel, or the
in-memory backends of ``knots.testing``. Standard library only.

The notebook calls of ADR 0021 (``fetch``, ``advance``, ``answer``, ``read``,
``emit_record``) are checked by :class:`NotebookCalls` on this side first, the same way
for a live kernel and for a test: the declared names, the tick's budget, the size limits,
one answer per query citing only items of this tick. The host checks all of it again; a
refusal raises :class:`NotebookRefused` with a code, never a value.
"""

import json
import os
import re
import socket
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Final, Protocol

from knots._json import Json, JsonObject
from knots.items import FrozenList, FrozenMap, Query, SealedItem, Tick, as_items, freeze, thaw
from knots.protocol import (
    CHANNEL_FD_ENV,
    HOST_FEATURES,
    ITEMS_PAGE,
    MAX_ANSWER_BYTES,
    MAX_EMIT_BATCH,
    MAX_FETCH_PARAMS,
    MAX_GOLD_KEYS,
    MAX_LINE_BYTES,
    MAX_PARAM_CHARS,
    MAX_RECORD_BYTES,
    MAX_REFS,
    MESSAGE_LIMITS,
    RUN_TOKEN_ENV,
    Kind,
    Lookup,
    Op,
    RecordKind,
    Refusal,
    TickBudget,
    TickOperation,
)

if TYPE_CHECKING:
    from knots.connector import ActionContext

__all__ = [
    "Backend",
    "ChannelBackend",
    "Declared",
    "Fetched",
    "FlowError",
    "Json",
    "JsonObject",
    "NotebookCalls",
    "NotebookRefused",
    "as_json",
    "as_object",
    "current",
    "install",
]

CODE: Final = re.compile(r"^[a-z][a-z0-9_]{0,59}$")
PARAM_NAME: Final = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
type ParamValue = str | int | bool | None
OVERSIZE: Final = "oversize"
"""The reason of an item whose record is larger than ``MAX_RECORD_BYTES`` (NB-036)."""


class FlowError(RuntimeError):
    """The worker refused a call (unknown operation, limit reached, broken record size)."""


class NotebookRefused(BaseException):
    """KNOTS refused a notebook call: ``code`` names the rule (``request_undeclared``,
    ``cursor_ahead``, ``budget_exhausted``, ...), never a value. A ``BaseException``, so a
    notebook's ``except Exception`` does not hide it: the tick fails with the code."""

    def __init__(self, code: str) -> None:
        found = code if isinstance(code, str) and CODE.fullmatch(code) else "refused"
        super().__init__(found)
        self.code: Final = found


def as_json(value: object, what: str) -> Json:
    """``value`` as plain JSON (a copy), or ``FlowError``: records are data, never objects.
    Frozen values (``knots.items``) are accepted and copied."""

    def plain(obj: object) -> object:
        if isinstance(obj, FrozenMap | FrozenList):
            return thaw(obj)
        msg = "not JSON"
        raise TypeError(msg)

    try:
        parsed: Json = json.loads(json.dumps(value, allow_nan=False, default=plain))
    except (TypeError, ValueError, RecursionError):
        msg = f"{what} is not plain JSON"
        raise FlowError(msg) from None
    return parsed


def as_object(value: Mapping[str, object], what: str) -> JsonObject:
    parsed = as_json(dict(value), what)
    if not isinstance(parsed, dict):
        msg = f"{what} is not a JSON object"
        raise FlowError(msg)
    return parsed


def _size(message: object) -> int:
    return len(json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode())


@dataclass(frozen=True)
class Declared:
    """What ``metadata.knots`` declares, as the host tells the kernel in ``hello`` (names
    only): the kind, the request names, the inputs (dataset and optional source) and the
    outputs. ``kind`` is ``None`` for a flow of ADR 0011 (no notebook calls)."""

    kind: Kind | None = None
    requests: frozenset[str] = frozenset()
    inputs: frozenset[tuple[str, str | None]] = frozenset()
    outputs: frozenset[str] = frozenset()
    features: frozenset[str] = frozenset()
    """The calls the host announced beyond the base protocol (``HOST_FEATURES``)."""

    @classmethod
    def from_json(cls, raw: Json) -> "Declared":
        if not isinstance(raw, dict):
            return cls()
        kind_raw = raw.get("kind")
        try:
            kind = Kind(str(kind_raw)) if kind_raw is not None else None
        except ValueError:
            kind = None
        requests, inputs, outputs = raw.get("requests"), raw.get("inputs"), raw.get("outputs")
        features = raw.get("features")
        found_inputs: set[tuple[str, str | None]] = set()
        for entry in inputs if isinstance(inputs, list) else []:
            if isinstance(entry, dict) and isinstance(entry.get("dataset"), str):
                source = entry.get("source")
                found_inputs.add(
                    (str(entry["dataset"]), source if isinstance(source, str) else None)
                )
        return cls(
            kind=kind,
            requests=frozenset(r for r in requests if isinstance(r, str))
            if isinstance(requests, list)
            else frozenset(),
            inputs=frozenset(found_inputs),
            outputs=frozenset(o for o in outputs if isinstance(o, str))
            if isinstance(outputs, list)
            else frozenset(),
            features=frozenset(f for f in features if f in HOST_FEATURES)
            if isinstance(features, list)
            else frozenset(),
        )

    def to_json(self) -> JsonObject:
        inputs: list[Json] = [
            {"dataset": d, "source": s}
            for d, s in sorted(self.inputs, key=lambda i: (i[0], i[1] or ""))
        ]
        found: JsonObject = {
            "kind": self.kind.value if self.kind is not None else None,
            "requests": list(sorted(self.requests)),
            "inputs": inputs,
            "outputs": list(sorted(self.outputs)),
        }
        if self.features:
            found["features"] = list(sorted(self.features))
        return found

    def reads(self, dataset: str, source: str | None) -> bool:
        if source is not None:
            return (dataset, source) in self.inputs
        return any(d == dataset for d, _ in self.inputs)


@dataclass(frozen=True)
class Fetched:
    """The sealed items of one ``knots.fetch``, every page the broker followed, and
    whether the product said it cut the answer (``response.truncated``). A ``Sequence``
    (registered) of :class:`SealedItem`: ``len``, iteration and indexes."""

    items: tuple[SealedItem, ...] = ()
    truncated: bool = False

    def __getitem__(self, index: int) -> SealedItem:
        return self.items[index]

    def __len__(self) -> int:
        return len(self.items)

    def __iter__(self) -> Iterator[SealedItem]:
        return iter(self.items)

    def __repr__(self) -> str:
        return f"Fetched(items={len(self.items)}, truncated={self.truncated})"


Sequence.register(Fetched)


@dataclass
class TickState:
    """One tick on this side: its budget, the ids it fetched, its answer and cursor."""

    tick: Tick
    budget: TickBudget = field(default_factory=TickBudget)
    fetched: set[str] = field(default_factory=set)
    answered: bool = False
    advanced: str | None = None


class NotebookCalls:
    """The notebook calls with the checks both sides make. A subclass carries them (the
    channel, or a test replay) by implementing the ``_send_*`` hooks.

    ``_accepted`` holds, per record emitted since the last :meth:`flush`, whether the host
    accepted it."""

    def __init__(self, declared: Declared | None = None) -> None:
        self.declared = declared or Declared()
        self.state: TickState | None = None
        self._pending: list[JsonObject] = []
        self._pending_bytes = 0
        self._accepted: list[bool] = []

    @property
    def batching(self) -> bool:
        """A Gold tick sends its records in ``emit_records`` messages (the host announced
        them, NB-035)."""
        return self.declared.kind is Kind.GOLD and Op.EMIT_RECORDS.value in self.declared.features

    def parameters(self) -> JsonObject:
        return {}

    def batch(self) -> list[JsonObject]:
        raise NotebookRefused("not_in_this_kind")

    def emit(self, kind: RecordKind, record: JsonObject, item: str | None) -> None:
        raise NotebookRefused("not_in_this_kind")

    def skip(self, item: str, reason: str | None, fields: Sequence[str]) -> None:
        raise NotebookRefused("not_in_this_kind")

    def lookup(self, what: Lookup, args: JsonObject) -> Json:
        raise NotebookRefused("not_in_this_kind")

    def begin(self, tick: Tick) -> TickState:
        self.state = TickState(tick)
        self._pending, self._pending_bytes, self._accepted = [], 0, []
        return self.state

    def end(self) -> TickState | None:
        state, self.state = self.state, None
        return state

    def _tick_state(self) -> TickState:
        if self.state is None:
            raise NotebookRefused("no_tick")
        return self.state

    def _kind(self, *kinds: Kind) -> None:
        if self.declared.kind not in kinds:
            raise NotebookRefused("not_in_this_kind")

    def spend(self, op: Op) -> None:
        """One call of ``op`` from this tick's budget (nothing outside a tick)."""
        if self.state is not None and not self.state.budget.spend(op):
            raise NotebookRefused("budget_exhausted")

    @staticmethod
    def limit(op: Op, message: object) -> None:
        if _size(message) > MESSAGE_LIMITS.get(op, MAX_LINE_BYTES):
            raise NotebookRefused("message_too_long")

    def tick(self) -> Tick:
        return self._tick_state().tick

    def fetch(self, name: str, params: Mapping[str, ParamValue]) -> Fetched:
        self._kind(Kind.BRONZE_INTAKE, Kind.BRONZE_REQUESTS)
        state = self._tick_state()
        if not isinstance(name, str) or name not in self.declared.requests:
            raise NotebookRefused(Refusal.REQUEST_UNDECLARED.value)
        sent = _params(params)
        self.limit(Op.FETCH, {"op": Op.FETCH.value, "name": name, "params": sent})
        self.spend(Op.FETCH)
        fetched = self._send_fetch(name, sent)
        state.fetched.update(item.id for item in fetched)
        return fetched

    def advance(self, to: str) -> None:
        self._kind(Kind.BRONZE_INTAKE)
        state = self._tick_state()
        if state.tick.operation != TickOperation.EVENTS.value:
            raise NotebookRefused("not_in_this_kind")
        if not isinstance(to, str) or not 1 <= len(to) <= 64:
            msg = "the cursor is an ISO 8601 text of at most 64 characters"
            raise TypeError(msg)
        self.spend(Op.ADVANCE)
        self._send_advance(to)
        state.advanced = to

    def answer(
        self, records: Sequence[Mapping[str, object]], refs: Sequence[str], *, truncated: bool
    ) -> None:
        self._kind(Kind.BRONZE_REQUESTS)
        state = self._tick_state()
        if state.answered:
            raise NotebookRefused("answer_repeated")
        if isinstance(records, Mapping | str) or isinstance(refs, str):
            msg = "records is a list of objects and refs a list of item ids"
            raise TypeError(msg)
        cited = list(dict.fromkeys(refs))
        if len(cited) > MAX_REFS:
            raise NotebookRefused("too_many_refs")
        if any(ref not in state.fetched for ref in cited):
            raise NotebookRefused(Refusal.ANSWER_REF_UNKNOWN.value)
        found: list[Json] = [as_object(r, "an answer record") for r in records]
        message: JsonObject = {
            "op": Op.ANSWER.value,
            "records": found,
            "refs": [str(r) for r in cited],
            "truncated": bool(truncated),
        }
        if _size(message) > MAX_ANSWER_BYTES:
            raise NotebookRefused("answer_too_large")
        self.spend(Op.ANSWER)
        self._send_answer(found, cited, bool(truncated))
        state.answered = True

    def read(self, dataset: str, source: str | None) -> tuple[FrozenMap, ...]:
        self._kind(Kind.SILVER, Kind.GOLD)
        self._tick_or_run()
        if not isinstance(dataset, str) or not self.declared.reads(dataset, source):
            raise NotebookRefused(Refusal.INPUT_UNDECLARED.value)
        self.spend(Op.READ)
        return self._send_read(dataset, source)

    def emit_record(self, dataset: str, record: JsonObject, item: str | None) -> bool:
        self._kind(Kind.SILVER, Kind.GOLD)
        self._tick_or_run()
        if not isinstance(dataset, str) or dataset not in self.declared.outputs:
            raise NotebookRefused(Refusal.OUTPUT_UNDECLARED.value)
        size = _size(record)
        if size > MAX_RECORD_BYTES:
            return self._oversize(dataset, item, size)
        self.spend(Op.EMIT_RECORD)
        if not self.batching:
            accepted = self._send_emit_record(dataset, record, item)
            self._accepted.append(accepted)
            return accepted
        entry: JsonObject = {"dataset": dataset, "record": record, "item": item}
        size = _size(entry) + 1
        if self._pending and (
            len(self._pending) >= MAX_EMIT_BATCH
            or self._pending_bytes + size > MESSAGE_LIMITS[Op.EMIT_RECORDS] - 1024
        ):
            self.send_pending()
        self._pending.append(entry)
        self._pending_bytes += size
        return True

    def send_pending(self) -> None:
        """Send the records waiting for an ``emit_records`` message (the kernel does it at
        the end of every tick that ran through)."""
        if not self._pending:
            return
        pending, self._pending, self._pending_bytes = self._pending, [], 0
        self.spend(Op.EMIT_RECORDS)
        accepted = self._send_emit_records(pending)
        if len(accepted) != len(pending):
            raise FlowError("the host answered another number of records")
        self._accepted.extend(accepted)

    def flush(self) -> tuple[bool, ...]:
        """Send what waits; whether the host accepted each record emitted since the last
        flush, in order."""
        self._kind(Kind.SILVER, Kind.GOLD)
        self._tick_or_run()
        self.send_pending()
        accepted, self._accepted = tuple(self._accepted), []
        return accepted

    def gold_records(
        self, dataset: str, keys: Sequence[Mapping[str, object]]
    ) -> tuple[FrozenMap | None, ...]:
        """The capability's stored Gold records of the output ``dataset`` by key (the key
        fields with their JSON names), ``None`` where there is none."""
        self._kind(Kind.GOLD)
        self._tick_state()
        if not isinstance(dataset, str) or dataset not in self.declared.outputs:
            raise NotebookRefused(Refusal.OUTPUT_UNDECLARED.value)
        if Op.GOLD_RECORDS.value not in self.declared.features:
            raise NotebookRefused("not_in_this_kind")
        if isinstance(keys, Mapping | str) or len(keys) > MAX_GOLD_KEYS:
            msg = f"keys is a list of at most {MAX_GOLD_KEYS} key objects"
            raise TypeError(msg)
        sent: list[Json] = [as_object(k, "a key") for k in keys]
        if not sent:
            return ()
        message: JsonObject = {"op": Op.GOLD_RECORDS.value, "dataset": dataset, "keys": sent}
        self.limit(Op.GOLD_RECORDS, message)
        self.spend(Op.GOLD_RECORDS)
        found = self._send_gold_records(dataset, sent)
        if len(found) != len(sent):
            raise FlowError("the host answered another number of records")
        return found

    def action(self) -> "ActionContext":
        raise NotebookRefused("not_in_this_kind")

    def _oversize(self, dataset: str, item: str | None, size: int) -> bool:
        """A record over ``MAX_RECORD_BYTES`` is never sent (no message nears the line
        limit) and never fails the run (NB-036, NFR-12): ``knots.emit`` answers ``False``.
        A Silver notebook's item is skipped with the reason ``oversize`` and the record's
        size in bytes (``(record)``, ``bytes=<n>``), never its content: KNOTS counts it in
        ``silver_outcomes``. A Gold record has no item: it is refused and counted by the
        host's tick as an emit that did not arrive."""
        self._note_oversize(dataset, item, size)
        if self.declared.kind is Kind.SILVER:
            self.skip(item or "", OVERSIZE, ("(record)", f"bytes={size}"))
        return False

    def _note_oversize(self, dataset: str, item: str | None, size: int) -> None:
        """Hook: ``knots.testing`` keeps it in ``FlowResult.refused``."""
        del dataset, item, size

    def _tick_or_run(self) -> None:
        """Silver runs per batch (ND10) without a tick; Gold always ticks."""
        if self.declared.kind is Kind.GOLD:
            self._tick_state()

    def _send_fetch(self, name: str, params: JsonObject) -> Fetched:
        raise NotebookRefused("not_in_this_kind")

    def _send_advance(self, to: str) -> None:
        raise NotebookRefused("not_in_this_kind")

    def _send_answer(self, records: list[Json], refs: list[str], truncated: bool) -> None:
        raise NotebookRefused("not_in_this_kind")

    def _send_read(self, dataset: str, source: str | None) -> tuple[FrozenMap, ...]:
        raise NotebookRefused("not_in_this_kind")

    def _send_emit_record(self, dataset: str, record: JsonObject, item: str | None) -> bool:
        raise NotebookRefused("not_in_this_kind")

    def _send_emit_records(self, records: list[JsonObject]) -> list[bool]:
        raise NotebookRefused("not_in_this_kind")

    def _send_gold_records(self, dataset: str, keys: list[Json]) -> tuple[FrozenMap | None, ...]:
        raise NotebookRefused("not_in_this_kind")


def _params(params: Mapping[str, ParamValue]) -> JsonObject:
    """The params of a fetch: names as declared, strings, numbers or flags; ``None`` leaves
    a param unset (``since=knots.cursor()`` on the first tick)."""
    if len(params) > MAX_FETCH_PARAMS:
        msg = "too many params"
        raise TypeError(msg)
    sent: JsonObject = {}
    for name, value in params.items():
        if not isinstance(name, str) or not PARAM_NAME.fullmatch(name):
            msg = "a param name is an identifier"
            raise TypeError(msg)
        found: object = value
        if found is None:
            continue
        if not isinstance(found, str | int):
            msg = f"param {name} is not a string, a number or a flag"
            raise TypeError(msg)
        if isinstance(found, str) and len(found) > MAX_PARAM_CHARS:
            msg = f"param {name} is too long"
            raise TypeError(msg)
        sent[name] = found
    return sent


def tick_of(raw: Json) -> Tick:
    """A tick from its wire form (``number``, ``operation``, ``since``, ``query``)."""
    if not isinstance(raw, dict):
        raise FlowError("the tick is not an object")
    number, operation, since, query = (
        raw.get("number"),
        raw.get("operation"),
        raw.get("since"),
        raw.get("query"),
    )
    if not isinstance(number, int) or isinstance(number, bool) or number < 0:
        raise FlowError("the tick has no number")
    try:
        found = TickOperation(str(operation))
    except ValueError:
        raise FlowError("the tick has an unknown operation") from None
    if since is not None and not isinstance(since, str):
        raise FlowError("the tick's cursor is not text")
    parsed: Query | None = None
    if found is TickOperation.QUERY:
        if not isinstance(query, dict) or not isinstance(query.get("kind"), str):
            raise FlowError("a query tick names its query kind")
        params = query.get("params")
        frozen = freeze(params if isinstance(params, dict) else {})
        parsed = Query(str(query["kind"]), frozen if isinstance(frozen, FrozenMap) else FrozenMap())
    return Tick(number=number, operation=found.value, since=since, query=parsed)


class Backend(Protocol):
    def parameters(self) -> JsonObject: ...
    def batch(self) -> list[JsonObject]: ...
    def emit(self, kind: RecordKind, record: JsonObject, item: str | None) -> None: ...
    def skip(self, item: str, reason: str | None, fields: Sequence[str]) -> None: ...
    def lookup(self, what: Lookup, args: JsonObject) -> Json: ...
    def tick(self) -> Tick: ...
    def fetch(self, name: str, params: Mapping[str, ParamValue]) -> Fetched: ...
    def advance(self, to: str) -> None: ...
    def answer(
        self, records: Sequence[Mapping[str, object]], refs: Sequence[str], *, truncated: bool
    ) -> None: ...
    def read(self, dataset: str, source: str | None) -> tuple[FrozenMap, ...]: ...
    def emit_record(self, dataset: str, record: JsonObject, item: str | None) -> bool: ...
    def flush(self) -> tuple[bool, ...]: ...
    def gold_records(
        self, dataset: str, keys: Sequence[Mapping[str, object]]
    ) -> tuple[FrozenMap | None, ...]: ...
    def action(self) -> "ActionContext": ...


class ChannelBackend(NotebookCalls):
    """The connected channel of a sandboxed run or kernel: one request, one answer."""

    def __init__(self, sock: socket.socket, token: str) -> None:
        self._sock = sock
        self._buffer = b""
        hello = self._call({"op": Op.HELLO.value, "token": token})
        super().__init__(Declared.from_json(hello))
        params = hello.get("parameters")
        self._parameters: JsonObject = params if isinstance(params, dict) else {}
        self._batch: list[JsonObject] | None = None

    @classmethod
    def from_environment(cls) -> "ChannelBackend":
        raw_fd = os.environ.get(CHANNEL_FD_ENV)
        token = os.environ.get(RUN_TOKEN_ENV)
        if raw_fd is None or token is None:
            msg = "no KNOTS channel: run the flow through KNOTS or knots.testing"
            raise FlowError(msg)
        sock = socket.socket(fileno=int(raw_fd))
        sock.setblocking(True)
        return cls(sock, token)

    def __repr__(self) -> str:
        return "ChannelBackend()"

    def _readline(self) -> bytes:
        while b"\n" not in self._buffer:
            chunk = self._sock.recv(65536)
            if not chunk:
                msg = "the KNOTS channel closed"
                raise FlowError(msg)
            self._buffer += chunk
            if len(self._buffer) > MAX_LINE_BYTES:
                msg = "the answer is too long"
                raise FlowError(msg)
        line, _, self._buffer = self._buffer.partition(b"\n")
        return line

    def _exchange(self, message: JsonObject) -> JsonObject:
        data = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode()
        if len(data) >= MAX_LINE_BYTES:
            msg = "the message is too long"
            raise FlowError(msg)
        self._sock.sendall(data + b"\n")
        try:
            answer: Json = json.loads(self._readline())
        except ValueError:
            raise FlowError("the answer is not JSON") from None
        if not isinstance(answer, dict):
            raise FlowError("refused")
        return answer

    def _call(self, message: JsonObject) -> JsonObject:
        answer = self._exchange(message)
        if answer.get("ok") is not True:
            error = answer.get("error")
            raise FlowError(str(error) if error else "refused")
        return answer

    def _notebook_call(self, op: Op, message: JsonObject) -> JsonObject:
        """A notebook call: its size limit, then a refusal as a code (a product failure
        of a fetch as ``knots.connector.Unavailable`` or ``Refused``)."""
        self.limit(op, message)
        answer = self._exchange(message)
        if answer.get("ok") is True:
            return answer
        code = str(answer.get("error") or "refused")
        from knots.connector import Refused, Unavailable
        from knots.connector.protocol import BROKER_UNAVAILABLE, REFUSED_CODES

        if op is Op.FETCH and code in BROKER_UNAVAILABLE:
            raise Unavailable(code)
        if op is Op.FETCH and code in REFUSED_CODES:
            raise Refused(code)
        raise NotebookRefused(code)

    def parameters(self) -> JsonObject:
        return dict(self._parameters)

    def batch(self) -> list[JsonObject]:
        if self._batch is None:
            items: list[JsonObject] = []
            offset = 0
            while True:
                page = self._call({"op": Op.BATCH.value, "offset": offset})
                got = page.get("items")
                if isinstance(got, list):
                    items.extend(i for i in got if isinstance(i, dict))
                following = page.get("next")
                if not isinstance(following, int) or following <= offset:
                    break
                offset = following
            self._batch = items
        return [dict(item) for item in self._batch]

    def emit(self, kind: RecordKind, record: JsonObject, item: str | None) -> None:
        self.spend(Op.EMIT)
        self._call({"op": Op.EMIT.value, "kind": kind.value, "record": record, "item": item})

    def skip(self, item: str, reason: str | None, fields: Sequence[str]) -> None:
        self.spend(Op.SKIP)
        self._call({"op": Op.SKIP.value, "item": item, "reason": reason, "fields": list(fields)})

    def lookup(self, what: Lookup, args: JsonObject) -> Json:
        self.spend(Op.LOOKUP)
        return self._call({"op": Op.LOOKUP.value, "what": what.value, "args": args}).get("result")

    def next_tick(self, done: JsonObject | None) -> Tick | None:
        """Close the tick in progress with ``done`` and wait for the next one; ``None``
        when the host says ``stop``."""
        self.end()
        answer = self._notebook_call(Op.NEXT, {"op": Op.NEXT.value, "done": done})
        if answer.get("stop") is True:
            return None
        tick = tick_of(answer.get("tick"))
        self.begin(tick)
        return tick

    def _pages(self, first: JsonObject) -> tuple[list[Json], bool]:
        """Every page of a ``fetch`` or ``read`` answer, through ``page``."""
        got = first.get("items")
        items: list[Json] = list(got) if isinstance(got, list) else []
        handle, count = first.get("handle"), first.get("count")
        following = first.get("next")
        while isinstance(following, int) and not isinstance(following, bool):
            if following != len(items):
                raise FlowError("the answer's pages are out of order")
            self.spend(Op.PAGE)
            page = self._notebook_call(
                Op.PAGE, {"op": Op.PAGE.value, "handle": handle, "offset": following}
            )
            more = page.get("items")
            if not isinstance(more, list) or not more or len(more) > ITEMS_PAGE:
                raise FlowError("the answer's page is malformed")
            items.extend(more)
            following = page.get("next")
        if isinstance(count, int) and count != len(items):
            raise FlowError("the answer's pages do not add up")
        return items, first.get("truncated") is True

    def _send_fetch(self, name: str, params: JsonObject) -> Fetched:
        first = self._notebook_call(
            Op.FETCH, {"op": Op.FETCH.value, "name": name, "params": params}
        )
        items, truncated = self._pages(first)
        try:
            return Fetched(as_items(items), truncated)
        except TypeError:
            raise FlowError("the sealed items are malformed") from None

    def _send_advance(self, to: str) -> None:
        self._notebook_call(Op.ADVANCE, {"op": Op.ADVANCE.value, "to": to})

    def _send_answer(self, records: list[Json], refs: list[str], truncated: bool) -> None:
        self._notebook_call(
            Op.ANSWER,
            {
                "op": Op.ANSWER.value,
                "records": records,
                "refs": [str(r) for r in refs],
                "truncated": truncated,
            },
        )

    def _send_read(self, dataset: str, source: str | None) -> tuple[FrozenMap, ...]:
        first = self._notebook_call(
            Op.READ, {"op": Op.READ.value, "dataset": dataset, "source": source}
        )
        items, _ = self._pages(first)
        if dataset.startswith("bronze."):
            try:
                return as_items(items)
            except TypeError:
                raise FlowError("the sealed items are malformed") from None
        found = [freeze(i) for i in items if isinstance(i, dict)]
        return tuple(f for f in found if isinstance(f, FrozenMap))

    def _send_emit_record(self, dataset: str, record: JsonObject, item: str | None) -> bool:
        answer = self._notebook_call(
            Op.EMIT_RECORD,
            {"op": Op.EMIT_RECORD.value, "dataset": dataset, "record": record, "item": item},
        )
        return answer.get("accepted") is True

    def _send_emit_records(self, records: list[JsonObject]) -> list[bool]:
        sent: list[Json] = list(records)
        answer = self._notebook_call(
            Op.EMIT_RECORDS, {"op": Op.EMIT_RECORDS.value, "records": sent}
        )
        accepted = answer.get("accepted")
        if not isinstance(accepted, list):
            raise FlowError("the host answered no flags")
        return [a is True for a in accepted]

    def _send_gold_records(self, dataset: str, keys: list[Json]) -> tuple[FrozenMap | None, ...]:
        answer = self._notebook_call(
            Op.GOLD_RECORDS, {"op": Op.GOLD_RECORDS.value, "dataset": dataset, "keys": keys}
        )
        records = answer.get("records")
        if not isinstance(records, list):
            raise FlowError("the host answered no records")
        found: list[FrozenMap | None] = []
        for record in records:
            frozen = freeze(record) if isinstance(record, dict) else None
            found.append(frozen if isinstance(frozen, FrozenMap) else None)
        return tuple(found)


_current: Backend | None = None


def current() -> Backend:
    global _current
    if _current is None:
        _current = ChannelBackend.from_environment()
    return _current


def install(backend: Backend | None) -> Backend | None:
    """Use ``backend`` (``knots.testing``, ``knots.kernel``); returns the previous one."""
    global _current
    previous, _current = _current, backend
    return previous
