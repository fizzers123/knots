"""A tick: what a caller asks a kernel, what the host lets the kernel do meanwhile, and
what comes back (ND5, ND8; ``knots.protocol``).

- :class:`TickRequest`: the operation (``events`` with ``since``, ``inventory``,
  ``query`` with its kind and params, ``schedule``), checked against the kernel's kind;
- :class:`TickPort`: the caller's side of the tick. The host checks every notebook call
  first (declared names, the tick's budget, the sizes) and hands only what passed to the
  port: ``fetch`` (the broker, which seals before it answers, NB-012), ``advance``
  (the cursor proposal; the port may refuse ``cursor_ahead``), ``read`` and
  ``emit_record`` (the stores, NB-013). The base class refuses each one;
- :class:`TickOutcome`: how the tick ended, the notebook's error summary (type, cell,
  line, code; never a message), the proposed cursor, the answer and the ids the tick
  fetched, and the port's :meth:`TickPort.summary` (what the caller needs of the sealed
  set when the tick ran in another process).

Nothing here holds a record value in a log line or an error message.
"""

import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final, Self

from knots.protocol import Kind, TickOperation
from pydantic import JsonValue

type JsonObject = dict[str, JsonValue]

CODE: Final = re.compile(r"^[a-z][a-z0-9_]{0,59}$")
ERROR_TYPE: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,80}$")
QUERY_KIND: Final = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
PARAM_NAME: Final = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
MAX_SINCE_CHARS: Final = 64

OPERATIONS: Final[dict[Kind, frozenset[TickOperation]]] = {
    Kind.BRONZE_INTAKE: frozenset({TickOperation.EVENTS, TickOperation.INVENTORY}),
    Kind.BRONZE_REQUESTS: frozenset({TickOperation.QUERY}),
    Kind.GOLD: frozenset({TickOperation.SCHEDULE}),
}
"""The operations a kernel of each kind is ticked with (ND5, ND8, NB-034)."""


class Code(StrEnum):
    """Why a tick did not run or did not finish. The notebook's own codes are in
    :attr:`TickOutcome.error`."""

    KERNEL_BUSY = "kernel_busy"
    """The kernel's queue is full (``VIBESOAR_KERNELS_QUEUE``)."""
    KERNEL_UNAVAILABLE = "kernel_unavailable"
    """Not held here and not reachable, starting failed, or waiting for its backoff."""
    KERNEL_STOPPED = "kernel_stopped"
    """Not in the catalog (no PROD version, a stopped source)."""
    TICK_TIMEOUT = "tick_timeout"
    """A missed tick: the kernel did not finish within the timeout."""
    KERNEL_LOST = "kernel_lost"
    """The kernel ended during the tick (a crash, the memory limit, a protocol break)."""
    LEASE_LOST = "lease_lost"
    OPERATION_REFUSED = "operation_refused"
    """The operation is not one of the kernel's kind."""


class TickStatus(StrEnum):
    DONE = "done"
    """The notebook ran through for this tick."""
    FAILED = "failed"
    """The notebook raised, or a guardrail refused one of its calls: see ``error``."""
    NOT_RUN = "not_run"
    """The tick never reached the notebook, or it was cut off: see ``code``."""


class PortRefusedError(Exception):
    """A port refuses one notebook call with a code (``seal_failed``, ``cursor_ahead``, a
    broker code); the notebook gets ``{"ok": false, "error": <code>}``."""

    def __init__(self, code: str) -> None:
        self.code = code if CODE.fullmatch(code) else "refused"
        super().__init__(self.code)


@dataclass(frozen=True)
class Query:
    kind: str
    params: JsonObject = field(default_factory=dict)


@dataclass(frozen=True)
class TickRequest:
    operation: TickOperation
    since: str | None = None
    query: Query | None = None

    def __post_init__(self) -> None:
        if self.since is not None and not 1 <= len(self.since) <= MAX_SINCE_CHARS:
            msg = "since is an ISO 8601 text of at most 64 characters"
            raise ValueError(msg)
        if (self.operation is TickOperation.QUERY) != (self.query is not None):
            msg = "a query tick, and only a query tick, names its query"
            raise ValueError(msg)
        if self.query is not None and not QUERY_KIND.fullmatch(self.query.kind):
            msg = "the query kind is not a name"
            raise ValueError(msg)

    def wire(self, number: int) -> JsonObject:
        """The ``tick`` of the host's answer to ``next``."""
        query: JsonValue = (
            None if self.query is None else {"kind": self.query.kind, "params": self.query.params}
        )
        return {
            "number": number,
            "operation": self.operation.value,
            "since": self.since,
            "query": query,
        }

    def to_json(self) -> JsonObject:
        """The params of a ``tick`` kernel call."""
        return {key: value for key, value in self.wire(0).items() if key != "number"}

    @classmethod
    def from_json(cls, raw: JsonValue) -> Self:
        """From a kernel call's params; ``ValueError`` without a value in the message."""
        if not isinstance(raw, dict):
            raise ValueError("the tick is not an object")
        try:
            operation = TickOperation(str(raw.get("operation")))
        except ValueError:
            raise ValueError("the tick has an unknown operation") from None
        since = raw.get("since")
        if since is not None and not isinstance(since, str):
            raise ValueError("since is not text")
        query_raw = raw.get("query")
        query: Query | None = None
        if query_raw is not None:
            if not isinstance(query_raw, dict) or not isinstance(query_raw.get("kind"), str):
                raise ValueError("the query names its kind")
            params = query_raw.get("params", {})
            if not isinstance(params, dict):
                raise ValueError("the query params are not an object")
            query = Query(str(query_raw["kind"]), params)
        return cls(operation, since, query)


@dataclass(frozen=True)
class Fetched:
    """A port's answer to ``fetch``: the sealed items in their wire form
    (``knots.protocol.ITEM_FIELDS``) and whether the product cut the answer."""

    items: list[JsonObject]
    truncated: bool = False


class TickPort:
    """The caller's side of one tick. Subclass and override what the kernel kind needs;
    every method of the base refuses (``unavailable`` for a fetch: the notebook sees
    ``knots.connector.Unavailable``)."""

    async def fetch(self, name: str, params: JsonObject) -> Fetched:
        raise PortRefusedError("unavailable")

    async def advance(self, to: str) -> None:
        """Accept the proposed cursor (the intake commits it with the batch, ND5)."""

    async def read(self, dataset: str, source: str | None) -> list[JsonObject]:
        raise PortRefusedError("input_undeclared")

    async def emit_record(self, dataset: str, record: JsonObject, item: str | None) -> bool:
        raise PortRefusedError("output_undeclared")

    async def gold_records(self, dataset: str, keys: list[JsonObject]) -> list[JsonObject | None]:
        """The capability's own stored Gold records by key (NB-035, ``knots.gold_records``)."""
        raise PortRefusedError("not_in_this_kind")

    def summary(self) -> JsonObject:
        """What a caller in another process gets back with the outcome (ids, hashes and
        counts only; at most what ``kernel_calls.answer`` holds)."""
        return {}


@dataclass(frozen=True)
class TickError:
    """The notebook's error summary from its ``done``: never a message."""

    type: str
    cell: int | None
    line: int | None
    code: str

    def to_json(self) -> JsonObject:
        return {"type": self.type, "cell": self.cell, "line": self.line, "code": self.code}


@dataclass(frozen=True)
class TickAnswer:
    """A requests tick's answer (ND8): records and the sealed item ids it cites."""

    records: list[JsonObject]
    refs: tuple[str, ...]
    truncated: bool


@dataclass(frozen=True)
class TickOutcome:
    kernel_id: str
    status: TickStatus
    number: int | None = None
    code: Code | None = None
    error: TickError | None = None
    advanced: str | None = None
    answer: TickAnswer | None = None
    fetched: tuple[str, ...] = ()
    """The sealed item ids the tick's fetches returned, in order."""
    seconds: float = 0.0
    port: JsonObject = field(default_factory=dict)

    @classmethod
    def not_run(cls, kernel_id: str, code: Code, seconds: float = 0.0) -> "TickOutcome":
        return cls(kernel_id, TickStatus.NOT_RUN, code=code, seconds=seconds)

    def to_json(self) -> JsonObject:
        answer: JsonValue = None
        if self.answer is not None:
            records: list[JsonValue] = list(self.answer.records)
            answer = {
                "records": records,
                "refs": list(self.answer.refs),
                "truncated": self.answer.truncated,
            }
        return {
            "status": self.status.value,
            "number": self.number,
            "code": None if self.code is None else self.code.value,
            "error": None if self.error is None else self.error.to_json(),
            "advanced": self.advanced,
            "answer": answer,
            "fetched": list(self.fetched),
            "seconds": round(self.seconds, 6),
            "port": self.port,
        }

    @classmethod
    def from_json(cls, kernel_id: str, raw: JsonValue) -> "TickOutcome":
        """The answer of a ``tick`` kernel call (written by another host)."""
        if not isinstance(raw, dict):
            raise ValueError("the outcome is not an object")
        status = TickStatus(str(raw.get("status")))
        code_raw = raw.get("code")
        number = raw.get("number")
        error_raw = raw.get("error")
        error: TickError | None = None
        if isinstance(error_raw, dict):
            error = _error(error_raw)
        answer_raw = raw.get("answer")
        answer: TickAnswer | None = None
        if isinstance(answer_raw, dict):
            records = answer_raw.get("records")
            refs = answer_raw.get("refs")
            answer = TickAnswer(
                records=[r for r in records if isinstance(r, dict)]
                if isinstance(records, list)
                else [],
                refs=tuple(r for r in refs if isinstance(r, str)) if isinstance(refs, list) else (),
                truncated=answer_raw.get("truncated") is True,
            )
        fetched = raw.get("fetched")
        advanced = raw.get("advanced")
        seconds = raw.get("seconds")
        port = raw.get("port")
        return cls(
            kernel_id=kernel_id,
            status=status,
            number=number if isinstance(number, int) and not isinstance(number, bool) else None,
            code=Code(str(code_raw)) if code_raw is not None else None,
            error=error,
            advanced=advanced if isinstance(advanced, str) else None,
            answer=answer,
            fetched=tuple(f for f in fetched if isinstance(f, str))
            if isinstance(fetched, list)
            else (),
            seconds=float(seconds) if isinstance(seconds, int | float) else 0.0,
            port=port if isinstance(port, dict) else {},
        )


def _error(raw: dict[str, JsonValue]) -> TickError:
    kind, cell, line, code = raw.get("type"), raw.get("cell"), raw.get("line"), raw.get("code")
    return TickError(
        type=kind if isinstance(kind, str) and ERROR_TYPE.fullmatch(kind) else "Error",
        cell=cell if isinstance(cell, int) and not isinstance(cell, bool) else None,
        line=line if isinstance(line, int) and not isinstance(line, bool) else None,
        code=code if isinstance(code, str) and CODE.fullmatch(code) else "notebook_error",
    )


def error_of(raw: JsonValue) -> TickError | None:
    """The error summary of a kernel's ``done``, or ``None``; ``ValueError`` when it is
    not one (a broken protocol)."""
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) != {"type", "cell", "line", "code"}:
        raise ValueError("the error summary is malformed")
    kind, cell, line, code = raw["type"], raw["cell"], raw["line"], raw["code"]
    if not isinstance(kind, str) or not ERROR_TYPE.fullmatch(kind):
        raise ValueError("the error type is not a name")
    for value in (cell, line):
        if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
            raise ValueError("the error location is not a number")
    if not isinstance(code, str) or not CODE.fullmatch(code):
        raise ValueError("the error code is not a code")
    return _error(raw)
