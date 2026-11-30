"""The wire format between a flow's kernel and the KNOTS worker (ADR 0011).

One JSON object per line over a Unix stream socket that the sandbox launcher connects
before any flow code runs; the kernel then has no way to open another one. The kernel
asks, the worker answers, strictly in turn. Only the operations below exist: reading the
batch and the parameters, emitting records, reporting what became of an item, read-only
lookups and, for a test run, the final report. Nothing acts on a product or a work item.

**Notebooks (ADR 0021, NB-010).** The same channel carries the calls of the notebook
kinds (``vibesoar_contracts.notebooks.NotebookKind``). A long-lived kernel (intake,
requests, Gold; ``knots.kernel``) asks for its ticks with ``next`` and runs the notebook
once per tick; the calls between two ``next`` belong to that tick, and each has a size
limit (:data:`MESSAGE_LIMITS`) and a budget per tick (:data:`TICK_BUDGETS`,
:class:`TickBudget`), as the run channel has per run:

- ``hello`` is answered with ``parameters`` and, for a notebook, its ``kind``, its
  declared ``requests``, ``inputs`` and ``outputs`` (names only);
- ``next`` (``{"done": null | {"tick": n, "error": null | summary}}``) closes the previous
  tick and is answered with the next ``tick`` (``number``, ``operation``, ``since``,
  ``query``) or ``stop``;
- ``fetch`` (``name``, ``params``) sends one declared request through the broker, which
  seals every item before it answers (ND3): a ``handle``, the ``count``, the first page of
  sealed items (:data:`ITEM_FIELDS`) and ``next``; ``page`` (``handle``, ``offset``) reads
  the following pages of a fetch or a read;
- ``advance`` (``to``) proposes the cursor (ND5); ``answer`` (``records``, ``refs``,
  ``truncated``) answers the query of a requests tick, once (ND8);
- ``read`` (``dataset``, ``source``) reads a declared input, answered like ``fetch``;
  ``emit_record`` (``dataset``, ``record``, ``item``) writes one record of a declared
  output, answered ``accepted`` like ``emit``.

A refusal is ``{"ok": false, "error": <code>}`` with a code of :data:`REFUSAL_CODES` or a
broker code (``knots.connector.protocol``), never a value. A guardrail refusal fails the
tick whatever the notebook does with the exception.

Standard library only: this module is imported inside the sandbox.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

CHANNEL_FD_ENV: Final = "KNOTS_CHANNEL_FD"
"""The file descriptor of the connected channel, set by the sandbox launcher."""
RUN_TOKEN_ENV: Final = "KNOTS_RUN_TOKEN"  # noqa: S105 - the name of a variable, not a secret
"""A random token bound to one run; the first message must carry it."""
CHANNEL_PATH_ENV: Final = "KNOTS_CHANNEL"
"""The socket path the launcher connects to (removed from the environment afterwards)."""

MAX_LINE_BYTES: Final = 4 * 1024 * 1024
"""Longest message either side accepts; anything longer ends the run."""
MAX_RECORD_BYTES: Final = 64 * 1024
"""Largest record a flow may emit; a larger one is rejected and counted."""
BATCH_PAGE_ITEMS: Final = 200
"""Items per ``batch`` reply; the SDK pages through the batch."""


class Op(StrEnum):
    SANDBOX = "sandbox"
    """First message, from the launcher before any flow code: ``ready`` or ``failed``."""
    HELLO = "hello"
    BATCH = "batch"
    EMIT = "emit"
    SKIP = "skip"
    LOOKUP = "lookup"
    REPORT = "report"
    NEXT = "next"
    """A long-lived kernel: the previous tick is done, the next one please (NB-010)."""
    FETCH = "fetch"
    """Bronze and Act: one declared request through the broker, sealed before it answers."""
    PAGE = "page"
    """The next page of a ``fetch`` or ``read`` answer, by its handle."""
    ADVANCE = "advance"
    """Bronze intake: propose the cursor; the intake commits it with the batch (ND5)."""
    ANSWER = "answer"
    """Bronze requests: the answer to the tick's query, citing sealed item ids (ND8)."""
    READ = "read"
    """Silver and Gold: the records of a declared input dataset."""
    EMIT_RECORD = "emit_record"
    """Silver and Gold: one record of a declared output dataset."""
    EMIT_RECORDS = "emit_records"
    """Gold (NB-035): the tick's records of declared outputs in one message, each
    validated and accepted by the host on its own (``accepted``: one flag per record)."""
    GOLD_RECORDS = "gold_records"
    """Gold (NB-035): the capability's own stored Gold records of a declared output, by key
    (``records``: one object or ``null`` per key, in order)."""


class RecordKind(StrEnum):
    SIGNAL = "signal"
    ENTITY = "entity"
    CONTEXT_SECTION = "context_section"
    DETECTION = "detection"
    """Decision flows (stage ``detect``): a rule fired on an input item."""
    SCORE = "score"
    """Decision flows (stage ``score``): a score with its factors."""
    ASSESSMENT = "assessment"
    """Decision flows (stage ``assess``): a verdict, a risk class and findings."""
    VERDICT = "verdict"
    """Decision flows (stage ``triage``): a verdict and findings."""


DECISION_RECORDS: Final = frozenset(
    {RecordKind.DETECTION, RecordKind.SCORE, RecordKind.ASSESSMENT, RecordKind.VERDICT}
)


class Lookup(StrEnum):
    HOSTS = "hosts"
    """Inventory: the service, environment and criticality of hosts (``device:<name>``)."""
    SERVICE = "service"
    """Inventory: one service (``AA-<4 digits>``)."""
    ENTITY = "entity"
    """Entity graph: one entity."""
    NEIGHBOURS = "neighbours"
    """Entity graph: the edges of one entity."""
    RULEBASE = "rulebase"
    """Firewall rule base: the rules of one firewall (``device:<name>``) the batch names,
    with their normalised policy and provenance (SIMPLE, SM-011)."""
    ENTITLEMENTS = "entitlements"
    """Identity: the groups and applications a user (``user:<id>``) of the batch is a
    member of (SIMPLE, SM-012)."""


class Mode(StrEnum):
    RUN = "run"
    """A pipeline run (TEST or PROD) in a kernel started by nbclient."""
    TEST = "test"
    """The flow's test (pytest, synthetic data) with line coverage of the notebook."""
    KERNEL = "kernel"
    """A long-lived kernel (intake, requests, Gold): the run mode's confinement and a
    channel kept open across ticks; the notebook runs once per tick through
    ``knots.kernel.serve``. The launcher's handling is NB-014's (``knots.sandbox``)."""


class Kind(StrEnum):
    """The notebook kinds, as ``vibesoar_contracts.notebooks.NotebookKind`` (a copy: this
    module imports nothing; a test keeps the two equal)."""

    BRONZE_INTAKE = "bronze_intake"
    BRONZE_REQUESTS = "bronze_requests"
    SILVER = "silver"
    GOLD = "gold"
    DECIDE = "decide"
    ACT = "act"
    ENRICH = "enrich"


KERNEL_KINDS: Final = frozenset({Kind.BRONZE_INTAKE, Kind.BRONZE_REQUESTS, Kind.GOLD})
"""Kinds that run in a long-lived kernel, ticked through ``next`` (NB3, NB5, ND11)."""
REQUEST_KINDS: Final = frozenset({Kind.BRONZE_INTAKE, Kind.BRONZE_REQUESTS, Kind.ACT})
"""Kinds that declare requests; ``fetch`` is theirs (Act sends through ``knots.act.action()``)."""
DATASET_KINDS: Final = frozenset({Kind.SILVER, Kind.GOLD})
"""Kinds that ``read`` declared inputs and ``emit_record`` declared outputs."""


class TickOperation(StrEnum):
    """What a tick asks for (ND5, ND8)."""

    EVENTS = "events"
    """The intake's or VS-020's read since a cursor: ``since`` is set or ``None``."""
    INVENTORY = "inventory"
    """The inventory read: no cursor."""
    QUERY = "query"
    """A requests kernel: one query kind with its params (``query``)."""
    SCHEDULE = "schedule"
    """A tick the kernel host makes itself (``metadata.knots.schedule``, NB-034)."""


class Refusal(StrEnum):
    """The SDK's runtime codes, values of ``vibesoar_contracts.notebooks.NotebookRefusal``
    (a test keeps them so)."""

    REQUEST_UNDECLARED = "request_undeclared"
    REQUEST_NAME_NOT_LITERAL = "request_name_not_literal"
    INPUT_UNDECLARED = "input_undeclared"
    OUTPUT_UNDECLARED = "output_undeclared"
    CURSOR_AHEAD = "cursor_ahead"
    ANSWER_REF_UNKNOWN = "answer_ref_unknown"
    SEAL_FAILED = "seal_failed"
    KERNEL_BUSY = "kernel_busy"
    KIND_MISMATCH = "kind_mismatch"
    """Lint only: the file prefix and ``metadata.knots.kind`` disagree."""


REFUSAL_CODES: Final = frozenset(r.value for r in Refusal) | frozenset(
    {
        "not_in_this_kind",
        "answer_repeated",
        "answer_missing",
        "answer_too_large",
        "too_many_refs",
        "message_too_long",
        "budget_exhausted",
        "no_tick",
    }
)
"""Every code a notebook call is refused with. The first nine are the contract's; the
others are this channel's own and name the rule that was broken."""

MAX_OP_BYTES: Final = 64 * 1024
"""Longest message of a notebook call but ``emit_record`` and ``answer`` (as the run
channel's ``MAX_OP_BYTES``)."""
MAX_ANSWER_BYTES: Final = 1024 * 1024
"""Longest ``answer`` message: ``kernel_calls.answer`` holds at most 1 MiB (NB-002)."""
MAX_REFS: Final = 64
"""Sealed item ids an answer cites (``kernel_calls.answer_refs``, ``MAX_REFS``)."""
MAX_FETCH_PARAMS: Final = 20
MAX_PARAM_CHARS: Final = 1000
ITEMS_PAGE: Final = 200
"""Items per ``fetch``, ``read`` or ``page`` answer, at most; the host also keeps a page
under half of :data:`MAX_LINE_BYTES`."""
MESSAGE_LIMITS: Final[Mapping[Op, int]] = {
    Op.NEXT: MAX_OP_BYTES,
    Op.FETCH: MAX_OP_BYTES,
    Op.PAGE: MAX_OP_BYTES,
    Op.ADVANCE: MAX_OP_BYTES,
    Op.READ: MAX_OP_BYTES,
    Op.ANSWER: MAX_ANSWER_BYTES,
    Op.EMIT_RECORD: 2 * MAX_RECORD_BYTES,
    Op.EMIT_RECORDS: MAX_ANSWER_BYTES,
    Op.GOLD_RECORDS: MAX_OP_BYTES,
}
"""Longest message the kernel may send per notebook call; the host ends the kernel on a
longer one, the SDK refuses it before sending (``message_too_long``)."""
TICK_BUDGETS: Final[Mapping[Op, int]] = {
    Op.FETCH: 100,
    Op.PAGE: 1000,
    Op.ADVANCE: 10,
    Op.ANSWER: 1,
    Op.READ: 32,
    Op.EMIT_RECORD: 10_000,
    Op.EMIT_RECORDS: 100,
    Op.GOLD_RECORDS: 1000,
    Op.EMIT: 10_000,
    Op.SKIP: 10_000,
    Op.LOOKUP: 1000,
}
"""Calls one tick may make per operation (``budget_exhausted`` beyond). ``fetch`` has the
action scripts' request budget (``VIBESOAR_CONNECTOR_SCRIPTS_MAX_REQUESTS``, 100), so a
fan-out is bounded too; ``answer`` is once per query (ND8)."""

MAX_EMIT_BATCH: Final = 1000
"""Records per ``emit_records`` message at most (and under :data:`MAX_ANSWER_BYTES`)."""
MAX_GOLD_KEYS: Final = 500
"""Keys per ``gold_records`` call at most."""
HOST_FEATURES: Final = frozenset({Op.EMIT_RECORDS.value, Op.GOLD_RECORDS.value})
"""The calls a host may announce in ``hello`` (``features``, NB-035). The SDK sends
``emit_records`` and ``gold_records`` only to a host that announced them; with any other
host a Gold notebook emits one record per message, and ``knots.gold_records`` is refused
(``not_in_this_kind``)."""

ITEM_FIELDS: Final = ("id", "sha256", "request", "data", "record")
"""A sealed item on the wire: the Bronze item ``id`` (what an answer cites), the
``sha256`` it was sealed with, the declared ``request`` that fetched it, its ``data`` as
the envelope split it, and the declared ``record`` mapping's result (ND2) or ``null``."""


@dataclass
class TickBudget:
    """What is left of one tick's :data:`TICK_BUDGETS`; both ends keep one per tick."""

    left: dict[Op, int] = field(default_factory=lambda: dict(TICK_BUDGETS))

    def spend(self, op: Op) -> bool:
        """``False`` (and nothing spent) when ``op`` has no call left in this tick."""
        remaining = self.left.get(op)
        if remaining is None:
            return True
        if remaining <= 0:
            return False
        self.left[op] = remaining - 1
        return True
