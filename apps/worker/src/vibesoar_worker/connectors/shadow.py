"""The read shadow and the plan shadow of a connector version in TEST (ADR 0018 section 5,
step 5; K7; CN-021).

While a version that changes a read or a declarative action is ``in_test``, CN-020's
deploy-test opens one ``running`` row of ``connector_shadow_runs`` per shadow (``read``,
``plan``) against the PROD version. This module adds the counts; it never opens a first
row and never sends a write.

**Read shadow.** At most every 4th PROD poll of a source (``VIBESOAR_CONNECTOR_SHADOW_EVERY``,
never below 4: the product sees at most 25 % more reads), the signal intake hands the PROD
items to :meth:`ShadowRecorder.after_read`. The candidate's connector (its own broker,
``read_only=True``) then reads the same window in a background task with its own timeout,
and the items are compared by id in the worker:

- ``same``: the same id with the same kind, time, entities and payload;
- ``changed``: the same id, with the names of the fields that differ (``kind``,
  ``occurredAt``, ``entityIds``, or the payload key; ``payload`` for a key that is no
  field name);
- ``new``: an id only the candidate returned; ``missing``: an id only PROD returned.

Only items that occurred before the PROD read started are compared on both sides, so an
item published between the two reads is neither ``new`` nor ``missing``. The candidate's
items are dropped right after the comparison: never stored, never normalised. A candidate
error counts as ``error`` (not as a poll) and never reaches the PROD poll. A window is
closed as ``completed`` by the flush that brings it to ``VIBESOAR_CONNECTOR_SHADOW_MIN_POLLS``
compared polls (3, K7), and the next window opens at once; the gate counts completed
windows the promoter reviewed.

**Plan shadow.** For every PROD run of an action whose declarative implementation the
candidate changes, the action engine calls :meth:`ShadowRecorder.observe_action` with the
run's validated params. The requests of both versions are **rendered, never sent** (the
broker's ``render``), and compared by request name and part: ``request`` (another request,
or another number of requests), ``method``, ``path_template``, ``body_fields`` (the names of
the body's fields) and ``idempotency`` (where the key is carried). A candidate that cannot
render counts as a render error. A window closes after
``VIBESOAR_CONNECTOR_SHADOW_PLAN_WINDOW_RUNS`` runs (1). Scripts have no shadow (K7).

**Notebook candidates** (NB-023, ADR 0021 section 6). A Bronze notebook in TEST is shadowed
the same way, on the same ``read`` rows of ``connector_shadow_runs`` (NB-015 opens them on
the candidate's ``<capability>--<stem>`` row, against the PROD version, which may be the
source's connector definition):

- **Read shadow** of an intake notebook: the intake hands every PROD tick of a source to
  :meth:`ShadowRecorder.after_tick` with the items it delivered. On at most every 4th tick
  (the same ``every``) the candidate's own kernel ticks the same operation and window
  (:mod:`vibesoar_worker.kernels.shadow`): its fetches are sealed with step ``shadow`` and
  never delivered to Silver; the items are compared by id as above (events, or inventory
  items by entity id). While PROD is still the source's connector definition (a first
  notebook, ND13), every read of the block the notebook replaces (``ActiveConnector``,
  whoever calls it: :meth:`ShadowRecorder.after_connector_read`) is that tick (NB-025); a
  PROD notebook's reads never go through the connector, so nothing counts twice.
- **Request shadow** of a requests notebook: every PROD answer is handed to
  :meth:`ShadowRecorder.after_query` with the sealed item ids it cites; every 4th call the
  candidate answers the same query in its own kernel and the cited ids are compared
  (``same``, ``changed`` when one id was sealed with another hash, ``new``, ``missing``).
  ``polls`` counts the PROD calls the candidate also answered. The candidate's answer is
  never returned to anyone. While PROD is still the source's connector definition, its
  answers cite no seals: every 4th connector query
  (:meth:`ShadowRecorder.after_connector_query`) the candidate answers the same kind with
  the same params and its records are compared with the connector's
  (:func:`compare_records`, NB-025).

**Act notebook candidates** (NB-050, ADR 0021 ND9). An Act notebook in TEST has a
``plan`` row against PROD (the source's connector definition for a first notebook, ND13,
else the notebook's PROD version), opened by NB-015 for every Act version, changed or
not. :meth:`ShadowRecorder.set_act_candidates` holds them by source and action:

- **declarative** (one declared request): on the same hook as above
  (:meth:`ShadowRecorder.observe_action`, before the PROD run), both implementations are
  rendered, never sent, and compared by the same parts;
- **script form** (several requests): after the PROD run,
  :meth:`ShadowRecorder.after_action` gets PROD's redacted answers by request name and
  runs the candidate in the action sandbox on them, in a background task
  (``scripts.plan_notebook`` through a :class:`NotebookPlanner`): its requests are
  rendered by its read-only broker, never sent, and compared with PROD's requests
  rendered again from PROD's declarative implementation (``compare_planned``). A PROD
  script's requests are known only by the names it was answered for. A candidate that
  stops for another reason than a request PROD did not answer counts as a render error;
- **unavailable** (NB-050c, fail closed): a candidate this process cannot run (its stored
  value, its PROD, its broker or its notebook file at the commit does not check) is held
  as an :class:`ActPlanUnavailable`; every PROD run of its action counts as a render
  error on its row, never as nothing, and so does a script form without its plan run.

At most one candidate tick per kernel is in flight: a PROD tick that finds the previous
shadow still running starts none, so the product never sees more than a quarter more
reads. A candidate error counts as ``error`` and never reaches the PROD tick or call.

Counts are flushed by the activation loop (:mod:`vibesoar_worker.connectors.activation`)
on every poll (with notebooks, by whoever runs the recorder: :meth:`ShadowRecorder.flush`);
counts of a shadow whose row has ended (the candidate left TEST, PROD changed) are
dropped. Nothing here logs or stores a value: ids, counts, request names and field names
only.
"""

import asyncio
import json
import re
from collections import Counter
from collections.abc import Awaitable, Callable, Coroutine, Iterator, Mapping, Sequence
from contextlib import AbstractAsyncContextManager, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Final, Literal, Protocol, runtime_checkable
from uuid import UUID, uuid4

import structlog
from pydantic import Field, JsonValue
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk import ActionParams, Connector, ConnectorEvent, InventoryItem
from vibesoar_connector_sdk.broker import BrokerRefusedError, Inputs, RenderedRequest, RequestBroker
from vibesoar_connector_sdk.plan import (
    ActionImplementation,
    CompiledDefinition,
    ForEachImplementation,
    RequestImplementation,
    ScriptImplementation,
)
from vibesoar_contracts.connector_content import (
    DEFAULT_SHADOW_MIN_POLLS,
    ConnectorShadowKind,
    ConnectorShadowStatus,
    ConnectorVersionStatus,
    PlanDifference,
    PlanPart,
)
from vibesoar_db import models as db
from vibesoar_worker.connectors.versions import DefinitionVersion

log = structlog.get_logger("vibesoar.connectors.shadow")

type Sessions = Callable[[], AbstractAsyncContextManager[AsyncSession]]
type Clock = Callable[[], datetime]

MIN_EVERY: Final = 4
"""K7: the shadow reads on at most every 4th PROD poll (at most 25 % more reads)."""
MAX_CHANGED_FIELDS: Final = 100
MAX_DIFFERENCES: Final = 200
_FIELD_NAME: Final = re.compile(r"^[a-z][A-Za-z0-9]{1,63}$")


class ShadowSettings(BaseSettings):
    """``VIBESOAR_CONNECTOR_SHADOW_*``."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_CONNECTOR_SHADOW_", env_file=".env", extra="ignore", frozen=True
    )

    every: int = Field(default=MIN_EVERY, ge=MIN_EVERY, le=10_000)
    """The candidate reads on every ``every``-th PROD poll of a source (never below 4)."""
    min_polls: int = Field(default=DEFAULT_SHADOW_MIN_POLLS, ge=1, le=10_000)
    """Compared polls that complete a read window (K7: 3)."""
    plan_window_runs: int = Field(default=1, ge=1, le=10_000)
    """PROD action runs that complete a plan window."""
    timeout_seconds: float = Field(default=20.0, gt=0, le=60)
    """One candidate read (CG5: an intake read takes at most 20 s)."""


@dataclass
class ReadRecord:
    """Filled by an ``ActiveConnector`` read inside :func:`recording_read`."""

    version: DefinitionVersion | None = None
    request_name: str | None = None


_READ: ContextVar[ReadRecord | None] = ContextVar("vibesoar_connector_read_record", default=None)


@contextmanager
def recording_read(record: ReadRecord | None = None) -> Iterator[ReadRecord]:
    """Collect the version and the named request of the content read inside the block (the
    intake's Bronze ``connector_version`` and ``request_name``); empty for a code read."""
    current = record if record is not None else ReadRecord()
    token = _READ.set(current)
    try:
        yield current
    finally:
        _READ.reset(token)


def note_read(version: DefinitionVersion, request_name: str | None) -> None:
    record = _READ.get()
    if record is not None:
        record.version = version
        record.request_name = request_name


@dataclass(frozen=True)
class ReadCandidate:
    """A version in TEST whose read shadow runs against the PROD version of this process."""

    connector_id: str
    version_id: UUID
    version: int
    prod_version_id: UUID
    connector: Connector
    """The candidate's source, on a broker of its own with ``read_only=True``."""


@dataclass(frozen=True)
class PlanCandidate:
    """A version in TEST whose plan shadow runs against the PROD version of this process."""

    connector_id: str
    version_id: UUID
    version: int
    prod_version_id: UUID
    compiled: CompiledDefinition
    broker: RequestBroker
    """The candidate's broker (``read_only=True``); only its ``render`` is used."""
    prod_compiled: CompiledDefinition
    prod_broker: RequestBroker
    actions: frozenset[str]
    """The actions whose declarative implementation the candidate changes."""


INTAKE_KERNEL: Final = "intake:"
REQUESTS_KERNEL: Final = "requests:"
type TickKind = Literal["events", "inventory"]


class NotebookReader(Protocol):
    """An intake candidate's read: one tick of its own kernel on the PROD tick's window,
    the items its fetches sealed (step ``shadow``), never delivered."""

    async def read_events(self, since: datetime) -> Sequence[ConnectorEvent]: ...

    async def read_inventory(self) -> Sequence[InventoryItem]: ...


class NotebookAnswerer(Protocol):
    """A requests candidate's answer to one PROD query: the sealed item ids it cites, with
    the hash each was sealed with. The records are never kept."""

    async def answer(self, kind: str, params: Mapping[str, JsonValue]) -> Mapping[str, str]: ...


@runtime_checkable
class NotebookRecordAnswerer(Protocol):
    """A requests candidate that also answers with its records (NB-025): what a connector
    PROD's answer is compared with, since a connector answer cites no seals."""

    async def answer_records(
        self, kind: str, params: Mapping[str, JsonValue]
    ) -> Sequence[Mapping[str, JsonValue]]: ...


@dataclass(frozen=True)
class NotebookReadCandidate:
    """A Bronze intake notebook in TEST with a running ``read`` shadow against PROD."""

    source_id: str
    notebook_id: str
    version_id: UUID
    version: int
    prod_version_id: UUID
    reader: NotebookReader


@dataclass(frozen=True)
class RequestCandidate:
    """A Bronze requests notebook in TEST with a running request shadow (a ``read`` row:
    ``polls`` are the PROD calls it also answered)."""

    source_id: str
    notebook_id: str
    version_id: UUID
    version: int
    prod_version_id: UUID
    answerer: NotebookAnswerer


ACT_PREFIX: Final = "act-"
STORAGE_SEPARATOR: Final = "--"
"""``connector_versions.connector_id`` of a notebook: ``<capability>--<stem>`` (NB-015)."""


class NotebookPlanner(Protocol):
    """The plan run of a candidate Act notebook in script form: the notebook in the action
    sandbox on the candidate's read-only broker, answered from PROD's redacted answers
    (``vibesoar_worker.connectors.scripts.plan_notebook``). Its requests are rendered,
    never sent."""

    async def plan(
        self,
        params: ActionParams,
        *,
        dry_run: bool,
        answers: Mapping[str, Sequence[JsonValue]],
    ) -> Sequence[tuple[str, RenderedRequest]] | None:
        """The requests the candidate would send, in order; ``None`` when it could not
        get through PROD's run (a guardrail stop, an error, no result) for another reason
        than asking for a request PROD's run did not answer."""
        ...


@dataclass(frozen=True)
class ActPlanCandidate:
    """An Act notebook in TEST with a running ``plan`` shadow against PROD (ND9): one
    action of one source. PROD is the action's implementation that runs now: the source's
    connector definition for a first notebook (ND13), else the notebook's PROD version.
    The plan shadow runs for every Act version (the gate's ``act`` row), changed or not."""

    source_id: str
    action_id: str
    notebook_id: str
    version_id: UUID
    version: int
    prod_version_id: UUID
    compiled: CompiledDefinition
    broker: RequestBroker
    """The candidate's broker (``read_only=True``); only ``render`` is used."""
    prod_compiled: CompiledDefinition
    prod_broker: RequestBroker
    planner: NotebookPlanner | None = None
    """The script form's plan run; ``None`` for a declarative candidate."""

    @property
    def key(self) -> "RunKey":
        return (self.version_id, self.prod_version_id, ConnectorShadowKind.PLAN)

    @property
    def script_form(self) -> bool:
        plan = self.compiled.connector
        found = plan.actions.get(self.action_id) if plan is not None else None
        return isinstance(found, ScriptImplementation)

    def as_plan(self) -> PlanCandidate:
        """The connector plan shadow's shape, for the one action (always compared)."""
        return PlanCandidate(
            self.source_id,
            self.version_id,
            self.version,
            self.prod_version_id,
            self.compiled,
            self.broker,
            self.prod_compiled,
            self.prod_broker,
            frozenset({self.action_id}),
        )


@dataclass(frozen=True)
class ActPlanUnavailable:
    """An Act notebook in TEST with a running ``plan`` shadow that this process cannot run
    (NB-050c, fail closed): its stored value, its PROD, its broker or (script form) its
    notebook file at the commit does not check. ``code`` names why, never a value. Each
    PROD run of its action counts as a render error on its row, so its shadow is never
    silently empty and the gate's ``act`` row refuses it."""

    source_id: str
    action_id: str
    version_id: UUID
    version: int
    prod_version_id: UUID
    code: str

    @property
    def key(self) -> "RunKey":
        return (self.version_id, self.prod_version_id, ConnectorShadowKind.PLAN)


def act_notebook_of(connector_id: str) -> tuple[str, str] | None:
    """``(capability, stem)`` of an Act notebook's ``connector_versions.connector_id``
    (``detection--act-defender-endpoint-endpoint-isolate``), else ``None``."""
    capability, separator, stem = connector_id.partition(STORAGE_SEPARATOR)
    if not separator or not capability or not stem.startswith(ACT_PREFIX):
        return None
    return capability, stem


async def act_plan_rows(
    session: AsyncSession,
) -> list[tuple[db.ConnectorVersion, db.ConnectorShadowRun]]:
    """The running ``plan`` shadows of Act notebook versions in TEST, with their rows:
    what a process builds its :class:`ActPlanCandidate` from (the PROD version is the
    shadow row's ``prod_version_id``)."""
    rows = await session.execute(
        select(db.ConnectorVersion, db.ConnectorShadowRun)
        .join(db.ConnectorShadowRun, db.ConnectorShadowRun.version_id == db.ConnectorVersion.id)
        .where(
            db.ConnectorVersion.connector_id.like(f"%{STORAGE_SEPARATOR}{ACT_PREFIX}%"),
            db.ConnectorVersion.status == ConnectorVersionStatus.IN_TEST,
            db.ConnectorShadowRun.kind == ConnectorShadowKind.PLAN,
            db.ConnectorShadowRun.status == ConnectorShadowStatus.RUNNING,
        )
        .order_by(db.ConnectorVersion.connector_id, db.ConnectorShadowRun.started_at)
        .execution_options(populate_existing=True)
    )
    return [
        (version, run) for version, run in rows if act_notebook_of(version.connector_id) is not None
    ]


def prod_answers(act: ActPlanCandidate, result: JsonValue) -> dict[str, list[JsonValue]]:
    """PROD's answers of a run whose PROD is declarative: its request answered with the
    run's redacted result (one answer per request it sends); none for a PROD script."""
    plan = act.prod_compiled.connector
    theirs = plan.actions.get(act.action_id) if plan is not None else None
    if not isinstance(theirs, RequestImplementation | ForEachImplementation) or result is None:
        return {}
    return {theirs.request: [result]}


def compare_planned(
    candidate: ActPlanCandidate,
    mine: Sequence[tuple[str, RenderedRequest]],
    theirs: Sequence[tuple[str, RenderedRequest]],
) -> list[tuple[str, PlanPart]]:
    """Where the candidate's requests differ from PROD's, both rendered, never sent: the
    same parts as the connector plan shadow (``request`` for another sequence of named
    requests)."""
    names = [name for name, _ in mine]
    if names != [name for name, _ in theirs]:
        first = names[0] if names else candidate.action_id
        return [(first, PlanPart.REQUEST)]
    plan, prod_plan = candidate.compiled.connector, candidate.prod_compiled.connector
    moved = plan is None or prod_plan is None or plan.base_path != prod_plan.base_path
    parts: list[tuple[str, PlanPart]] = []
    for (name, ours), (_, prods) in zip(mine, theirs, strict=True):
        spec = candidate.compiled.requests[name]
        prod_spec = candidate.prod_compiled.requests[name]
        if spec.method != prod_spec.method:
            parts.append((name, PlanPart.METHOD))
        if spec.path != prod_spec.path or moved:
            parts.append((name, PlanPart.PATH_TEMPLATE))
        if _body_fields(ours) != _body_fields(prods):
            parts.append((name, PlanPart.BODY_FIELDS))
        if spec.idempotency != prod_spec.idempotency:
            parts.append((name, PlanPart.IDEMPOTENCY))
    return list(dict.fromkeys(parts))


@dataclass
class ReadCounts:
    polls: int = 0
    same: int = 0
    changed: int = 0
    new: int = 0
    missing: int = 0
    errors: int = 0
    changed_fields: set[str] = field(default_factory=set)

    @property
    def empty(self) -> bool:
        return not (self.polls or self.errors)

    def add(self, other: "ReadCounts") -> None:
        self.polls += other.polls
        self.same += other.same
        self.changed += other.changed
        self.new += other.new
        self.missing += other.missing
        self.errors += other.errors
        self.changed_fields |= other.changed_fields


@dataclass
class PlanCounts:
    runs: int = 0
    same: int = 0
    render_errors: int = 0
    differing: Counter[tuple[str, PlanPart]] = field(default_factory=Counter)

    @property
    def empty(self) -> bool:
        return self.runs == 0

    def add(self, other: "PlanCounts") -> None:
        self.runs += other.runs
        self.same += other.same
        self.render_errors += other.render_errors
        self.differing.update(other.differing)


@dataclass(frozen=True)
class ReadComparison:
    same: int
    changed: int
    new: int
    missing: int
    changed_fields: frozenset[str]


def _payload_name(key: str) -> str:
    return key if _FIELD_NAME.fullmatch(key) else "payload"


def _differences(prod: ConnectorEvent, candidate: ConnectorEvent) -> set[str]:
    names: set[str] = set()
    if prod.kind != candidate.kind:
        names.add("kind")
    if prod.occurred_at != candidate.occurred_at:
        names.add("occurredAt")
    if prod.entity_ids != candidate.entity_ids:
        names.add("entityIds")
    for key in set(prod.payload) | set(candidate.payload):
        if prod.payload.get(key, _ABSENT) != candidate.payload.get(key, _ABSENT):
            names.add(_payload_name(key))
    return names


class _Absent:
    pass


_ABSENT: Final = _Absent()


def compare_events(
    prod: Sequence[ConnectorEvent], candidate: Sequence[ConnectorEvent]
) -> ReadComparison:
    """PROD's items against the candidate's, by id: counts and field names only."""
    ours = {e.id: e for e in prod}
    theirs = {e.id: e for e in candidate}
    same = changed = 0
    fields: set[str] = set()
    for event_id, event in ours.items():
        other = theirs.get(event_id)
        if other is None:
            continue
        differing = _differences(event, other)
        if differing:
            changed += 1
            fields |= differing
        else:
            same += 1
    return ReadComparison(
        same=same,
        changed=changed,
        new=len(set(theirs) - set(ours)),
        missing=len(set(ours) - set(theirs)),
        changed_fields=frozenset(fields),
    )


def _item_differences(prod: InventoryItem, candidate: InventoryItem) -> set[str]:
    names: set[str] = set()
    if prod.kind != candidate.kind:
        names.add("kind")
    if prod.display_name != candidate.display_name:
        names.add("displayName")
    for key in set(prod.attributes) | set(candidate.attributes):
        if prod.attributes.get(key, _ABSENT) != candidate.attributes.get(key, _ABSENT):
            names.add(_payload_name(key))
    return names


def compare_inventory(
    prod: Sequence[InventoryItem], candidate: Sequence[InventoryItem]
) -> ReadComparison:
    """PROD's inventory items against the candidate's, by entity id."""
    ours = {i.entity_id: i for i in prod}
    theirs = {i.entity_id: i for i in candidate}
    same = changed = 0
    fields: set[str] = set()
    for entity_id, item in ours.items():
        other = theirs.get(entity_id)
        if other is None:
            continue
        differing = _item_differences(item, other)
        if differing:
            changed += 1
            fields |= differing
        else:
            same += 1
    return ReadComparison(
        same=same,
        changed=changed,
        new=len(set(theirs) - set(ours)),
        missing=len(set(ours) - set(theirs)),
        changed_fields=frozenset(fields),
    )


def compare_refs(prod: Mapping[str, str | None], candidate: Mapping[str, str]) -> ReadComparison:
    """The sealed item ids PROD's answer cites against the candidate's (ND8). An id is a
    product item (``UUIDv5`` of the source and its transport id, or its hash), so both
    answers name one item with one id; ``changed`` is an id both cite but sealed with
    another hash (where PROD's hash is known)."""
    same = changed = 0
    for item_id, digest in prod.items():
        other = candidate.get(item_id)
        if other is None:
            continue
        if digest is not None and digest != other:
            changed += 1
        else:
            same += 1
    return ReadComparison(
        same=same,
        changed=changed,
        new=len(set(candidate) - set(prod)),
        missing=len(set(prod) - set(candidate)),
        changed_fields=frozenset({"payload"}) if changed else frozenset(),
    )


def _canonical(record: Mapping[str, JsonValue]) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), default=str)


def compare_records(
    prod: Sequence[Mapping[str, JsonValue]], candidate: Sequence[Mapping[str, JsonValue]]
) -> ReadComparison:
    """A connector PROD's answer against the candidate's, item by item on the normalised
    record (NB-025): an equal record is ``same``; the rest is paired by its ``id`` where
    both have one (``changed``, with the names of the fields that differ), and what is
    left is ``missing`` (only PROD's) or ``new`` (only the candidate's). As NB-023's
    comparisons, minus the seal ids a connector answer does not have."""
    remaining = Counter(_canonical(r) for r in candidate)
    left: list[Mapping[str, JsonValue]] = []
    same = 0
    for record in prod:
        key = _canonical(record)
        if remaining[key] > 0:
            remaining[key] -= 1
            same += 1
        else:
            left.append(record)
    rest: list[Mapping[str, JsonValue]] = []
    for record in candidate:
        key = _canonical(record)
        if remaining[key] > 0:
            remaining[key] -= 1
            rest.append(record)
    by_id = {str(r["id"]): r for r in rest if isinstance(r.get("id"), str | int)}
    changed = missing = 0
    fields: set[str] = set()
    paired: set[str] = set()
    for record in left:
        record_id = record.get("id")
        other = by_id.get(str(record_id)) if isinstance(record_id, str | int) else None
        if other is None or str(record_id) in paired:
            missing += 1
            continue
        paired.add(str(record_id))
        changed += 1
        for name in set(record) | set(other):
            if record.get(name, _ABSENT) != other.get(name, _ABSENT):
                fields.add(_payload_name(name))
    return ReadComparison(
        same=same,
        changed=changed,
        new=len(rest) - len(paired),
        missing=missing,
        changed_fields=frozenset(fields),
    )


def _inputs(
    implementation: RequestImplementation | ForEachImplementation,
    action_id: str,
    params: ActionParams,
) -> list[Inputs] | None:
    """The inputs of each request the implementation sends (as ``DeclarativeConnector``
    renders them); ``None`` when a ``forEach`` names no list."""
    base = Inputs(
        params=params.model_dump(mode="json"),
        action_id=action_id,
        action_params_type=type(params).__name__,
    )
    if isinstance(implementation, RequestImplementation):
        return [base]
    values: JsonValue = dict(base.params or {})
    for key in implementation.for_each[1:]:
        values = values.get(key) if isinstance(values, dict) else None
    if not isinstance(values, list):
        return None
    return [replace(base, item=value, has_item=True) for value in values]


def _body_fields(rendered: RenderedRequest) -> tuple[str, ...]:
    body = rendered.body
    return tuple(sorted(body)) if isinstance(body, dict) else ()


def _render(
    broker: RequestBroker,
    compiled: CompiledDefinition,
    implementation: RequestImplementation | ForEachImplementation,
    action_id: str,
    params: ActionParams,
) -> list[RenderedRequest] | None:
    plan = compiled.connector
    runs = _inputs(implementation, action_id, params)
    if plan is None or runs is None:
        return None
    return [broker.render(implementation.request, i, base_path=plan.base_path) for i in runs]


def plan_difference(
    candidate: PlanCandidate, action_id: str, params: ActionParams
) -> tuple[bool, list[tuple[str, PlanPart]]] | None:
    """``(rendered, differences)`` for one PROD run, or ``None`` when nothing is shadowed
    (no declarative change, a script candidate: scripts have no shadow, K7). ``rendered``
    is ``False`` when the candidate could not render its requests. An action the
    candidate removed never runs here."""
    plan = candidate.compiled.connector
    prod_plan = candidate.prod_compiled.connector
    if plan is None or prod_plan is None or action_id not in candidate.actions:
        return None
    mine = plan.actions.get(action_id)
    theirs = prod_plan.actions.get(action_id)
    if not isinstance(mine, RequestImplementation | ForEachImplementation):
        return None
    if not isinstance(theirs, RequestImplementation | ForEachImplementation):
        return True, [(mine.request, PlanPart.REQUEST)]
    try:
        ours = _render(candidate.prod_broker, candidate.prod_compiled, theirs, action_id, params)
    except BrokerRefusedError:
        ours = None
    try:
        rendered = _render(candidate.broker, candidate.compiled, mine, action_id, params)
    except BrokerRefusedError:
        return False, []
    if rendered is None:
        return False, []
    if ours is None:
        return True, [(mine.request, PlanPart.REQUEST)]
    parts: list[tuple[str, PlanPart]] = []
    if mine.request != theirs.request or len(rendered) != len(ours):
        parts.append((mine.request, PlanPart.REQUEST))
        return True, parts
    spec = candidate.compiled.requests[mine.request]
    prod_spec = candidate.prod_compiled.requests[theirs.request]
    if spec.method != prod_spec.method:
        parts.append((mine.request, PlanPart.METHOD))
    if spec.path != prod_spec.path or plan.base_path != prod_plan.base_path:
        parts.append((mine.request, PlanPart.PATH_TEMPLATE))
    if any(_body_fields(a) != _body_fields(b) for a, b in zip(rendered, ours, strict=True)):
        parts.append((mine.request, PlanPart.BODY_FIELDS))
    if spec.idempotency != prod_spec.idempotency:
        parts.append((mine.request, PlanPart.IDEMPOTENCY))
    return True, parts


def changed_actions(candidate: CompiledDefinition, prod: CompiledDefinition) -> frozenset[str]:
    """The actions whose declarative implementation, or a request it sends, differs."""
    plan = candidate.connector
    prod_plan = prod.connector
    if plan is None:
        return frozenset()
    found: set[str] = set()
    for action_id, implementation in plan.actions.items():
        if not isinstance(implementation, RequestImplementation | ForEachImplementation):
            continue
        before: ActionImplementation | None = (
            prod_plan.actions.get(action_id) if prod_plan is not None else None
        )
        if before is None or before != implementation:
            found.add(action_id)
            continue
        if candidate.requests.get(implementation.request) != prod.requests.get(
            implementation.request
        ) or (prod_plan is not None and plan.base_path != prod_plan.base_path):
            found.add(action_id)
    return frozenset(found)


type RunKey = tuple[UUID, UUID, ConnectorShadowKind]
"""(candidate version, PROD version, kind)."""


class ShadowRecorder:
    """The shadows of one process: which candidates run, the counts since the last flush.

    ``_ticks`` counts the PROD ticks and calls per kernel (``intake:<source>``,
    ``requests:<source>``). A candidate error is counted, never raised, and the PROD poll,
    read, call, tick or run never depends on the shadow."""

    def __init__(self, settings: ShadowSettings | None = None, *, now: Clock | None = None) -> None:
        self.settings = settings if settings is not None else ShadowSettings()
        self._now = now
        self._reads: dict[str, ReadCandidate] = {}
        self._plans: dict[str, PlanCandidate] = {}
        self._polls: Counter[str] = Counter()
        self._read_counts: dict[RunKey, ReadCounts] = {}
        self._plan_counts: dict[RunKey, PlanCounts] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        self._notebook_reads: dict[str, NotebookReadCandidate] = {}
        self._requests: dict[str, RequestCandidate] = {}
        self._ticks: Counter[str] = Counter()
        self._in_flight: set[str] = set()
        self._acts: dict[tuple[str, str], ActPlanCandidate] = {}
        self._acts_unavailable: dict[tuple[str, str], ActPlanUnavailable] = {}

    def __repr__(self) -> str:
        return (
            f"ShadowRecorder(reads={len(self._reads)}, plans={len(self._plans)}, "
            f"notebooks={len(self._notebook_reads) + len(self._requests)})"
        )

    def set_candidates(
        self, reads: Mapping[str, ReadCandidate], plans: Mapping[str, PlanCandidate]
    ) -> None:
        for connector_id in set(self._reads) - set(reads):
            self._polls.pop(connector_id, None)
        self._reads = dict(reads)
        self._plans = dict(plans)

    def read_candidate(self, connector_id: str) -> ReadCandidate | None:
        return self._reads.get(connector_id)

    def plan_candidate(self, connector_id: str) -> PlanCandidate | None:
        return self._plans.get(connector_id)

    def after_read(
        self, source_id: str, since: datetime, started: datetime, items: Sequence[object]
    ) -> bool:
        """The intake's hook after a successful PROD read of ``source_id`` (``since`` the
        cursor, ``started`` when the PROD read began): the read shadow of a connector
        candidate (CN-021). Never raises and never waits: returns whether a candidate read
        was started. A notebook candidate gets a connector PROD's reads from
        :meth:`after_connector_read` (every caller's, the intake's too), never from here, so
        nothing is counted twice (NB-025)."""
        try:
            candidate = self._reads.get(source_id)
            if candidate is None:
                return False
            self._polls[source_id] += 1
            if self._polls[source_id] % self.settings.every != 0:
                return False
            prod = [e for e in items if isinstance(e, ConnectorEvent) and e.occurred_at < started]
            task = asyncio.get_running_loop().create_task(
                self._shadow_read(candidate, since, started, prod),
                name=f"connector-read-shadow:{source_id}",
            )
        except Exception as error:
            log.warning("connector.shadow_hook_failed", error_type=type(error).__name__)
            return False
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return True

    async def _shadow_read(
        self,
        candidate: ReadCandidate,
        since: datetime,
        started: datetime,
        prod: list[ConnectorEvent],
    ) -> None:
        key = (candidate.version_id, candidate.prod_version_id, ConnectorShadowKind.READ)
        counts = ReadCounts()
        try:
            async with asyncio.timeout(self.settings.timeout_seconds):
                raw: object = await candidate.connector.fetch_events(since)
            if not isinstance(raw, list):
                msg = "fetch_events did not return a list"
                raise TypeError(msg)
            theirs = [e for e in raw if isinstance(e, ConnectorEvent) and e.occurred_at < started]
            compared = compare_events(prod, theirs)
        except Exception as error:
            counts.errors = 1
            log.info(
                "connector.read_shadow_error",
                connector=candidate.connector_id,
                version=candidate.version,
                error_type=type(error).__name__,
            )
        else:
            counts.polls = 1
            counts.same = compared.same
            counts.changed = compared.changed
            counts.new = compared.new
            counts.missing = compared.missing
            counts.changed_fields = set(compared.changed_fields)
        self._read_counts.setdefault(key, ReadCounts()).add(counts)

    async def drain(self) -> None:
        """Wait for the candidate reads in flight (tests, shutdown)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    def observe_action(self, connector_id: str, action_id: str, params: ActionParams) -> bool:
        """The action engine's hook for one PROD run: render the candidate's requests
        next to PROD's, never send them. Never raises; returns whether it counted. A
        connector candidate of ``connector_id`` and a declarative Act notebook candidate
        of the action (NB-050) are both counted, each on its own row. NB-050c, fail
        closed: when PROD runs the action and the candidate cannot be shadowed, the run
        counts as a render error, never as nothing."""
        counted = False
        candidate = self._plans.get(connector_id)
        if candidate is not None:
            key = (candidate.version_id, candidate.prod_version_id, ConnectorShadowKind.PLAN)
            counted = self._observe(candidate, key, action_id, params)
        act = self._acts.get((connector_id, action_id))
        if act is not None and not act.script_form:
            counted = self._observe(act.as_plan(), act.key, action_id, params) or counted
        gone = self._acts_unavailable.get((connector_id, action_id))
        if gone is not None:
            log.info(
                "connector.plan_shadow_unavailable",
                connector=gone.source_id,
                version=gone.version,
                code=gone.code,
            )
            self._count_plan(gone.key, rendered=False, parts=())
            counted = True
        return counted

    def _observe(
        self, candidate: PlanCandidate, key: "RunKey", action_id: str, params: ActionParams
    ) -> bool:
        try:
            outcome = plan_difference(candidate, action_id, params)
            if outcome is None:
                return False
            rendered, parts = outcome
        except Exception as error:
            log.warning("connector.plan_shadow_failed", error_type=type(error).__name__)
            return False
        self._count_plan(key, rendered=rendered, parts=parts)
        return True

    def _count_plan(
        self, key: "RunKey", *, rendered: bool, parts: Sequence[tuple[str, PlanPart]]
    ) -> None:
        counts = self._plan_counts.setdefault(key, PlanCounts())
        counts.runs += 1
        if not rendered:
            counts.render_errors += 1
        elif not parts:
            counts.same += 1
        for part in dict.fromkeys(parts):
            counts.differing[part] += 1

    def set_act_candidates(
        self,
        candidates: Sequence[ActPlanCandidate],
        unavailable: Sequence[ActPlanUnavailable] = (),
    ) -> None:
        """The Act notebooks in TEST with a running plan shadow, set on every poll by
        whoever builds them; independent of :meth:`set_candidates`. ``unavailable``: those
        this process cannot run (NB-050c): each PROD run of their action is a render
        error on their row."""
        self._acts = {(c.source_id, c.action_id): c for c in candidates}
        self._acts_unavailable = {
            (u.source_id, u.action_id): u
            for u in unavailable
            if (u.source_id, u.action_id) not in self._acts
        }

    def act_candidate(self, source_id: str, action_id: str) -> ActPlanCandidate | None:
        return self._acts.get((source_id, action_id))

    def act_unavailable(self, source_id: str, action_id: str) -> ActPlanUnavailable | None:
        return self._acts_unavailable.get((source_id, action_id))

    def after_action(
        self,
        connector_id: str,
        action_id: str,
        params: ActionParams,
        *,
        dry_run: bool,
        answers: Mapping[str, Sequence[JsonValue]] | None = None,
        result: JsonValue = None,
    ) -> bool:
        """The action engine's hook after a PROD run (ND9): a candidate Act notebook in
        script form runs in the action sandbox on PROD's redacted answers, in a background
        task; its requests are rendered by its own read-only broker, never sent, and
        compared with PROD's. ``answers`` are PROD's answers by request name; without
        them, a declarative PROD's one request was answered with ``result`` (the run's
        redacted result, which a declarative action's answer is). Never raises and never
        waits: returns whether a plan run was started. At most one per action is in
        flight. NB-050c, fail closed: a script form without its plan run is never an empty
        shadow, it counts as a render error."""
        try:
            act = self._acts.get((connector_id, action_id))
            if act is None or not act.script_form:
                return False
            if act.planner is None:
                self._count_plan(act.key, rendered=False, parts=())
                return False
            flight = f"act:{connector_id}:{action_id}"
            if flight in self._in_flight:
                return False
            found = answers if answers is not None else prod_answers(act, result)
            work = self._shadow_plan(act, params, dry_run, found)
        except Exception as error:
            log.warning("connector.plan_shadow_failed", error_type=type(error).__name__)
            return False
        self._start(flight, work)
        return True

    async def _shadow_plan(
        self,
        act: ActPlanCandidate,
        params: ActionParams,
        dry_run: bool,
        answers: Mapping[str, Sequence[JsonValue]],
    ) -> None:
        planner = act.planner
        mine: Sequence[tuple[str, RenderedRequest]] | None = None
        try:
            if planner is not None:
                async with asyncio.timeout(self.settings.timeout_seconds):
                    mine = await planner.plan(params, dry_run=dry_run, answers=answers)
            theirs = self._prod_rendered(act, params, answers)
        except Exception as error:
            log.info(
                "connector.plan_shadow_error",
                connector=act.source_id,
                version=act.version,
                error_type=type(error).__name__,
            )
            self._count_plan(act.key, rendered=False, parts=())
            return
        if mine is None:
            self._count_plan(act.key, rendered=False, parts=())
        elif theirs is None:
            names = [name for name, _ in mine]
            same = bool(names) and set(names) == set(answers)
            parts = [] if same else [(names[0] if names else act.action_id, PlanPart.REQUEST)]
            self._count_plan(act.key, rendered=True, parts=parts)
        else:
            self._count_plan(act.key, rendered=True, parts=compare_planned(act, mine, theirs))

    @staticmethod
    def _prod_rendered(
        act: ActPlanCandidate, params: ActionParams, answers: Mapping[str, Sequence[JsonValue]]
    ) -> list[tuple[str, RenderedRequest]] | None:
        """PROD's requests, rendered again from its declarative implementation; ``None``
        for a PROD script (its requests are only known by the names it was answered)."""
        del answers
        plan = act.prod_compiled.connector
        theirs = plan.actions.get(act.action_id) if plan is not None else None
        if not isinstance(theirs, RequestImplementation | ForEachImplementation):
            return None
        found = _render(act.prod_broker, act.prod_compiled, theirs, act.action_id, params)
        return [(theirs.request, r) for r in found] if found is not None else None

    def set_notebook_candidates(
        self,
        reads: Mapping[str, "NotebookReadCandidate"],
        requests: Mapping[str, "RequestCandidate"],
    ) -> None:
        """The Bronze notebooks in TEST with a running shadow, by source id (set by
        :class:`vibesoar_worker.kernels.shadow.NotebookShadows`). Independent of
        :meth:`set_candidates`, so the activation loop never clears them."""
        for source_id in set(self._notebook_reads) - set(reads):
            self._ticks.pop(INTAKE_KERNEL + source_id, None)
        for source_id in set(self._requests) - set(requests):
            self._ticks.pop(REQUESTS_KERNEL + source_id, None)
        self._notebook_reads = dict(reads)
        self._requests = dict(requests)

    def notebook_read_candidate(self, source_id: str) -> "NotebookReadCandidate | None":
        return self._notebook_reads.get(source_id)

    def request_candidate(self, source_id: str) -> "RequestCandidate | None":
        return self._requests.get(source_id)

    def _due(self, kernel: str) -> bool:
        """Count one PROD tick or call of ``kernel``; ``True`` on every ``every``-th one
        while no candidate tick of it is in flight (K7)."""
        self._ticks[kernel] += 1
        return self._ticks[kernel] % self.settings.every == 0 and kernel not in self._in_flight

    def _start(self, kernel: str, work: Coroutine[object, object, None]) -> None:
        self._in_flight.add(kernel)
        task = asyncio.get_running_loop().create_task(work, name=f"notebook-shadow:{kernel}")
        self._tasks.add(task)

        def done(finished: asyncio.Task[None]) -> None:
            self._tasks.discard(finished)
            self._in_flight.discard(kernel)

        task.add_done_callback(done)

    def after_tick(
        self,
        source_id: str,
        operation: TickKind,
        since: datetime | None,
        started: datetime,
        items: Sequence[object],
    ) -> bool:
        """The intake's hook after a successful PROD tick of ``source_id``'s intake
        notebook, with the items it delivered (``ConnectorEvent`` for ``events``,
        ``InventoryItem`` for ``inventory``). Never raises and never waits: returns
        whether a candidate tick was started."""
        try:
            candidate = self._notebook_reads.get(source_id)
            if candidate is None:
                return False
            kernel = INTAKE_KERNEL + source_id
            if not self._due(kernel):
                return False
            if operation == "events":
                if since is None:
                    return False
                prod_events = [
                    e for e in items if isinstance(e, ConnectorEvent) and e.occurred_at < started
                ]
                work = self._shadow_events(candidate, since, started, prod_events)
            else:
                prod_items = [i for i in items if isinstance(i, InventoryItem)]
                work = self._shadow_inventory(candidate, prod_items)
            self._start(kernel, work)
        except Exception as error:
            log.warning("notebook.shadow_hook_failed", error_type=type(error).__name__)
            return False
        return True

    def after_query(
        self,
        source_id: str,
        kind: str,
        params: Mapping[str, JsonValue],
        cited: Mapping[str, str | None],
    ) -> bool:
        """The hook after a PROD answer of ``source_id``'s requests notebook: the query and
        the sealed item ids the answer cites (with their hashes where known). Never raises
        and never waits; the candidate's answer is never returned."""
        try:
            candidate = self._requests.get(source_id)
            if candidate is None:
                return False
            kernel = REQUESTS_KERNEL + source_id
            if not self._due(kernel):
                return False
            self._start(kernel, self._shadow_query(candidate, kind, dict(params), dict(cited)))
        except Exception as error:
            log.warning("notebook.shadow_hook_failed", error_type=type(error).__name__)
            return False
        return True

    def after_connector_read(
        self,
        source_id: str,
        operation: TickKind,
        since: datetime | None,
        started: datetime,
        items: Sequence[object],
        *,
        replaced: bool,
    ) -> bool:
        """The hook after a successful read of the source's connector definition in PROD
        (``ActiveConnector``, whoever called it: the intake, detection, the inventory sync).
        ``replaced``: the read is of the block the source's intake notebook replaces (its
        source block, or the connector block of a connector-only product). Such a read is a
        PROD tick for the intake notebook candidate, by the rule of :meth:`after_tick`
        (every ``every``-th, one in flight). When PROD is a notebook its reads never come
        here (the notebook's own tick reaches :meth:`after_tick`). Never raises."""
        if not replaced:
            return False
        return self.after_tick(source_id, operation, since, started, items)

    def after_connector_query(
        self,
        source_id: str,
        kind: str,
        params: Mapping[str, JsonValue],
        items: Sequence[Mapping[str, JsonValue]],
    ) -> bool:
        """The hook after a successful query of the source's connector definition in
        PROD: on every ``every``-th one, the requests notebook candidate answers the same
        kind with the same params in its own kernel and its records are compared with the
        connector's, item by item (:func:`compare_records`; a connector answer cites no
        seals). A poll counts only when both answered. Never raises, never waits; the
        candidate's answer is never returned."""
        try:
            candidate = self._requests.get(source_id)
            if candidate is None or not isinstance(candidate.answerer, NotebookRecordAnswerer):
                return False
            kernel = REQUESTS_KERNEL + source_id
            if not self._due(kernel):
                return False
            prod = [dict(i) for i in items]
            answerer = candidate.answerer

            async def compare() -> ReadComparison:
                theirs = await answerer.answer_records(kind, dict(params))
                return compare_records(prod, [dict(r) for r in theirs])

            self._start(kernel, self._counted(candidate, compare))
        except Exception as error:
            log.warning("notebook.shadow_hook_failed", error_type=type(error).__name__)
            return False
        return True

    async def _counted(
        self,
        candidate: "NotebookReadCandidate | RequestCandidate",
        compare: Callable[[], Awaitable[ReadComparison]],
    ) -> None:
        key = (candidate.version_id, candidate.prod_version_id, ConnectorShadowKind.READ)
        counts = ReadCounts()
        try:
            async with asyncio.timeout(self.settings.timeout_seconds):
                compared = await compare()
        except Exception as error:
            counts.errors = 1
            log.info(
                "notebook.shadow_error",
                notebook=candidate.notebook_id,
                version=candidate.version,
                error_type=type(error).__name__,
            )
        else:
            counts.polls = 1
            counts.same = compared.same
            counts.changed = compared.changed
            counts.new = compared.new
            counts.missing = compared.missing
            counts.changed_fields = set(compared.changed_fields)
        self._read_counts.setdefault(key, ReadCounts()).add(counts)

    async def _shadow_events(
        self,
        candidate: "NotebookReadCandidate",
        since: datetime,
        started: datetime,
        prod: list[ConnectorEvent],
    ) -> None:
        async def compare() -> ReadComparison:
            raw = await candidate.reader.read_events(since)
            theirs = [e for e in raw if isinstance(e, ConnectorEvent) and e.occurred_at < started]
            return compare_events(prod, theirs)

        await self._counted(candidate, compare)

    async def _shadow_inventory(
        self, candidate: "NotebookReadCandidate", prod: list[InventoryItem]
    ) -> None:
        async def compare() -> ReadComparison:
            raw = await candidate.reader.read_inventory()
            return compare_inventory(prod, [i for i in raw if isinstance(i, InventoryItem)])

        await self._counted(candidate, compare)

    async def _shadow_query(
        self,
        candidate: "RequestCandidate",
        kind: str,
        params: dict[str, JsonValue],
        cited: dict[str, str | None],
    ) -> None:
        async def compare() -> ReadComparison:
            return compare_refs(cited, await candidate.answerer.answer(kind, params))

        await self._counted(candidate, compare)

    def pending(self) -> tuple[dict[RunKey, ReadCounts], dict[RunKey, PlanCounts]]:
        """The counts since the last flush (taken: the recorder starts again from zero)."""
        reads, plans = self._read_counts, self._plan_counts
        self._read_counts, self._plan_counts = {}, {}
        return reads, plans

    def restore(
        self, reads: Mapping[RunKey, ReadCounts], plans: Mapping[RunKey, PlanCounts]
    ) -> None:
        """Counts a failed flush could not write go back (the database may be down)."""
        for key, read in reads.items():
            self._read_counts.setdefault(key, ReadCounts()).add(read)
        for key, plan in plans.items():
            self._plan_counts.setdefault(key, PlanCounts()).add(plan)

    async def flush(self, sessions: Sessions) -> None:
        reads, plans = self.pending()
        if not reads and not plans:
            return
        try:
            async with sessions() as session:
                for key, read in reads.items():
                    if not read.empty:
                        await self._flush_read(session, key, read)
                for key, plan in plans.items():
                    if not plan.empty:
                        await self._flush_plan(session, key, plan)
                await session.commit()
        except Exception:
            self.restore(reads, plans)
            raise

    async def _running(self, session: AsyncSession, key: RunKey) -> db.ConnectorShadowRun | None:
        """The running window of ``key``, locked. CN-020 opens the first one at deploy-test
        and ends it when the candidate leaves TEST or PROD changes."""
        version_id, prod_id, kind = key
        statement = (
            select(db.ConnectorShadowRun)
            .where(
                db.ConnectorShadowRun.version_id == version_id,
                db.ConnectorShadowRun.prod_version_id == prod_id,
                db.ConnectorShadowRun.kind == kind,
                db.ConnectorShadowRun.status == ConnectorShadowStatus.RUNNING,
            )
            .order_by(db.ConnectorShadowRun.started_at.desc())
            .limit(1)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        return (await session.execute(statement)).scalar_one_or_none()

    async def _next_window(self, session: AsyncSession, row: db.ConnectorShadowRun) -> None:
        now = (await session.execute(select(func.now()))).scalar_one()
        await session.execute(
            update(db.ConnectorShadowRun)
            .where(db.ConnectorShadowRun.id == row.id)
            .values(status=ConnectorShadowStatus.COMPLETED, ended_at=now)
            .execution_options(synchronize_session=False)
        )
        session.add(
            db.ConnectorShadowRun(
                id=uuid4(),
                version_id=row.version_id,
                prod_version_id=row.prod_version_id,
                kind=row.kind,
                status=ConnectorShadowStatus.RUNNING,
                started_at=max(now, row.started_at),
            )
        )
        await session.flush()

    async def _flush_read(self, session: AsyncSession, key: RunKey, read: ReadCounts) -> None:
        row = await self._running(session, key)
        if row is None:
            log.info("connector.shadow_dropped", kind="read", polls=read.polls)
            return
        fields = sorted(set(row.changed_fields) | read.changed_fields)[:MAX_CHANGED_FIELDS]
        polls = row.polls + read.polls
        await session.execute(
            update(db.ConnectorShadowRun)
            .where(db.ConnectorShadowRun.id == row.id)
            .values(
                polls=db.ConnectorShadowRun.polls + read.polls,
                same_count=db.ConnectorShadowRun.same_count + read.same,
                changed_count=db.ConnectorShadowRun.changed_count + read.changed,
                new_count=db.ConnectorShadowRun.new_count + read.new,
                missing_count=db.ConnectorShadowRun.missing_count + read.missing,
                error_count=db.ConnectorShadowRun.error_count + read.errors,
                changed_fields=fields,
            )
            .execution_options(synchronize_session=False)
        )
        if polls >= self.settings.min_polls:
            await self._next_window(session, row)
            log.info("connector.shadow_window_completed", kind="read", polls=polls)

    async def _flush_plan(self, session: AsyncSession, key: RunKey, plan: PlanCounts) -> None:
        row = await self._running(session, key)
        if row is None:
            log.info("connector.shadow_dropped", kind="plan", runs=plan.runs)
            return
        merged: Counter[tuple[str, PlanPart]] = Counter()
        for item in row.plan_differing:
            known = PlanDifference.model_validate(item)
            merged[known.request_name, known.part] += known.count
        merged.update(plan.differing)
        differing: list[dict[str, JsonValue]] = [
            PlanDifference(request_name=name, part=part, count=count).model_dump(mode="json")
            for (name, part), count in sorted(merged.items(), key=lambda i: (i[0][0], i[0][1]))
        ][:MAX_DIFFERENCES]
        runs = row.plan_runs + plan.runs
        await session.execute(
            update(db.ConnectorShadowRun)
            .where(db.ConnectorShadowRun.id == row.id)
            .values(
                plan_runs=db.ConnectorShadowRun.plan_runs + plan.runs,
                plan_same=db.ConnectorShadowRun.plan_same + plan.same,
                plan_render_errors=db.ConnectorShadowRun.plan_render_errors + plan.render_errors,
                plan_differing=differing,
            )
            .execution_options(synchronize_session=False)
        )
        if runs >= self.settings.plan_window_runs:
            await self._next_window(session, row)
            log.info("connector.shadow_window_completed", kind="plan", runs=runs)


_recorder: ShadowRecorder | None = None


def install(recorder: ShadowRecorder | None) -> None:
    """The recorder of this process (the activation loop installs its own; ``None`` for
    tests)."""
    global _recorder
    _recorder = recorder


def current() -> ShadowRecorder | None:
    return _recorder


def after_read(source_id: str, since: datetime, started: datetime, items: Sequence[object]) -> bool:
    """The signal intake's read shadow hook (a no-op without a recorder). Never raises."""
    recorder = _recorder
    if recorder is None:
        return False
    try:
        return recorder.after_read(source_id, since, started, items)
    except Exception as error:
        log.warning("connector.shadow_hook_failed", error_type=type(error).__name__)
        return False


def after_connector_read(
    source_id: str,
    operation: TickKind,
    since: datetime | None,
    started: datetime,
    items: Sequence[object],
    *,
    replaced: bool,
) -> bool:
    """A connector PROD read's hook for notebook candidates (a no-op without a recorder).
    Never raises."""
    recorder = _recorder
    if recorder is None:
        return False
    try:
        return recorder.after_connector_read(
            source_id, operation, since, started, items, replaced=replaced
        )
    except Exception as error:
        log.warning("notebook.shadow_hook_failed", error_type=type(error).__name__)
        return False


def after_connector_query(
    source_id: str,
    kind: str,
    params: Mapping[str, JsonValue],
    items: Sequence[Mapping[str, JsonValue]],
) -> bool:
    """A connector PROD query's hook for requests candidates (no-op without a recorder).
    Never raises."""
    recorder = _recorder
    if recorder is None:
        return False
    try:
        return recorder.after_connector_query(source_id, kind, params, items)
    except Exception as error:
        log.warning("notebook.shadow_hook_failed", error_type=type(error).__name__)
        return False


def observe_action(connector_id: str, action_id: str, params: ActionParams) -> bool:
    """The action engine's plan shadow hook (a no-op without a recorder). Never raises."""
    recorder = _recorder
    if recorder is None:
        return False
    try:
        return recorder.observe_action(connector_id, action_id, params)
    except Exception as error:
        log.warning("connector.plan_shadow_failed", error_type=type(error).__name__)
        return False


def after_action(
    connector_id: str,
    action_id: str,
    params: ActionParams,
    *,
    dry_run: bool,
    answers: Mapping[str, Sequence[JsonValue]] | None = None,
    result: JsonValue = None,
) -> bool:
    """The action engine's hook after a PROD run for a script-form Act notebook candidate
    (ND9; a no-op without a recorder). Never raises."""
    recorder = _recorder
    if recorder is None:
        return False
    try:
        return recorder.after_action(
            connector_id, action_id, params, dry_run=dry_run, answers=answers, result=result
        )
    except Exception as error:
        log.warning("connector.plan_shadow_failed", error_type=type(error).__name__)
        return False


def after_tick(
    source_id: str,
    operation: TickKind,
    since: datetime | None,
    started: datetime,
    items: Sequence[object],
) -> bool:
    """The intake's read shadow hook for a Bronze intake notebook (a no-op without a
    recorder). Never raises."""
    recorder = _recorder
    if recorder is None:
        return False
    try:
        return recorder.after_tick(source_id, operation, since, started, items)
    except Exception as error:
        log.warning("notebook.shadow_hook_failed", error_type=type(error).__name__)
        return False


def after_query(
    source_id: str, kind: str, params: Mapping[str, JsonValue], cited: Mapping[str, str | None]
) -> bool:
    """The request shadow hook after a PROD answer (a no-op without a recorder). Never
    raises."""
    recorder = _recorder
    if recorder is None:
        return False
    try:
        return recorder.after_query(source_id, kind, params, cited)
    except Exception as error:
        log.warning("notebook.shadow_hook_failed", error_type=type(error).__name__)
        return False


async def drain() -> None:
    recorder = _recorder
    if recorder is not None:
        await recorder.drain()


__all__ = [
    "ACT_PREFIX",
    "INTAKE_KERNEL",
    "MIN_EVERY",
    "REQUESTS_KERNEL",
    "ActPlanCandidate",
    "ActPlanUnavailable",
    "NotebookAnswerer",
    "NotebookPlanner",
    "NotebookReadCandidate",
    "NotebookReader",
    "PlanCandidate",
    "PlanCounts",
    "ReadCandidate",
    "ReadComparison",
    "ReadCounts",
    "ReadRecord",
    "RequestCandidate",
    "ShadowRecorder",
    "ShadowSettings",
    "TickKind",
    "act_notebook_of",
    "act_plan_rows",
    "after_action",
    "after_query",
    "after_read",
    "after_tick",
    "changed_actions",
    "compare_events",
    "compare_inventory",
    "compare_planned",
    "compare_refs",
    "current",
    "drain",
    "install",
    "note_read",
    "observe_action",
    "plan_difference",
    "prod_answers",
    "recording_read",
]
