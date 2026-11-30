"""Notebook canaries: a round after every switch of a Bronze or Act notebook version
(NB-024, NB-037c; ADR 0021 sections 6 and 9, the backlog's gate per kind).

**When.** NB-015 records every switch of a notebook version in the outbox:
``notebook.promoted_to_prod`` (``version``), ``notebook.rolled_back`` (``toVersion``) and
``notebook.baseline_activated`` (``version``, the shipped baseline on a fresh database).
Each switch of a Bronze notebook (``bronze_intake``, ``bronze_requests``) or an Act
notebook (``act``; NB-015 stores all three as the connector version chain
``<capability>--<stem>``) gets **one round** within
``VIBESOAR_CANARY_CONNECTOR_LOOKBACK_MINUTES`` and while PROD still runs that version,
from the canary watcher (``vibesoar.canary.watch``). The round is one outbox event
``notebook.canaries_run`` (one audit record, no work item, so no activity entry) that
names the switch by its ``activationId``; a switch with such an event has had its round.

**What a round runs.**

- **An intake notebook** (``bronze-<source>``): after a promotion or a rollback, the
  canaries of every flow whose ``sourceId`` is the source, for the flow version PROD runs
  (as CN-024 does for a connector switch). Their path includes ``bronze_sealed``: the
  injected item sealed by the broker with the hash the intake read, and its outcome. The
  round lists their run ids; they judge the notebook version, never the flow's.
- **A requests notebook** (``bronze-<source>-requests``): **one canary query**
  (``request_answered``) on a canary entity. The query kind is the first of the
  notebook's query kinds (sorted) whose example params (the mock world's
  ``EXAMPLE_QUERIES``) can be turned into params naming canary entities only: every demo
  entity replaced by its canary entity (``device:canary-ws-01``, ``canary-ws-user``,
  ``198.51.100.250``, ...), validated by the kind's params model. A notebook without
  such a kind is ``no_canary_entity`` and never fails. The query is one ``query`` tick of
  the notebook's kernel (``requests:<source>``) through this worker's kernel host,
  wherever the lease is (NB-014), so it takes exactly PROD's path: the broker seals every
  fetched item (step ``request``) before the kernel sees it. It passes when the notebook
  answers, cites only items its tick fetched, every record fits the kind's result model
  (CG8) and every cited item is sealed in Bronze with step ``request``. The product's
  own "not found" of the canary entity passes too (``entity_unknown``: the notebook's
  request was refused with ``product_refused``). The channel carries the code only, so
  a credential the product rejects (also ``product_refused``) is not caught here: the
  broker-direct health check and the topology probe catch it (ND7).
- **An Act notebook** (``act-<source>-<action>``, NB-037c): CN-024's **dry-run canary** of
  its action on a canary entity, through the Act version this worker's PROD runtime runs
  (:mod:`vibesoar_worker.canary.acts`): ``dryRunOnly``, the action's outcome in
  ``actions`` as a connector round records it. A failing canary degrades the version at
  once (``failedActions``); what CN-024 calls a round that cannot run (no instance, the
  version's files) is ``error``.

**A failure marks the version degraded** at once (``connector_versions.status``
``degraded``, ``degraded_at``; one ``notebook.degraded`` event with ``source: canary``,
the failing query kind or the flow canary run, and the version's justification). Only an
``in_prod`` version is degraded and nothing recovers it automatically: a platform admin
rolls back (NB-015).

**A version this worker does not load fails** (NB-026). Before anything else the round
asks this worker's notebook runtime (``vibesoar_worker.connectors.notebooks``) whether it
runs the switched-to version. While it does not, the round waits for a later watch; once
:data:`LOAD_GRACE` (5 minutes) after the switch it still does not, the round fails with
``not_loaded:<code>`` (``record_pending``, a load refusal such as ``hash_mismatch``,
``other_version_running`` when an earlier version keeps running, or ``not_loaded``), the
version is degraded (``notLoaded`` in the event; rollback offered) and no flow canary
starts. That is the version's own fault, never an outage: without it, every read of the
source fails with ``connector_unavailable`` and LR-4's outage check would call each flow
canary an ``error``, which degrades nothing. A worker without a kernel host, or with
the notebooks of ``capabilities/`` (``notebooks-baseline``), does not judge.

A round that cannot run is ``error`` and degrades nothing: no kernel
host in this worker, the kernel not reachable or busy, the product unavailable (a broker
``unavailable``, ``timeout``, ``rate_limited`` or ``circuit_open`` the notebook raised; the
canary never knocks a version over for an outage, LR-4), or a stored value that does not
verify.

Events and logs carry notebook ids, versions, query kinds, outcome and reason codes,
counts and run ids; never a parameter, a record or a cited value.
"""

import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Final, Protocol

import structlog
from knots.connector.protocol import BROKER_UNAVAILABLE
from knots.protocol import TickOperation
from pydantic import JsonValue, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk.content import DefinitionRefusedError, resolve_query_kind
from vibesoar_connector_sdk.content.notebooks import kinds_for
from vibesoar_connector_sdk.kinds import QueryKind
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_connectors_mock.examples import EXAMPLE_QUERIES
from vibesoar_contracts.connector_content import ConnectorRunStatus, ConnectorVersionStatus
from vibesoar_contracts.content_tests import CanaryTrigger
from vibesoar_contracts.layers import BronzeStep
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_BASELINE_ACTIVATED,
    AUDIT_NOTEBOOK_DEGRADED,
    AUDIT_NOTEBOOK_PROMOTED_TO_PROD,
    AUDIT_NOTEBOOK_ROLLED_BACK,
    NotebookKind,
    kind_of_stem,
)
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy.testing import canary_lookalike
from vibesoar_worker.canary.acts import CANNOT_RUN, ActResolver, RuntimeActs, act_canary
from vibesoar_worker.canary.connectors import (
    AUDIT_NOTEBOOK_CANARIES,
    FLOW_TRIGGERS,
    ActionCanary,
    FlowCanaryStarter,
    FlowsBusy,
    Outcome,
    SwitchKind,
    canary_value,
    no_flows,
    prod_row,
    stored_compiled,
)
from vibesoar_worker.connectors.notebooks import NAMESPACES, act_of_stem
from vibesoar_worker.kernels.tick import Query, TickOutcome, TickRequest, TickStatus

log = structlog.get_logger("vibesoar.canary.notebooks")

Clock = Callable[[], datetime]

VERSION_AGGREGATE: Final = "notebook_version"
"""NB-015's aggregate of a notebook version: ``<capability>/<stem>:<version>``."""
CANARY_SOURCE: Final = "canary"
STORAGE_SEPARATOR: Final = "--"
"""NB-015's connector id of a Bronze notebook chain: ``<capability>--<stem>``."""
REQUEST_SUFFIX: Final = "-requests"
BRONZE_KINDS: Final = frozenset({NotebookKind.BRONZE_INTAKE, NotebookKind.BRONZE_REQUESTS})
ROUND_KINDS: Final = BRONZE_KINDS | {NotebookKind.ACT}
"""The kinds whose switches get a round here (stored as ``<capability>--<stem>`` chains);
the others' versions are flow versions with flow canaries (``service``, NB-037)."""
SWITCH_EVENTS: Final[Mapping[str, SwitchKind]] = {
    AUDIT_NOTEBOOK_PROMOTED_TO_PROD: SwitchKind.PROMOTION,
    AUDIT_NOTEBOOK_ROLLED_BACK: SwitchKind.ROLLBACK,
    AUDIT_NOTEBOOK_BASELINE_ACTIVATED: SwitchKind.BASELINE,
}
PRODUCT_REFUSED: Final = "product_refused"
"""The broker's code of a product's own refusal of a request (``error_code``): for a
canary entity, the product's "not found"."""
NOT_SEALED: Final = "not_sealed"
NO_KERNEL_HOST: Final = "no_kernel_host"
COMPILED_REFUSED: Final = "compiled_refused"
NOT_LOADED: Final = "not_loaded"
"""The switched-to version does not run in this worker (``not_loaded:<code>``)."""
OTHER_VERSION_RUNNING: Final = "other_version_running"
LOAD_GRACE: Final = timedelta(minutes=5)
"""How long after a switch this worker may still not run the version: the runtime's poll,
and the audit writer chaining the switch's record (``record_pending``)."""


class RequestOutcome(StrEnum):
    REQUEST_ANSWERED = "request_answered"
    """The notebook answered the canary query from sealed items only, records valid."""
    ENTITY_UNKNOWN = "entity_unknown"
    """The product refused the canary entity with its own answer (``product_refused``:
    the product does not know ``device:canary-ws-01``); passes, as for action canaries."""
    NO_CANARY_ENTITY = "no_canary_entity"
    """No query kind of the notebook takes a canary entity: not run (never a failure)."""
    FAILED = "failed"
    ERROR = "error"
    """The canary could not run (no host, kernel unavailable, product outage)."""


@dataclass(frozen=True)
class RequestCanary:
    query_kind: str | None
    outcome: RequestOutcome
    code: str | None = None
    records: int = 0
    refs: int = 0

    def as_json(self) -> dict[str, JsonValue]:
        return {
            "queryKind": self.query_kind,
            "outcome": self.outcome.value,
            "code": self.code,
            "records": self.records,
            "refs": self.refs,
        }


@dataclass(frozen=True)
class NotebookSwitch:
    """One switch of a Bronze notebook version that wants its round."""

    notebook_id: str
    kind: NotebookKind
    version: int
    switch: SwitchKind
    activation_id: str
    occurred_at: datetime

    @property
    def stem(self) -> str:
        return self.notebook_id.partition("/")[2]

    @property
    def storage_id(self) -> str:
        capability, _, stem = self.notebook_id.partition("/")
        return f"{capability}{STORAGE_SEPARATOR}{stem}"

    @property
    def source_id(self) -> str:
        if self.kind is NotebookKind.ACT:
            act = act_of_stem(self.stem)
            return act[0] if act is not None else ""
        return self.stem.removeprefix("bronze-").removesuffix(REQUEST_SUFFIX)

    @property
    def action_id(self) -> str | None:
        """The action of an Act notebook (ND15), ``None`` for a Bronze notebook."""
        act = act_of_stem(self.stem) if self.kind is NotebookKind.ACT else None
        return act[1] if act is not None else None

    @property
    def kernel_id(self) -> str:
        prefix = "requests" if self.kind is NotebookKind.BRONZE_REQUESTS else "intake"
        return f"{prefix}:{self.source_id}"


@dataclass
class NotebookRound:
    switch: NotebookSwitch
    status: ConnectorRunStatus
    requests: list[RequestCanary] = field(default_factory=list)
    actions: list[ActionCanary] = field(default_factory=list)
    """An Act notebook's dry-run canary (NB-037c), as a connector round records it."""
    flow_run_ids: list[str] = field(default_factory=list)
    degraded: bool = False
    error: str | None = None


class TickAsker(Protocol):
    """One tick of a kernel, wherever its lease is; ``None`` without a kernel host."""

    async def __call__(self, kernel_id: str, request: TickRequest) -> TickOutcome | None: ...


class LoadCheck(Protocol):
    """Why this worker does not run ``version`` of ``kernel_id``; ``None`` when it does, or
    when this worker has nothing to judge by."""

    def __call__(self, kernel_id: str, version: int) -> str | None: ...


def runtime_load(kernel_id: str, version: int) -> str | None:
    """This worker's notebook runtime (PROD's notebooks, with a kernel host that keeps it
    polled): ``None`` when it runs ``version``; else ``other_version_running`` while an
    earlier version keeps running, the runtime's code for the kernel (``record_pending``, a
    load refusal), or ``not_loaded``."""
    from vibesoar_worker.connectors import notebooks as runtime_module
    from vibesoar_worker.kernels.host import current as host_current

    runtime = runtime_module.current()
    if runtime is None or runtime.mode != "prod" or host_current() is None:
        return None
    loaded = runtime.loaded.get(kernel_id)
    if loaded is not None:
        return None if loaded.version == version else OTHER_VERSION_RUNNING
    return runtime.refused.get(kernel_id, NOT_LOADED)


async def host_tick(kernel_id: str, request: TickRequest) -> TickOutcome | None:
    """Through this worker's kernel host (NB-014), as PROD's callers do."""
    from vibesoar_worker.kernels.host import current

    host = current()
    if host is None:
        return None
    return await host.tick(kernel_id, request)


def _strings(value: JsonValue) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for item in value for s in _strings(item)]
    if isinstance(value, dict):
        return [s for item in value.values() for s in _strings(item)]
    return []


def canary_target(value: str) -> bool:
    """Whether a param value names a canary entity: an entity id, a bare key or an address
    in the canary format (``vibesoar_policy.testing.canary_lookalike``)."""
    return any(canary_lookalike(candidate) for candidate in (value, f"ip:{value}", f"x:{value}"))


def query_kind_of(compiled: CompiledDefinition, source_id: str, name: str) -> QueryKind | None:
    found = resolve_query_kind(compiled, name, kinds_for(NAMESPACES.get(source_id, frozenset())))
    return found if isinstance(found, QueryKind) else None


def canary_query(
    compiled: CompiledDefinition, source_id: str
) -> tuple[QueryKind, dict[str, JsonValue]] | None:
    """The canary query of a requests notebook: its first query kind (sorted) whose example
    params name canary entities only once replaced, validated by the kind's params model;
    ``None`` when no kind takes a canary entity."""
    plan = compiled.connector
    if plan is None:
        return None
    for name in sorted(plan.queries):
        example = EXAMPLE_QUERIES.get((source_id, name))
        kind = query_kind_of(compiled, source_id, name)
        if example is None or kind is None or kind.tier0:
            continue
        raw = canary_value(None, dict(example))
        if not isinstance(raw, dict):
            continue
        values = _strings(raw)
        if not values or not all(canary_target(v) for v in values):
            continue
        try:
            kind.params_model.model_validate(raw)
        except ValidationError:
            continue
        return kind, raw
    return None


async def _sealed_requests(session: AsyncSession, refs: Sequence[str]) -> int:
    """How many of ``refs`` are sealed in Bronze with step ``request``."""
    ids: list[uuid.UUID] = []
    for ref in refs:
        try:
            ids.append(uuid.UUID(ref))
        except ValueError:
            continue
    if not ids:
        return 0
    found = await session.scalars(
        select(db.BronzeEvent.id)
        .where(db.BronzeEvent.id.in_(ids), db.BronzeEvent.step == BronzeStep.REQUEST)
        .distinct()
    )
    return len(set(found))


def judge(
    kind: QueryKind, outcome: TickOutcome | None
) -> tuple[RequestOutcome, str | None, int, list[str]]:
    """The tick's verdict before the seals are looked up: outcome, code, records, refs.
    A broker that is unavailable is the product's outage (``error``), never the
    notebook's failure."""
    if outcome is None:
        return RequestOutcome.ERROR, NO_KERNEL_HOST, 0, []
    if outcome.status is TickStatus.NOT_RUN:
        code = outcome.code.value if outcome.code is not None else "not_run"
        return RequestOutcome.ERROR, code, 0, []
    if outcome.status is TickStatus.FAILED:
        code = outcome.error.code if outcome.error is not None else "notebook_error"
        if code in BROKER_UNAVAILABLE:
            return RequestOutcome.ERROR, code, 0, []
        if code == PRODUCT_REFUSED:
            return RequestOutcome.ENTITY_UNKNOWN, code, 0, []
        return RequestOutcome.FAILED, code, 0, []
    answer = outcome.answer
    if answer is None:
        return RequestOutcome.FAILED, "answer_missing", 0, []
    refs = list(dict.fromkeys(answer.refs))
    if not set(refs) <= set(outcome.fetched):
        return RequestOutcome.FAILED, "answer_ref_unknown", len(answer.records), refs
    model = kind.result_model
    if model is not None:
        for record in answer.records:
            try:
                model.model_validate(record)
            except ValidationError:
                return RequestOutcome.FAILED, "record_invalid", len(answer.records), refs
    return RequestOutcome.REQUEST_ANSWERED, None, len(answer.records), refs


async def switches(session: AsyncSession, since: datetime) -> list[NotebookSwitch]:
    """The Bronze notebook switches recorded since ``since`` that have no round yet."""
    events = await session.scalars(
        select(db.OutboxEvent)
        .where(
            db.OutboxEvent.event_type.in_(sorted(SWITCH_EVENTS)),
            db.OutboxEvent.occurred_at >= since,
        )
        .order_by(db.OutboxEvent.occurred_at, db.OutboxEvent.id)
        .limit(500)
    )
    found: list[NotebookSwitch] = []
    for event in events:
        switch = SWITCH_EVENTS[event.event_type]
        notebook_id = event.payload.get("notebookId")
        number = event.payload.get("toVersion" if switch is SwitchKind.ROLLBACK else "version")
        activation = event.payload.get("activationId")
        if (
            not isinstance(notebook_id, str)
            or not isinstance(number, int)
            or not isinstance(activation, str)
        ):
            continue
        stem = notebook_id.partition("/")[2]
        kind = kind_of_stem(stem)
        if kind not in ROUND_KINDS or kind is None:
            continue
        if kind is NotebookKind.ACT and act_of_stem(stem) is None:
            continue
        found.append(
            NotebookSwitch(notebook_id, kind, number, switch, activation, event.occurred_at)
        )
    if not found:
        return []
    done = set(
        await session.scalars(
            select(db.OutboxEvent.payload["activationId"].astext).where(
                db.OutboxEvent.event_type == AUDIT_NOTEBOOK_CANARIES,
                db.OutboxEvent.occurred_at >= since,
            )
        )
    )
    return [s for s in found if s.activation_id not in done]


def is_notebook_storage(connector_id: str) -> bool:
    """Whether a connector version chain is a Bronze or Act notebook's (NB-015)."""
    _capability, separator, stem = connector_id.partition(STORAGE_SEPARATOR)
    return bool(separator) and kind_of_stem(stem) in ROUND_KINDS


def notebook_of_storage(connector_id: str) -> tuple[str, NotebookKind] | None:
    capability, separator, stem = connector_id.partition(STORAGE_SEPARATOR)
    kind = kind_of_stem(stem)
    if not separator or kind not in ROUND_KINDS or kind is None:
        return None
    return f"{capability}/{stem}", kind


async def degrade_notebook(
    session: AsyncSession,
    connector_id: str,
    version: int,
    now: datetime,
    *,
    activation_id: str,
    failed_queries: Sequence[str] = (),
    failed_actions: Sequence[str] = (),
    flow_run_id: str | None = None,
    not_loaded: str | None = None,
) -> bool:
    """Mark the notebook version ``degraded`` after a failing canary: one
    ``notebook.degraded`` event (``source: canary``) with its justification. ``False``
    when PROD no longer runs it as ``in_prod``. ``failed_actions``: an Act notebook's
    failed action canary (``failedActions``, as ``connector.degraded`` names it)."""
    found = notebook_of_storage(connector_id)
    row = await prod_row(session, connector_id, version, lock=True)
    if found is None or row is None or row.status is not ConnectorVersionStatus.IN_PROD:
        return False
    notebook_id, kind = found
    row.status = ConnectorVersionStatus.DEGRADED
    row.degraded_at = now
    await session.flush()
    payload: dict[str, JsonValue] = {
        "notebookId": notebook_id,
        "kind": kind.value,
        "version": version,
        "commitSha": row.commit_sha,
        "notebookSha256": row.content_sha256,
        "author": row.author_id,
        "reason": "canary_failed",
        "source": CANARY_SOURCE,
        "activationId": activation_id,
        "failedQueries": list(failed_queries),
        "canaryRunId": flow_run_id,
    }
    if kind is NotebookKind.ACT:
        payload["failedActions"] = list(failed_actions)
    if not_loaded is not None:
        payload["notLoaded"] = not_loaded
    if row.justification is not None:
        payload["justification"] = row.justification
    session.add(
        db.OutboxEvent(
            event_type=AUDIT_NOTEBOOK_DEGRADED,
            aggregate_type=VERSION_AGGREGATE,
            aggregate_id=f"{notebook_id}:{version}",
            actor_id=None,
            payload=payload,
        )
    )
    await session.flush()
    log.warning(
        "notebook version degraded by a canary",
        notebook=notebook_id,
        version=version,
        failed_queries=len(failed_queries),
        failed_actions=len(failed_actions),
        flow_run=flow_run_id,
        not_loaded=not_loaded,
    )
    return True


def emit_round(session: AsyncSession, result: NotebookRound) -> None:
    """The round's audit event. An Act round records its action canaries as
    ``connector.canaries_run`` records a connector's (CN-024)."""
    switch = result.switch
    payload: dict[str, JsonValue] = {
        "notebookId": switch.notebook_id,
        "kind": switch.kind.value,
        "version": switch.version,
        "connectorId": switch.storage_id,
        "activationId": switch.activation_id,
        "switch": switch.switch.value,
        "status": result.status.value,
        "requests": [r.as_json() for r in result.requests],
        "flowRunIds": list(result.flow_run_ids),
        "degraded": result.degraded,
        "error": result.error,
    }
    if switch.kind is NotebookKind.ACT:
        payload["actionId"] = switch.action_id
        payload["dryRunOnly"] = True
        payload["actions"] = [a.as_json() for a in result.actions]
    session.add(
        db.OutboxEvent(
            event_type=AUDIT_NOTEBOOK_CANARIES,
            aggregate_type=VERSION_AGGREGATE,
            aggregate_id=f"{switch.notebook_id}:{switch.version}",
            actor_id=None,
            payload=payload,
        )
    )


def _now() -> datetime:
    return datetime.now(UTC)


def verify_stored(row: db.ConnectorVersion, source_id: str) -> CompiledDefinition | None:
    """The stored value verified against its hash and today's kinds and guardrails, with
    the source's namespaces (as the worker's notebook runtime loads it)."""
    from vibesoar_connector_sdk.content import verify_compiled
    from vibesoar_worker.connectors.replay import stored_compiled

    data = stored_compiled(row)
    if data is None or row.compiled_sha256 is None:
        return None
    try:
        return verify_compiled(
            data,
            row.compiled_sha256,
            kinds=kinds_for(NAMESPACES.get(source_id, frozenset())),
        )
    except DefinitionRefusedError:
        return None


class NotebookCanaries:
    """Rounds of notebook canaries: :meth:`due` finds the switches, :meth:`run` runs one."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        *,
        flows: FlowCanaryStarter = no_flows,
        ask: TickAsker = host_tick,
        lookback: timedelta = timedelta(hours=6),
        now: Clock = _now,
        loads: LoadCheck = runtime_load,
        acts: ActResolver | None = None,
    ) -> None:
        """``acts``: the Act versions PROD runs (default: this worker's notebook runtime,
        :class:`vibesoar_worker.canary.acts.RuntimeActs`)."""
        self.sessions = sessions
        self._flows = flows
        self._ask = ask
        self._loads = loads
        self._acts: ActResolver = acts if acts is not None else RuntimeActs()
        self._lookback = lookback
        self._now = now

    async def due(self) -> list[NotebookSwitch]:
        since = self._now() - self._lookback
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            return await switches(session, since)

    async def run_due(self) -> list[NotebookRound]:
        """Run the due rounds; one broken round never holds up the others."""
        rounds: list[NotebookRound] = []
        for switch in await self.due():
            try:
                found = await self.run(switch)
            except Exception as error:
                log.error(
                    "notebook canary round not run",
                    notebook=switch.notebook_id,
                    version=switch.version,
                    error=type(error).__name__,
                )
                continue
            if found is not None:
                rounds.append(found)
        return rounds

    async def run(self, switch: NotebookSwitch) -> NotebookRound | None:
        """One round for ``switch``; ``None`` when PROD no longer runs its version, while
        this worker does not run it yet (within :data:`LOAD_GRACE`), or when a canary of a
        flow of its source is still running (``FlowsBusy``): the switch stays due and the
        round runs on a later watch (NB-026). An Act version is verified as the runtime
        verifies one, without source namespaces."""
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            row = await prod_row(session, switch.storage_id, switch.version)
            if row is None:
                return None
            if switch.kind is NotebookKind.ACT:
                verified = row.compiled_sha256 if stored_compiled(row) is not None else None
            else:
                compiled = verify_stored(row, switch.source_id)
        if switch.kind is NotebookKind.ACT:
            return await self._act_round(switch, verified)
        not_loaded = self._loads(switch.kernel_id, switch.version) if compiled is not None else None
        if not_loaded is not None and self._now() - switch.occurred_at < LOAD_GRACE:
            log.info(
                "notebook canary round waits for the version to load",
                notebook=switch.notebook_id,
                version=switch.version,
                code=not_loaded,
            )
            return None
        if not_loaded is not None:
            return await self._not_loaded(switch, not_loaded)
        result = NotebookRound(switch, ConnectorRunStatus.PASSED)
        trigger: CanaryTrigger | None = FLOW_TRIGGERS.get(switch.switch)
        if (
            compiled is not None
            and switch.kind is NotebookKind.BRONZE_INTAKE
            and trigger is not None
        ):
            try:
                result.flow_run_ids = await self._flows(switch.source_id, trigger)
            except FlowsBusy as busy:
                log.info(
                    "notebook canary round waits for a running flow canary",
                    notebook=switch.notebook_id,
                    version=switch.version,
                    flows=len(busy.flow_ids),
                )
                return None
        if compiled is None:
            result.status, result.error = ConnectorRunStatus.ERROR, COMPILED_REFUSED
        elif switch.kind is NotebookKind.BRONZE_REQUESTS:
            result.requests = [await self._request(switch, compiled)]
        failed = [r.query_kind or "" for r in result.requests if r.outcome is RequestOutcome.FAILED]
        if failed:
            result.status = ConnectorRunStatus.FAILED
        elif result.status is ConnectorRunStatus.PASSED and any(
            r.outcome is RequestOutcome.ERROR for r in result.requests
        ):
            result.status = ConnectorRunStatus.ERROR
            result.error = next(r.code for r in result.requests if r.code is not None)
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            if failed:
                result.degraded = await degrade_notebook(
                    session,
                    switch.storage_id,
                    switch.version,
                    self._now(),
                    activation_id=switch.activation_id,
                    failed_queries=failed,
                )
            emit_round(session, result)
        log.info(
            "notebook canary round",
            notebook=switch.notebook_id,
            version=switch.version,
            switch=switch.switch.value,
            status=result.status.value,
            requests=len(result.requests),
            flow_runs=len(result.flow_run_ids),
            degraded=result.degraded,
        )
        return result

    async def _act_round(
        self, switch: NotebookSwitch, compiled_sha256: str | None
    ) -> NotebookRound | None:
        """An Act notebook's round (NB-037c): CN-024's dry-run canary of its action through
        the Act version PROD runs. ``compiled_sha256``: the stored value's, verified, or
        ``None`` when it does not verify (``error``). ``None`` while this worker's PROD
        runtime does not run the version yet (within :data:`LOAD_GRACE`): the switch stays
        due; past it the round fails (NB-026). A runtime running other compiled code is
        never judged as the switched-to version, and an Act version without a broker
        fails, as in CN-024."""
        action_id = switch.action_id or ""
        result = NotebookRound(switch, ConnectorRunStatus.PASSED)
        if compiled_sha256 is None:
            result.status, result.error = ConnectorRunStatus.ERROR, COMPILED_REFUSED
        else:
            target = await self._acts(switch.source_id, action_id, switch.version)
            if not isinstance(target, str) and target.compiled_sha256 != compiled_sha256:
                target = OTHER_VERSION_RUNNING
            if isinstance(target, str) and target in CANNOT_RUN:
                result.status, result.error = ConnectorRunStatus.ERROR, target
            elif isinstance(target, str):
                if self._now() - switch.occurred_at < LOAD_GRACE:
                    log.info(
                        "act canary round waits for the version to load",
                        notebook=switch.notebook_id,
                        version=switch.version,
                        code=target,
                    )
                    return None
                return await self._not_loaded(switch, target)
            elif isinstance(target.executor, str):
                result.actions = [ActionCanary(action_id, Outcome.FAILED, target.executor)]
            else:
                key = f"canary:{switch.activation_id}:{action_id}"[:100]
                result.actions = [await act_canary(target.executor, action_id, key)]
        failed = [a.action_id for a in result.actions if a.outcome is Outcome.FAILED]
        if failed:
            result.status = ConnectorRunStatus.FAILED
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            if failed:
                result.degraded = await degrade_notebook(
                    session,
                    switch.storage_id,
                    switch.version,
                    self._now(),
                    activation_id=switch.activation_id,
                    failed_actions=failed,
                )
            emit_round(session, result)
        log.info(
            "act canary round",
            notebook=switch.notebook_id,
            version=switch.version,
            switch=switch.switch.value,
            status=result.status.value,
            outcomes=[a.outcome.value for a in result.actions],
            degraded=result.degraded,
        )
        return result

    async def _not_loaded(self, switch: NotebookSwitch, code: str) -> NotebookRound:
        """The round of a version this worker does not run past the grace: failed, the
        version degraded, no flow canary and no query (the version's fault, not an outage)."""
        error = f"{NOT_LOADED}:{code}"
        result = NotebookRound(switch, ConnectorRunStatus.FAILED, error=error)
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            result.degraded = await degrade_notebook(
                session,
                switch.storage_id,
                switch.version,
                self._now(),
                activation_id=switch.activation_id,
                not_loaded=code,
            )
            emit_round(session, result)
        log.warning(
            "notebook canary round: the version does not load",
            notebook=switch.notebook_id,
            version=switch.version,
            switch=switch.switch.value,
            code=code,
            degraded=result.degraded,
        )
        return result

    async def _request(self, switch: NotebookSwitch, compiled: CompiledDefinition) -> RequestCanary:
        """The canary query through the kernel host. The host never raises for a kernel,
        so an exception is a bug: the request's ``error``."""
        found = canary_query(compiled, switch.source_id)
        if found is None:
            return RequestCanary(None, RequestOutcome.NO_CANARY_ENTITY)
        kind, params = found
        request = TickRequest(TickOperation.QUERY, query=Query(kind.name, params))
        try:
            outcome = await self._ask(switch.kernel_id, request)
        except Exception as error:
            return RequestCanary(kind.name, RequestOutcome.ERROR, type(error).__name__)
        verdict, code, records, refs = judge(kind, outcome)
        if verdict is RequestOutcome.REQUEST_ANSWERED and refs:
            async with self.sessions() as session, session.begin():
                await apply_system_scope(session)
                sealed = await _sealed_requests(session, refs)
            if sealed < len(refs):
                verdict, code = RequestOutcome.FAILED, NOT_SEALED
        return RequestCanary(kind.name, verdict, code, records, len(refs))


__all__ = [
    "AUDIT_NOTEBOOK_CANARIES",
    "ROUND_KINDS",
    "NotebookCanaries",
    "NotebookRound",
    "NotebookSwitch",
    "RequestCanary",
    "RequestOutcome",
    "TickAsker",
    "canary_query",
    "canary_target",
    "degrade_notebook",
    "host_tick",
    "is_notebook_storage",
    "judge",
    "notebook_of_storage",
    "switches",
    "verify_stored",
]
