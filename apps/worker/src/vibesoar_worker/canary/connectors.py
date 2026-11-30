"""Connector canaries: a round after every switch of a connector version (ADR 0018 section
5 step 9, CN-024).

**When.** CN-020 records every switch in the outbox: ``connector.promoted_to_prod``
(``version``), ``connector.rolled_back`` (``toVersion``) and, on the first start,
``connector.baseline_activated`` (``version`` 1). Each one, within
``VIBESOAR_CANARY_CONNECTOR_LOOKBACK_MINUTES`` and while PROD still runs that version, gets
**one round**, from the canary watcher (``vibesoar.canary.watch``, every 10 s). The round
is recorded as one outbox event ``connector.canaries_run`` (one audit record, no work
item, so no activity entry) that names the switch by its ``activationId``; a switch with
such an event has had its round. Nothing here reads CN-021's loader: the round builds the
version from its stored compiled value, as any process does before loading it.

**What a round runs.**

1. **One dry-run canary per action** of the version, on a canary entity
   (``device:canary-ws-01``, ``user:canary-ws-user``, ``ip:198.51.100.250``, ...). The
   params are generated from the action's kind (:func:`canary_params`): the kind's example
   params with every demo entity replaced by its canary entity and every free text by a
   canary note, validated by the kind's params model; every target must have the canary
   format (``vibesoar_policy.testing.canary_lookalike``), or the action has no canary
   (``no_canary_entity``: today ``firewall.update_policy``, whose targets are rules of the
   demo firewall, and ``sandbox.submit_file``, whose target is a file hash). The call is
   the version's own: its compiled value verified against its hash and today's
   guardrails, a ``RequestBroker`` on the instance of the resolver (K9), the requests its
   purity proof covered as proven (the baseline's, or the passed ``read_purity`` runs of
   this compiled hash), ``dry_run=True`` and ``run_marks(testing=True)``, so the broker
   refuses every write but a proven native dry run (CG7, CG14). **Canaries only ever run
   dry.** A canary passes when the product answers the dry run (``would_act``) or refuses
   the canary entity with its own answer: unknown (``entity_unknown``, HTTP 404 with the
   product's error code, or a script's refusal ``not_found`` after its lookup found no
   such object, CN-031) or not to be acted on (``entity_refused``, HTTP 403 ``refused``:
   FortiGate never blocks an internal address). Anything else fails it: a broker refusal,
   a rejected token, refused params, an outage, a timeout, an invalid answer.
2. **The canaries of every flow whose source the definition serves** (a flow canary of
   ``definitions.yaml`` whose ``sourceId`` is the connector), after a promotion or a
   rollback, for the flow version PROD runs, unless one of that flow is running already.
   They run as every flow canary does (``CanaryRunner``), with the switch's trigger; the
   round lists their run ids. After the baseline activation (version 1 is byte for byte
   the code that ran before, CN-013) the flows' scheduled canaries are the ones that run.

**A failing canary marks the version degraded** (``connector_versions.status``
``degraded``, ``degraded_at``; one ``connector.degraded`` event with ``source: canary``,
the failed action ids or the flow canary run, and the version's justification): at once
for an action canary, and when a listed flow canary fails in one of its flow steps
(:func:`flow_run_round` lets the runner degrade the connector version instead of the flow
version, so a connector change never knocks a healthy flow over). Only an ``in_prod``
version is degraded; nothing recovers it automatically (a person rolls back, CN-020).
A round that cannot run (no instance, an unreadable value, the version's files missing
for a script) is ``error`` and degrades nothing.

Events and logs carry connector ids, versions, action ids, outcome and reason codes,
hashes and run ids; never a parameter, a rendered path, a product answer or a token.
"""

import re
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Final, Protocol

import httpx
import structlog
from pydantic import JsonValue, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorError,
    InvalidConnectorResponseError,
    PermanentConnectorError,
    SecretsProvider,
)
from vibesoar_connector_sdk.broker import (
    BrokerRefusedError,
    DeclarativeConnector,
    EgressPolicy,
    RequestBroker,
    ScriptRunner,
)
from vibesoar_connector_sdk.broker.broker import error_code, run_marks
from vibesoar_connector_sdk.content import DefinitionRefusedError, verify_compiled
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.kinds import ACTION_KINDS, ActionKind
from vibesoar_connector_sdk.plan import CompiledDefinition, ScriptImplementation
from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.examples import EXAMPLE_ACTION_PARAMS
from vibesoar_connectors_mock.remote import DEFAULT_WORLD_URL
from vibesoar_contracts.connector_content import (
    AUDIT_BASELINE_ACTIVATED,
    AUDIT_DEGRADED,
    AUDIT_PROMOTED_TO_PROD,
    AUDIT_ROLLED_BACK,
    CONNECTOR_IN_PROD_STATUSES,
    ConnectorRole,
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.content_tests import CanaryTrigger
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy.testing import canary_lookalike
from vibesoar_worker.secrets_provider import connector_secrets

log = structlog.get_logger("vibesoar.canary.connectors")

Clock = Callable[[], datetime]

AUDIT_CONNECTOR_CANARIES: Final = "connector.canaries_run"
"""One audit record per round (no work item, so no activity entry, as BD-001)."""
AUDIT_NOTEBOOK_CANARIES: Final = "notebook.canaries_run"
"""A Bronze notebook's round (NB-024, :mod:`vibesoar_worker.canary.notebooks`)."""
VERSION_AGGREGATE: Final = "connector_version"
CANARY_SOURCE: Final = "canary"
"""``source`` of a ``connector.degraded`` event a canary wrote (CN-020's is ``person``)."""
WORLD_SERVICE: Final = "mock-world"
WORLD_USER_AGENT: Final = "KNOTS-mock-world-client/1"
CANARY_NOTE: Final = "KNOTS canary: dry run only"
"""Every free text of a canary's params (a comment, a reason, a note, a title)."""
TEXT_FIELDS: Final = frozenset({"comment", "reason", "note", "title", "justification"})
CANARY_PATH: Final = "C:\\KNOTS-canary\\canary.txt"
"""The argument of a live response command in a canary (``endpoint.live_response``)."""
CANARY_ENTITIES: Final[Mapping[str, str]] = {
    demo.LAPTOP: "device:canary-ws-01",
    demo.LAPTOP_2: "device:canary-ws-01",
    demo.FILE_SERVER: "device:canary-ws-01",
    **{login: "canary-ws-user" for login in demo.USERS},
    demo.C2_IP: "198.51.100.250",
    demo.PHISH_DOMAIN: "canary-mail.example",
    demo.C2_DOMAIN: "canary-c2.example",
    "gg-zh-client-advisory": "canary-ws-group",
    "gg-fs-zh01-finance-rw": "canary-ws-group",
    demo.MAIL_ID: "mail:canary-msg-01",
    demo.MAIL_ID_2: "mail:canary-msg-01",
}
"""Every demo entity of the kinds' example params and its canary entity (the reserved
format of ``vibesoar_contracts.content_tests``: ``canary-`` keys, ``198.51.100.250``,
``canary-*.example``)."""
NOT_FOUND: Final = re.compile(r"HTTP 404 \([a-z0-9_.:-]{1,64}\)")
"""The SDK's message of a product's own 404 answer, with the product's error code (never
its text); a 404 without a code (a path the product does not have) does not match."""
SCRIPT_NOT_FOUND: Final = re.compile(r": script refused: not_found$")
"""A script's refusal of an entity the product does not know (CN-031: ``endpoint.isolate``
v2 looks the machine up by name and finds none): the product's own not-found, carried by
the script's catalog code ``not_found`` (``ScriptRefusedError``)."""
REFUSED_TARGET: Final = re.compile(r"HTTP 403 \(refused\)")
"""A product's own refusal of the target (FortiGate never blocks an internal address,
and the canary addresses are the bank's documentation range); a credential the product
rejects answers ``forbidden`` or 401 and fails the canary."""


class SwitchKind(StrEnum):
    PROMOTION = "promotion"
    ROLLBACK = "rollback"
    BASELINE = "baseline"


SWITCH_EVENTS: Final[Mapping[str, SwitchKind]] = {
    AUDIT_PROMOTED_TO_PROD: SwitchKind.PROMOTION,
    AUDIT_ROLLED_BACK: SwitchKind.ROLLBACK,
    AUDIT_BASELINE_ACTIVATED: SwitchKind.BASELINE,
}
FLOW_TRIGGERS: Final[Mapping[SwitchKind, CanaryTrigger]] = {
    SwitchKind.PROMOTION: CanaryTrigger.PROMOTION,
    SwitchKind.ROLLBACK: CanaryTrigger.ROLLBACK,
}
"""The switches after which the flows of the connector's source get a canary."""


class Outcome(StrEnum):
    WOULD_ACT = "would_act"
    """The product answered the dry run."""
    ENTITY_UNKNOWN = "entity_unknown"
    """The product refused the canary entity with its own not-found answer."""
    ENTITY_REFUSED = "entity_refused"
    """The product refused to act on the canary entity (its own 403 ``refused``)."""
    NO_CANARY_ENTITY = "no_canary_entity"
    """The kind has no canary entity: not run (never a failure)."""
    FAILED = "failed"
    ERROR = "error"
    """The canary could not run (the version's files for a script); never degrades."""


PASSING: Final = frozenset(
    {Outcome.WOULD_ACT, Outcome.ENTITY_UNKNOWN, Outcome.ENTITY_REFUSED, Outcome.NO_CANARY_ENTITY}
)


@dataclass(frozen=True)
class ConnectorSwitch:
    """One switch of a connector version that wants its round."""

    connector_id: str
    version: int
    kind: SwitchKind
    activation_id: str
    occurred_at: datetime


@dataclass(frozen=True)
class ActionCanary:
    action_id: str
    outcome: Outcome
    code: str | None = None
    """Why it failed or could not run: a broker refusal code or an error family."""

    def as_json(self) -> dict[str, JsonValue]:
        return {"actionId": self.action_id, "outcome": self.outcome.value, "code": self.code}


@dataclass
class Round:
    switch: ConnectorSwitch
    status: ConnectorRunStatus
    actions: list[ActionCanary] = field(default_factory=list)
    flow_run_ids: list[str] = field(default_factory=list)
    degraded: bool = False
    error: str | None = None


class ConnectorCanarySettings(BaseSettings):
    """Where the connectors' instances are (K9): the deployment, never content."""

    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    demo_connectors: str = "none"
    """``http``: the instances of the resolver (the mock world); anything else: no
    instance, so a round is ``error`` (``no_instance``)."""
    mock_world_url: str = DEFAULT_WORLD_URL
    dev_secrets_file: Path = DEV_SECRETS_FILE


class FlowCanaryStarter(Protocol):
    """Starts the flow canaries of a round (``CanaryRunner``). Raises :class:`FlowsBusy`,
    starting nothing, while a canary of one of those flows is still running."""

    async def __call__(self, connector_id: str, trigger: CanaryTrigger) -> list[str]: ...


class FlowsBusy(Exception):  # noqa: N818 - named like the state the round waits out
    """A flow of the source has a canary running (the 15-minute schedule's, or another
    round's): the round waits for the next watch instead of leaving that flow out, so a
    promotion or rollback round always judges the new version with every flow (NB-026)."""

    def __init__(self, connector_id: str, flow_ids: Sequence[str]) -> None:
        self.connector_id = connector_id
        self.flow_ids = tuple(flow_ids)
        super().__init__(f"{connector_id}: a flow canary is running ({len(self.flow_ids)})")


class ScriptFiles(Protocol):
    """The version's files (content path to bytes), their hash checked; for scripts."""

    async def __call__(self, row: db.ConnectorVersion) -> Mapping[str, bytes]: ...


def canary_value(key: str | None, value: JsonValue) -> JsonValue:
    if isinstance(value, dict):
        return {k: canary_value(k, v) for k, v in value.items()}
    if isinstance(value, list):
        out: list[JsonValue] = []
        for item in value:
            replaced = canary_value(key, item)
            if replaced not in out:
                out.append(replaced)
        return out
    if isinstance(value, str):
        if value in CANARY_ENTITIES:
            return CANARY_ENTITIES[value]
        if key in TEXT_FIELDS:
            return CANARY_NOTE
        if key == "argument":
            return CANARY_PATH
    return value


def canary_params(kind: ActionKind) -> ActionParams | None:
    """The canary params of ``kind``, generated from its example params, or ``None`` when
    the kind has no canary entity (a target outside the canary format, or no target)."""
    example = EXAMPLE_ACTION_PARAMS.get(kind.id)
    if example is None or kind.tier0:
        return None
    raw = canary_value(None, dict(example))
    try:
        params = kind.params_model.model_validate(raw)
    except ValidationError:
        return None
    targets = params.targets()
    if not targets or not all(canary_lookalike(t) for t in targets):
        return None
    return params


def canary_kinds() -> dict[str, ActionParams | None]:
    """Every action kind a definition can implement and its canary params (``None``: no
    canary entity). Tests pin the list."""
    return {a: canary_params(k) for a, k in sorted(ACTION_KINDS.items()) if not k.tier0}


def classify(error: BaseException) -> tuple[Outcome, str]:
    """A dry run's error: the canary entity unknown to the product, or a failure."""
    code = error_code(error)
    if isinstance(error, PermanentConnectorError) and not isinstance(
        error, BrokerRefusedError | InvalidConnectorResponseError
    ):
        message = str(error)
        if NOT_FOUND.search(message) is not None or SCRIPT_NOT_FOUND.search(message):
            return Outcome.ENTITY_UNKNOWN, "not_found"
        if REFUSED_TARGET.search(message) is not None:
            return Outcome.ENTITY_REFUSED, "target_refused"
    return Outcome.FAILED, code


def stored_compiled(row: db.ConnectorVersion) -> CompiledDefinition | None:
    """The stored value verified against its hash and today's kinds and guardrails, as a
    process does before loading it (CG18); ``None`` when it cannot be used."""
    from vibesoar_worker.connectors.replay import stored_compiled as canonical

    data = canonical(row)
    if data is None or row.compiled_sha256 is None:
        return None
    try:
        return verify_compiled(data, row.compiled_sha256)
    except DefinitionRefusedError:
        return None


async def proven_requests(
    session: AsyncSession, row: db.ConnectorVersion, compiled: CompiledDefinition
) -> frozenset[str]:
    """The requests a purity proof covered: the baseline's non-``GET`` reads and native
    dry runs (CN-013, CN-014), else those of this version's passed ``read_purity`` runs."""
    from vibesoar_worker.connectors.loader import baseline_proven

    if row.origin is ConnectorVersionOrigin.BASELINE:
        return baseline_proven(compiled)
    runs = await session.execute(
        select(db.ConnectorScenarioRun.request_names, db.ConnectorScenarioRun.action_ids).where(
            db.ConnectorScenarioRun.version_id == row.id,
            db.ConnectorScenarioRun.check == ConnectorScenarioCheck.READ_PURITY,
            db.ConnectorScenarioRun.status == ConnectorRunStatus.PASSED,
        )
    )
    names: set[str] = set()
    plan = compiled.connector
    for requests, actions in runs:
        names.update(requests or [])
        for action_id in actions or []:
            implementation = plan.actions.get(action_id) if plan is not None else None
            if implementation is not None:
                names.update(implementation.request_names())
    return frozenset(names)


async def switches(session: AsyncSession, since: datetime) -> list[ConnectorSwitch]:
    """The switches recorded since ``since`` that have no round yet."""
    events = await session.scalars(
        select(db.OutboxEvent)
        .where(
            db.OutboxEvent.event_type.in_(sorted(SWITCH_EVENTS)),
            db.OutboxEvent.occurred_at >= since,
        )
        .order_by(db.OutboxEvent.occurred_at, db.OutboxEvent.id)
        .limit(500)
    )
    found: list[ConnectorSwitch] = []
    for event in events:
        kind = SWITCH_EVENTS[event.event_type]
        connector_id = event.payload.get("connectorId")
        number = event.payload.get("toVersion" if kind is SwitchKind.ROLLBACK else "version")
        activation = event.payload.get("activationId")
        if (
            not isinstance(connector_id, str)
            or not isinstance(number, int)
            or not isinstance(activation, str)
        ):
            continue
        found.append(ConnectorSwitch(connector_id, number, kind, activation, event.occurred_at))
    if not found:
        return []
    done = set(
        await session.scalars(
            select(db.OutboxEvent.payload["activationId"].astext).where(
                db.OutboxEvent.event_type == AUDIT_CONNECTOR_CANARIES,
                db.OutboxEvent.occurred_at >= since,
            )
        )
    )
    return [s for s in found if s.activation_id not in done]


async def prod_row(
    session: AsyncSession, connector_id: str, version: int, *, lock: bool = False
) -> db.ConnectorVersion | None:
    """The version, if PROD still runs it (``in_prod`` or ``degraded``)."""
    query = select(db.ConnectorVersion).where(
        db.ConnectorVersion.connector_id == connector_id,
        db.ConnectorVersion.version == version,
        db.ConnectorVersion.status.in_(sorted(CONNECTOR_IN_PROD_STATUSES)),
    )
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    return await session.scalar(query)


def _version_payload(row: db.ConnectorVersion, **extra: JsonValue) -> dict[str, JsonValue]:
    """CN-020's version payload: ids and hashes, never a document or a value."""
    return {
        "connectorId": row.connector_id,
        "version": row.version,
        "origin": row.origin.value,
        "commitSha": row.commit_sha,
        "contentSha256": row.content_sha256,
        "compiledSha256": row.compiled_sha256,
        "author": row.author_id,
        **extra,
    }


async def degrade(
    session: AsyncSession,
    connector_id: str,
    version: int,
    now: datetime,
    *,
    activation_id: str,
    failed_actions: Sequence[str] = (),
    flow_run_id: str | None = None,
) -> bool:
    """Mark the version ``degraded`` after a failing canary: one ``connector.degraded``
    event (``source: canary``) with the version's justification. ``False`` when PROD
    no longer runs it as ``in_prod`` (degraded already, rolled back, retired). A Bronze
    or Act notebook's chain (``<capability>--<stem>``, NB-015) is degraded as a notebook
    version instead (``notebook.degraded``, :func:`vibesoar_worker.canary.notebooks
    .degrade_notebook`, NB-024, NB-037c)."""
    from vibesoar_worker.canary import notebooks

    if notebooks.is_notebook_storage(connector_id):
        return await notebooks.degrade_notebook(
            session,
            connector_id,
            version,
            now,
            activation_id=activation_id,
            failed_queries=failed_actions,
            flow_run_id=flow_run_id,
        )
    row = await prod_row(session, connector_id, version, lock=True)
    if row is None or row.status is not ConnectorVersionStatus.IN_PROD:
        return False
    row.status = ConnectorVersionStatus.DEGRADED
    row.degraded_at = now
    await session.flush()
    payload = _version_payload(
        row,
        reason="canary_failed",
        source=CANARY_SOURCE,
        activationId=activation_id,
        failedActions=list(failed_actions),
        canaryRunId=flow_run_id,
    )
    if row.justification is not None:
        payload["justification"] = row.justification
    session.add(
        db.OutboxEvent(
            event_type=AUDIT_DEGRADED,
            aggregate_type=VERSION_AGGREGATE,
            aggregate_id=f"{connector_id}:{version}",
            actor_id=None,
            payload=payload,
        )
    )
    await session.flush()
    log.warning(
        "connector version degraded by a canary",
        connector=connector_id,
        version=version,
        failed_actions=len(failed_actions),
        flow_run=flow_run_id,
    )
    return True


def emit_round(session: AsyncSession, row: db.ConnectorVersion | None, result: Round) -> None:
    switch = result.switch
    base: dict[str, JsonValue] = (
        _version_payload(row)
        if row is not None
        else {"connectorId": switch.connector_id, "version": switch.version}
    )
    session.add(
        db.OutboxEvent(
            event_type=AUDIT_CONNECTOR_CANARIES,
            aggregate_type=VERSION_AGGREGATE,
            aggregate_id=f"{switch.connector_id}:{switch.version}",
            actor_id=None,
            payload={
                **base,
                "activationId": switch.activation_id,
                "switch": switch.kind.value,
                "status": result.status.value,
                "dryRunOnly": True,
                "actions": [a.as_json() for a in result.actions],
                "flowRunIds": list(result.flow_run_ids),
                "degraded": result.degraded,
                "error": result.error,
            },
        )
    )


@dataclass(frozen=True)
class FlowRunRound:
    """The round a flow canary run belongs to: the connector version it judges."""

    connector_id: str
    version: int
    activation_id: str


async def flow_run_round(session: AsyncSession, run_id: uuid.UUID) -> FlowRunRound | None:
    """The round that started the flow canary ``run_id``, if one did: a connector round,
    or a notebook round (NB-024), whose ``connectorId`` is the notebook's chain."""
    event = await session.scalar(
        select(db.OutboxEvent)
        .where(
            db.OutboxEvent.event_type.in_((AUDIT_CONNECTOR_CANARIES, AUDIT_NOTEBOOK_CANARIES)),
            db.OutboxEvent.payload["flowRunIds"].contains([str(run_id)]),
        )
        .order_by(db.OutboxEvent.id.desc())
        .limit(1)
    )
    if event is None:
        return None
    connector_id = event.payload.get("connectorId")
    version = event.payload.get("version")
    activation = event.payload.get("activationId")
    if not isinstance(connector_id, str) or not isinstance(version, int):
        return None
    return FlowRunRound(connector_id, version, str(activation))


async def round_flow_run_ids(session: AsyncSession, since: datetime) -> set[str]:
    """The flow canary runs started by rounds since ``since`` (they judge a connector or
    notebook version, never the flow's own promotion)."""
    lists = await session.scalars(
        select(db.OutboxEvent.payload["flowRunIds"]).where(
            db.OutboxEvent.event_type.in_((AUDIT_CONNECTOR_CANARIES, AUDIT_NOTEBOOK_CANARIES)),
            db.OutboxEvent.occurred_at >= since,
        )
    )
    found: set[str] = set()
    for value in lists:
        if isinstance(value, list):
            found.update(str(v) for v in value)
    return found


def _now() -> datetime:
    return datetime.now(UTC)


async def no_flows(connector_id: str, trigger: CanaryTrigger) -> list[str]:
    """No flow canaries (a deployment or a test without the canary runner)."""
    del connector_id, trigger
    return []


class ConnectorCanaries:
    """Rounds of connector canaries: :meth:`due` finds the switches, :meth:`run` runs one."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        *,
        secrets: SecretsProvider | None,
        base_url: str = DEFAULT_WORLD_URL,
        transport: httpx.AsyncBaseTransport | None = None,
        egress: EgressPolicy | None = None,
        policy: HttpPolicy | None = None,
        flows: FlowCanaryStarter = no_flows,
        script_files: ScriptFiles | None = None,
        lookback: timedelta = timedelta(hours=6),
        now: Clock = _now,
    ) -> None:
        """``secrets`` ``None``: no instance in this deployment (every round ``error``)."""
        self.sessions = sessions
        self._secrets = secrets
        self._base_url = base_url
        self._transport = transport
        self._egress = egress
        self._policy = policy
        self._flows = flows
        self._script_files = script_files
        self._lookback = lookback
        self._now = now

    @classmethod
    def from_settings(
        cls,
        sessions: async_sessionmaker[AsyncSession],
        *,
        flows: FlowCanaryStarter = no_flows,
        lookback: timedelta = timedelta(hours=6),
        settings: ConnectorCanarySettings | None = None,
    ) -> "ConnectorCanaries":
        config = settings if settings is not None else ConnectorCanarySettings()
        secrets = (
            connector_secrets(config.dev_secrets_file) if config.demo_connectors == "http" else None
        )
        return cls(
            sessions,
            secrets=secrets,
            base_url=config.mock_world_url,
            flows=flows,
            script_files=_version_files,
            lookback=lookback,
        )

    async def due(self) -> list[ConnectorSwitch]:
        since = self._now() - self._lookback
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            return await switches(session, since)

    async def run_due(self) -> list[Round]:
        """Run the due rounds; one broken round never holds up the others."""
        rounds: list[Round] = []
        for switch in await self.due():
            try:
                found = await self.run(switch)
            except Exception as error:
                log.error(
                    "connector canary round not run",
                    connector=switch.connector_id,
                    version=switch.version,
                    error=type(error).__name__,
                )
                continue
            if found is not None:
                rounds.append(found)
        return rounds

    async def run(self, switch: ConnectorSwitch) -> Round | None:
        """One round for ``switch``; ``None`` when PROD no longer runs its version, or when
        a canary of a flow of its source is still running (:class:`FlowsBusy`): the switch
        stays due and the round runs on a later watch, flows first, then the actions.

        Also ``None`` while the source is stopped (K18, NB-080): a stopped source gets no
        request of any kind, not even a canary's dry run or lookup. The round runs once
        another person has resumed it, within the lookback."""
        from vibesoar_worker.connectors.activation import open_stops

        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            row = await prod_row(session, switch.connector_id, switch.version)
            if row is None:
                return None
            if switch.connector_id in await open_stops(session, [switch.connector_id]):
                log.info(
                    "connector canary round waits for the source's resume",
                    connector=switch.connector_id,
                    version=switch.version,
                )
                return None
            compiled = stored_compiled(row)
            proven = (
                await proven_requests(session, row, compiled)
                if compiled is not None
                else frozenset()
            )
            session.expunge(row)
        result = Round(switch, ConnectorRunStatus.PASSED)
        trigger = FLOW_TRIGGERS.get(switch.kind)
        if trigger is not None and compiled is not None and compiled.source is not None:
            try:
                result.flow_run_ids = await self._flows(switch.connector_id, trigger)
            except FlowsBusy as busy:
                log.info(
                    "connector canary round waits for a running flow canary",
                    connector=switch.connector_id,
                    version=switch.version,
                    flows=len(busy.flow_ids),
                )
                return None
        if compiled is None:
            result.status, result.error = ConnectorRunStatus.ERROR, "compiled_refused"
        elif self._secrets is None:
            if compiled.connector is not None and compiled.connector.actions:
                result.status, result.error = ConnectorRunStatus.ERROR, "no_instance"
        else:
            result.actions = await self._actions(row, compiled, proven, self._secrets)
        failed = [a.action_id for a in result.actions if a.outcome is Outcome.FAILED]
        if failed:
            result.status = ConnectorRunStatus.FAILED
        elif result.status is ConnectorRunStatus.PASSED and any(
            a.outcome is Outcome.ERROR for a in result.actions
        ):
            result.status, result.error = ConnectorRunStatus.ERROR, "action_canary_not_run"
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            if failed:
                result.degraded = await degrade(
                    session,
                    switch.connector_id,
                    switch.version,
                    self._now(),
                    activation_id=switch.activation_id,
                    failed_actions=failed,
                )
            current = await prod_row(session, switch.connector_id, switch.version)
            emit_round(session, current, result)
        log.info(
            "connector canary round",
            connector=switch.connector_id,
            version=switch.version,
            switch=switch.kind.value,
            status=result.status.value,
            actions=len(result.actions),
            failed=len(failed),
            flow_runs=len(result.flow_run_ids),
            degraded=result.degraded,
        )
        return result

    async def _actions(
        self,
        row: db.ConnectorVersion,
        compiled: CompiledDefinition,
        proven: frozenset[str],
        secrets: SecretsProvider,
    ) -> list[ActionCanary]:
        plan = compiled.connector
        if plan is None or not plan.actions:
            return []
        from vibesoar_worker.connectors.instances import resolve_instance

        try:
            http = HttpTransport(
                self._base_url,
                secrets,
                service=WORLD_SERVICE,
                policy=self._policy,
                transport=self._transport,
                user_agent=WORLD_USER_AGENT,
                egress=self._egress if self._egress is not None else EgressPolicy.from_env(),
            )
            broker = RequestBroker(
                resolve_instance(compiled.id, base_url=self._base_url),
                compiled,
                secrets,
                http,
                proven=proven,
            )
            connector = DeclarativeConnector(
                compiled,
                broker,
                role=ConnectorRole.CONNECTOR,
                scripts=await self._scripts(row, compiled),
            )
        except (ConnectorError, ValueError) as error:
            code = error_code(error) if isinstance(error, ConnectorError) else "instance_invalid"
            return [ActionCanary(a, Outcome.FAILED, code) for a in sorted(plan.actions)]
        except _FilesUnavailableError as error:
            return [ActionCanary(a, Outcome.ERROR, error.code) for a in sorted(plan.actions)]
        results: list[ActionCanary] = []
        for action_id in sorted(plan.actions):
            kind = ACTION_KINDS.get(action_id)
            params = canary_params(kind) if kind is not None else None
            if params is None:
                results.append(ActionCanary(action_id, Outcome.NO_CANARY_ENTITY))
                continue
            key = f"canary:{row.connector_id}:{row.version}:{action_id}"[:100]
            try:
                with run_marks(testing=True):
                    await connector.execute(action_id, params, dry_run=True, idempotency_key=key)
            except ConnectorError as error:
                outcome, code = classify(error)
                results.append(ActionCanary(action_id, outcome, code))
                continue
            results.append(ActionCanary(action_id, Outcome.WOULD_ACT))
        return results

    async def _scripts(
        self, row: db.ConnectorVersion, compiled: CompiledDefinition
    ) -> ScriptRunner | None:
        plan = compiled.connector
        if plan is None or not any(
            isinstance(i, ScriptImplementation) for i in plan.actions.values()
        ):
            return None
        if self._script_files is None:
            raise _FilesUnavailableError("files_unavailable")
        from vibesoar_worker.connectors.scripts import SandboxScriptRunner

        files = await self._script_files(row)
        return SandboxScriptRunner(files)


class _FilesUnavailableError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


async def _version_files(row: db.ConnectorVersion) -> Mapping[str, bytes]:
    """The version's script paths and bytes, read at its commit (or the shipped baseline)
    with its content hash checked (CN-022's reader)."""
    from vibesoar_worker.connectors.replay import FileSettings, VersionFilesError, version_files

    try:
        found = await version_files(FileSettings.from_env(), row)
    except VersionFilesError as error:
        raise _FilesUnavailableError(error.code) from None
    return {
        f"connectors/{row.connector_id}/{path}": data
        for path, data in found.items()
        if path.startswith("actions/") and not path.startswith("actions/test_")
    }


__all__ = [
    "AUDIT_CONNECTOR_CANARIES",
    "CANARY_ENTITIES",
    "ActionCanary",
    "ConnectorCanaries",
    "ConnectorCanarySettings",
    "ConnectorSwitch",
    "FlowRunRound",
    "FlowsBusy",
    "Outcome",
    "Round",
    "SwitchKind",
    "canary_kinds",
    "canary_params",
    "canary_value",
    "classify",
    "degrade",
    "flow_run_round",
    "round_flow_run_ids",
    "switches",
]
