"""Generated checks and author scenarios of connector versions in a TEST tenant, the
``run_scenarios`` job, the scenario child and ``make connectors-test`` (ADR 0018 section 5
step 4, CN-022). See ``replay.py`` for the replay tests and the ``run_tests`` job.

Every check runs the version's **stored compiled value** (hash and today's guardrails
checked) through ``DeclarativeConnector`` and ``RequestBroker`` against a **fresh TEST
tenant** of the mock world, made for this run and deleted after it, with the tenant's own
product tokens. Effects are read only through the mock world's admin API with the
**scenario token** (``WorldAdmin.for_scenarios``): the digest (a hash per object, never a
value), fault injection and event injection. Nothing reaches PROD: the scenario token is
refused on PROD and the tenant's tokens open only their tenant.

The generated checks (code, for every version):

- ``read_purity`` (CG7, K6): each non-``GET`` read and each native dry run, called with
  the kinds' example params, leaves the tenant's digest exactly as it was. A request the
  broker would not send cannot be proven (``missing``), nor can one that timed out, whose
  product may act after the digest is taken (``timeout``); a changed digest is
  ``state_changed`` with the collections that changed. A request the product refused
  proves nothing either (``unexpected``, CN-040). A query whose example names an object a
  fresh world lacks (``replay.EXTRA_QUERIES``: Tenable's ``scan`` reads the scan
  ``vuln.start_scan`` starts) gets that action performed for real first, in this run's
  own tenant, and the digest is taken after it, so only the read is proven; a missing or
  failed prerequisite leaves the read unproven (``prerequisite``, BD-004). A broken proof
  makes the version ``invalid``;
- ``target_confinement`` (CG12): each action, run for real with its example params in
  the examples' order, changes only objects that belong to one of its targets
  (``outside_targets``);
- ``idempotency`` (CG13): each action run twice with the same idempotency key changes the
  tenant once (``acted_twice``);
- ``error_mapping``: each request (once, through the first operation that sends it) with
  a fault of the mock world, the next answer a 400, a 429, a 503, a hang past the call
  timeout and a malformed body, fails as ``PermanentConnectorError``,
  ``RateLimitedError``, ``ConnectorUnavailableError``, ``ConnectorTimeoutError`` and
  ``InvalidConnectorResponseError`` (``wrong_error_family``). Retries are off here, so the
  first answer is the one mapped.

**Author scenarios** (``scenarios/<id>.yaml``, ``knots.connector_scenario``): their steps
in order, each step's expectations checked against what it did and the digest before and
after it.

**Scripts** (CN-023, CN-031). A job carries the version's action scripts (``CheckJob.
scripts``, their bytes checked against the compiled definition's hashes by the runner),
and the checker runs a script action through the worker's sandbox
(``SandboxScriptRunner``) exactly as a PROD run would: ``read_purity`` also proves each
script's dry run (``purity-action-<id>``), ``target_confinement`` and ``idempotency`` run
it for real, and a scenario's action step runs it. A job without the scripts reports a
script action as ``missing`` (``script``), as before.

Failures carry expectation ids, a reason, request names and field names only.

**Isolation.** The worker runs each check in a **child process** (``python -m
vibesoar_worker.connectors.scenarios child``) confined with Landlock as the flow scenario
child is (``flows/confine.py``): read and execute only the Python installation, read only
the system files name resolution and TLS need and the dev secrets file of the HTTP mock
world (its scenario token), write only its private directory, TCP connect only to the mock
world's port (none at all with the in-process world). It gets no database URL and no
connector secrets file: the job hands it the compiled value and the scenario only. In
``http`` mode (``VIBESOAR_DEMO_CONNECTORS=http``) it fails closed without Landlock ABI 4.

**The world.** ``VIBESOAR_DEMO_CONNECTORS=http`` uses the mock world at
``VIBESOAR_MOCK_WORLD_URL`` with the scenario token of ``VIBESOAR_DEV_SECRETS_FILE``;
otherwise (CI, tests, ``make connectors-test``) a fresh in-process mock world, which holds
no secret.
"""

import argparse
import asyncio
import base64
import contextlib
import os
import secrets
import sys
import tempfile
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final, Literal, Protocol
from urllib.parse import urlsplit

import httpx
import procrastinate
import structlog
from knots.connector_scenario import (
    ConnectorScenarioError,
    LoadedConnectorScenario,
    ObservedStep,
    ScenarioStep,
    StepStatus,
    check_step,
    parse_connector_scenario,
    scenario_files,
)
from knots.connector_scenario import sha256 as scenario_sha256
from pydantic import Field, StringConstraints, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorError,
    ConnectorTimeoutError,
    ConnectorUnavailableError,
    DevFileSecretsProvider,
    ExecutionResult,
    InvalidConnectorResponseError,
    PermanentConnectorError,
    QueryResult,
    RateLimitedError,
    SecretsProvider,
)
from vibesoar_connector_sdk.broker import BrokerRefusedError, DeclarativeConnector, EgressPolicy
from vibesoar_connector_sdk.ca_bundle import ConnectorCaFileError, write_child_ca
from vibesoar_connector_sdk.content import (
    DefinitionRefusedError,
    purity_required,
    read_directory,
    verify_compiled,
)
from vibesoar_connector_sdk.content.compiler import canonical_json, sha256_hex
from vibesoar_connector_sdk.http import HttpPolicy
from vibesoar_connector_sdk.kinds import action_kind
from vibesoar_connector_sdk.models import ConnectorEvent, InventoryItem
from vibesoar_connector_sdk.plan import CompiledDefinition, ScriptImplementation
from vibesoar_connectors_mock.remote.admin import ChangedObject, FaultMode, TenantDigest, WorldAdmin
from vibesoar_connectors_mock.remote.wire import (
    ADMIN_TOKEN_REF,
    PROD_TENANT,
    SCENARIO_TOKEN_REF,
    InjectEvent,
)
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.connector_content import (
    ConnectorRole,
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorScenarioFailure,
    ConnectorScenarioFailureReason,
)
from vibesoar_db import models as db
from vibesoar_worker.connectors import replay
from vibesoar_worker.connectors.replay import (
    WORLD_URL,
    ExampleMissingError,
    FileSettings,
    MemorySecrets,
    Operation,
    VersionFilesError,
)

if TYPE_CHECKING:
    from vibesoar_mockworld.world import Builder as WorldBuilder
    from vibesoar_worker.flows.confine import ChildPolicy

log = structlog.get_logger("vibesoar.connectors.scenarios")

QUEUE: Final = "connectors"
TEST_TASK: Final = "vibesoar.connectors.run_tests"
SCENARIO_TASK: Final = "vibesoar.connectors.run_scenarios"
MAX_FAILURES: Final = 50
MAX_RUNS_PER_JOB: Final = 100
FAULTS: Final[tuple[FaultMode, ...]] = (
    "refused",
    "rate_limited",
    "unavailable",
    "timeout",
    "malformed",
)
CHILD_ENV: Final = ("PATH", "LANG", "LC_ALL", "TZ", "VIRTUAL_ENV")
WORLD_ENV: Final = (
    "VIBESOAR_DEMO_CONNECTORS",
    "VIBESOAR_MOCK_WORLD_URL",
    "VIBESOAR_DEV_SECRETS_FILE",
    "VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST",
    "VIBESOAR_CONNECTOR_EGRESS_DENIED",
    "VIBESOAR_ENVIRONMENT",
)
"""What a child needs to reach the HTTP mock world (no database URL, no other secret)."""
_FIELD: Final = __import__("re").compile(r"^[a-z][A-Za-z0-9]{1,63}$")
Reason = ConnectorScenarioFailureReason
Clock = Callable[[], datetime]
IN_PROCESS_ADMIN: Final = HttpPolicy(timeout_seconds=60.0)
"""The admin calls to the in-process world. That world is this process's own code and never
hangs; it only waits when the host stalls (a full collection in a long process, a starved
CPU), and the default 5 s per attempt then failed a whole run as ``WorldUnavailable``
(BD-003). A run's budget (``timeout_seconds``) still bounds it."""
FIXTURE_WORLD_AT: Final = replay.REPLAY_NOW
"""The time the fixture world's fixed data is written for (AN-094): a TEST tenant holds the
demo seed's world (SEC-INC-48213 replayed at its seeded 2026-10-27, ``SEEDED_STARTS`` of
``vibesoar_connectors_mock``), the replay world's fixed clock. The in-process world and the
stack's mock world (the promotion gate's ``test_run`` on knots-test) build the same one."""
FIXTURE_LOOKBACK: Final = timedelta(days=30)
"""How far back a TEST read over the fixture world looks (an intake tick of the TEST
pipeline, a check, a scenario's ``fetch``)."""


def wall_clock() -> datetime:
    return datetime.now(UTC)


def fixture_since(clock: Clock = wall_clock) -> datetime:
    """Where a TEST read over the fixture world starts: ``FIXTURE_LOOKBACK`` before
    ``FIXTURE_WORLD_AT``, or before the wall clock if that is earlier, so the window holds
    the world's fixed data whatever the date. It has no end: what the mock writes at
    wall-clock time (an action's new event) is inside it too. Only TEST reads use it; a
    production intake reads from its own cursor on the wall clock."""
    return min(clock(), FIXTURE_WORLD_AT) - FIXTURE_LOOKBACK


class ConnectorScenarioSettings(BaseSettings):
    """``VIBESOAR_CONNECTOR_SCENARIOS_*``."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_CONNECTOR_SCENARIOS_", env_file=".env", extra="ignore", frozen=True
    )

    timeout_seconds: float = Field(default=180.0, gt=0, le=1800)
    """One check or scenario, including its tenant; a child is killed after it."""
    call_timeout_seconds: float = Field(default=5.0, gt=0, le=30)
    error_timeout_seconds: float = Field(default=0.5, gt=0, le=10)
    """The call timeout of ``error_mapping``: below ``hang_seconds``."""
    hang_seconds: float = Field(default=1.5, gt=0, le=10)
    in_child: bool = True
    """Each run in a confined child process (the worker); ``False`` only for tests."""


class ScenarioRunError(Exception):
    """A run that cannot check anything (``error``); ``summary`` names classes only."""

    def __init__(self, summary: str) -> None:
        super().__init__(summary)
        self.summary = summary[:200]


class ScenarioResult(ContractModel):
    status: ConnectorRunStatus
    failures: list[ConnectorScenarioFailure] = Field(default_factory=list, max_length=50)
    error_summary: str | None = Field(default=None, max_length=200)


@dataclass
class ScenarioWorld:
    """TEST tenants of one mock world, through its admin API with the scenario token."""

    admin: WorldAdmin
    base_url: str
    transport: httpx.AsyncBaseTransport | None
    """The product transport: the in-process app, or ``None`` for real HTTP (pinned)."""
    egress: EgressPolicy
    clock: Clock = wall_clock
    """The wall clock this world's readers see (tests inject another)."""

    async def create_tenant(self, baseline: Literal["demo", "inventory"] = "demo") -> str:
        try:
            info = await self.admin.create_tenant(baseline=baseline, label="connector-check")
        except ConnectorError as error:
            raise ScenarioRunError(f"WorldUnavailable: {type(error).__name__}") from None
        return info.tenant_id

    async def delete_tenant(self, tenant_id: str) -> None:
        with contextlib.suppress(ConnectorError, ValueError):
            await self.admin.delete_tenant(tenant_id)

    async def digest(self, tenant_id: str) -> TenantDigest:
        try:
            found = await self.admin.digest(tenant_id)
        except ConnectorError as error:
            raise ScenarioRunError(f"DigestUnavailable: {type(error).__name__}") from None
        if found.truncated:
            raise ScenarioRunError("DigestTruncated")
        return found

    async def aclose(self) -> None:
        await self.admin.aclose()


def in_process_world(
    builder: "WorldBuilder | None" = None, *, clock: Clock = wall_clock
) -> ScenarioWorld:
    """A fresh in-process mock world: the app over ASGI, its scenario token in memory.
    ``builder`` replaces how a tenant's world is built (tests with their own products)."""
    from vibesoar_mockworld.app import create_app
    from vibesoar_mockworld.settings import MockWorldSettings
    from vibesoar_mockworld.world import Worlds, build_world

    token = secrets.token_urlsafe(32)
    scenario = MemorySecrets({SCENARIO_TOKEN_REF: token})
    prod = build_world(PROD_TENANT, "inventory", "off")
    worlds = Worlds(prod) if builder is None else Worlds(prod, build=builder)
    app = create_app(
        MockWorldSettings(),
        secrets_provider=scenario,
        admin_secrets=MemorySecrets({ADMIN_TOKEN_REF: secrets.token_urlsafe(32)}),
        worlds=worlds,
        load_planters=False,
    )
    transport = httpx.ASGITransport(app=app)
    admin = WorldAdmin(
        WORLD_URL,
        scenario,
        token_ref=SCENARIO_TOKEN_REF,
        policy=IN_PROCESS_ADMIN,
        transport=transport,
    )
    return ScenarioWorld(
        admin, WORLD_URL, transport, EgressPolicy([replay.WORLD_HOST]), clock=clock
    )


def http_world(env: Mapping[str, str]) -> ScenarioWorld:
    """The mock world of the stack, with the scenario token of the dev secrets file."""
    from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE
    from vibesoar_connectors_mock.remote import DEFAULT_WORLD_URL

    url = env.get("VIBESOAR_MOCK_WORLD_URL") or DEFAULT_WORLD_URL
    provider = DevFileSecretsProvider(
        Path(env.get("VIBESOAR_DEV_SECRETS_FILE") or DEV_SECRETS_FILE)
    )
    admin = WorldAdmin(url, provider, token_ref=SCENARIO_TOKEN_REF)
    return ScenarioWorld(admin, url.rstrip("/"), None, EgressPolicy.from_env(env))


def world_from_env(env: Mapping[str, str] | None = None) -> ScenarioWorld:
    values = os.environ if env is None else env
    if values.get("VIBESOAR_DEMO_CONNECTORS") == "http":
        return http_world(values)
    return in_process_world()


ScriptPath = Annotated[
    str,
    StringConstraints(
        pattern=r"^connectors/[a-z][a-z0-9_-]{1,63}/actions/[a-z][a-z0-9_]{0,63}\.py$"
    ),
]
ScriptBytes = Annotated[str, StringConstraints(max_length=88 * 1024, pattern=r"^[A-Za-z0-9+/=]*$")]


def script_files(connector_id: str, files: Mapping[str, bytes]) -> dict[str, str]:
    """The action scripts of a folder (``actions/<action>.py``, not their tests), by
    content path, base64: what a job carries."""
    return {
        f"connectors/{connector_id}/{path}": base64.b64encode(data).decode("ascii")
        for path, data in sorted(files.items())
        if path.startswith("actions/") and path.endswith(".py") and "/test_" not in f"/{path}"
    }


def _decoded_scripts(job: "CheckJob") -> dict[str, bytes]:
    try:
        return {path: base64.b64decode(data, validate=True) for path, data in job.scripts.items()}
    except ValueError:
        raise ScenarioRunError("ScriptsInvalid") from None


class CheckJob(ContractModel):
    """One check of one version: what a child gets (validated there, NFR-11)."""

    connector_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,63}$")
    compiled: str = Field(min_length=2, max_length=4 * 1024 * 1024)
    compiled_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    check: ConnectorScenarioCheck
    request_names: list[str] = Field(default_factory=list, max_length=50)
    action_ids: list[str] = Field(default_factory=list, max_length=50)
    scenario_id: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_-]{0,99}$")
    scenario_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    scenario: str | None = Field(default=None, max_length=88 * 1024, pattern=r"^[A-Za-z0-9+/=]*$")
    """The author scenario's bytes, base64 (whitespace is part of its hash)."""
    scripts: dict[ScriptPath, ScriptBytes] = Field(default_factory=dict, max_length=20)
    """The version's action scripts by content path, base64 (CN-031); the runner runs a
    script only with the SHA-256 the compiled definition names."""
    result_path: str = Field(default="-", min_length=1, max_length=1000)
    shipped_prerequisites: bool = False
    """Set only by NB-016's jobs for a Bronze requests notebook (NB-020): see
    ``Checker.shipped_prerequisites``. ``planned_jobs`` never sets it."""
    shipped_definition: str | None = Field(default=None, min_length=2, max_length=4 * 1024 * 1024)
    """The source's shipped connector definition (canonical compiled JSON) that lends the
    prerequisite actions, resolved by the worker that plans the job (NB-025): the confined
    child reads no file and gets no ``VIBESOAR_*`` path, so it never looks for one."""
    shipped_definition_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    sibling_definition: str | None = Field(default=None, min_length=2, max_length=4 * 1024 * 1024)
    """An Act notebook's job (NB-050): the compiled definition of the requests notebook of
    the same source in the same folder and commit (canonical JSON). An author scenario's
    query steps run on it, on the same TEST tenant, as CN-031's ran on the one definition
    that held both the actions and the queries."""
    sibling_definition_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


def _failure(
    expectation: str,
    reason: ConnectorScenarioFailureReason,
    request: str | None = None,
    fields: Sequence[str] = (),
) -> ConnectorScenarioFailure:
    clean = [f for f in dict.fromkeys(fields) if _FIELD.fullmatch(f)][:20]
    return ConnectorScenarioFailure(
        expectation_id=expectation[:100], reason=reason, request_name=request, fields=clean
    )


def _collections(changed: Sequence[ChangedObject]) -> list[str]:
    return sorted({c.collection for c in changed})


@dataclass
class Checker:
    """The connectors of one version on one TEST tenant."""

    world: ScenarioWorld
    compiled: CompiledDefinition
    tenant_id: str
    settings: ConnectorScenarioSettings
    connectors: dict[str, DeclarativeConnector] = field(default_factory=dict)
    scripts: Mapping[str, bytes] = field(default_factory=dict)
    """The version's action scripts by content path; empty: script actions are not run."""
    shipped_prerequisites: bool = False
    """A Bronze requests notebook's job (NB-020): a query example's prerequisite action it
    does not declare is run through the source's shipped definition
    (``replay.shipped_prerequisite``). Never for a connector definition."""
    shipped: CompiledDefinition | None = None
    """That shipped definition as the job carries it (verified); ``None``: read it here."""
    sibling: CompiledDefinition | None = None
    """An Act notebook's sibling requests definition (``CheckJob.sibling_definition``)."""
    queries: DeclarativeConnector | None = None
    """The sibling's connector: where a query step the definition does not offer runs."""

    def build(self, *, timeout: float | None = None) -> None:
        """The script runner is imported inside: the scripts module imports the package
        this module belongs to."""
        secrets_provider: SecretsProvider = self.world.admin.tenant_secrets(self.tenant_id)
        broker = replay.broker_for(
            self.compiled,
            secrets_provider,
            self.world.transport,
            base_url=self.world.base_url,
            tenant=self.tenant_id,
            egress=self.world.egress,
            policy=HttpPolicy(
                max_retries=0, timeout_seconds=timeout or self.settings.call_timeout_seconds
            ),
        )
        roles: list[replay.Role] = []
        if self.compiled.source is not None:
            roles.append("source")
        if self.compiled.connector is not None:
            roles.append("connector")
        from vibesoar_worker.connectors.scripts import SandboxScriptRunner

        runner = SandboxScriptRunner(self.scripts) if self.scripts else None
        self.connectors = {
            r: DeclarativeConnector(broker.compiled, broker, role=ConnectorRole(r), scripts=runner)
            for r in roles
        }
        if self.sibling is not None and self.sibling.connector is not None:
            sibling = replay.broker_for(
                self.sibling,
                secrets_provider,
                self.world.transport,
                base_url=self.world.base_url,
                tenant=self.tenant_id,
                egress=self.world.egress,
                policy=HttpPolicy(
                    max_retries=0, timeout_seconds=timeout or self.settings.call_timeout_seconds
                ),
            )
            self.queries = DeclarativeConnector(
                sibling.compiled, sibling, role=ConnectorRole.CONNECTOR
            )

    def runs(self, operation: Operation) -> bool:
        """Whether ``operation`` can run here: a script action only with the scripts."""
        return not operation.script or bool(self.scripts)

    async def digest(self) -> TenantDigest:
        return await self.world.digest(self.tenant_id)

    async def call(
        self, operation: Operation, *, dry_run: bool = False, key: str = "check"
    ) -> object:
        return await replay.call(
            self.connectors[operation.role],
            operation,
            connector_id=self.compiled.id,
            since=fixture_since(self.world.clock),
            dry_run=dry_run,
            idempotency_key=key,
            compiled=self.compiled,
        )


def _targets(params: ActionParams) -> frozenset[str]:
    return frozenset(t.lower() for t in params.targets())


def _sent(error: BaseException) -> bool:
    """Whether the request reached the product (a broker refusal sends nothing)."""
    return not isinstance(error, BrokerRefusedError | ExampleMissingError)


async def _prepare(
    checker: Checker, operation: Operation, performed: set[str]
) -> ConnectorScenarioFailure | None:
    """BD-004: perform, for real and once per run, the action a query's example needs
    (``replay.query_prerequisite``: ``vuln.start_scan`` makes the scan that ``scan``
    reads), so the read is proven against an object that exists. ``None`` when nothing is
    needed or it succeeded; otherwise the failure that leaves the read unproven
    (``prerequisite``). An action the definition lacks may come from a donor: a requests
    notebook (NB-020), asked for by its job."""
    if operation.kind != "query" or operation.name is None:
        return None
    action_id = replay.query_prerequisite(checker.compiled.id, operation.name)
    if action_id is None or action_id in performed:
        return None
    expectation = f"purity-{operation.slug}"
    action = replay.prerequisite_action(checker.compiled, action_id)
    runner = checker
    donor = (
        _donor(checker, action_id, operation.name)
        if action is None and checker.shipped_prerequisites
        else None
    )
    if donor is not None:
        runner = Checker(checker.world, donor, checker.tenant_id, checker.settings)
        runner.build()
        action = replay.prerequisite_action(donor, action_id)
    if action is None or not runner.runs(action):
        return _failure(expectation, Reason.MISSING, operation.request, ["prerequisite"])
    try:
        await runner.call(action, key=f"purity-prerequisite-{action.slug}")
    except (ConnectorError, ExampleMissingError) as error:
        reason = Reason.TIMEOUT if isinstance(error, ConnectorTimeoutError) else Reason.UNEXPECTED
        return _failure(expectation, reason, operation.request, ["prerequisite"])
    performed.add(action_id)
    return None


def _donor(checker: Checker, action_id: str, kind: str) -> CompiledDefinition | None:
    """The shipped definition that lends ``action_id``: the job's own, else the one this
    process reads (``replay.shipped_prerequisite``, an unconfined worker or a test)."""
    shipped = checker.shipped
    if shipped is not None:
        if shipped.id != checker.compiled.id:
            return None
        return shipped if replay.prerequisite_action(shipped, action_id) is not None else None
    return replay.shipped_prerequisite(checker.compiled, kind)


def with_shipped_definition(job: CheckJob, compiled: CompiledDefinition) -> CheckJob:
    """``job`` carrying the shipped definition its prerequisites come from (NB-025), so a
    confined child never needs to read it."""
    data = canonical_json(compiled)
    return job.model_copy(
        update={
            "shipped_definition": data.decode("ascii"),
            "shipped_definition_sha256": sha256_hex(data),
        }
    )


def _sibling(job: CheckJob) -> CompiledDefinition | None:
    if job.sibling_definition is None and job.sibling_definition_sha256 is None:
        return None
    if job.sibling_definition is None or job.sibling_definition_sha256 is None:
        raise ScenarioRunError("CompiledRefused")
    try:
        sibling = verify_compiled(
            job.sibling_definition.encode("ascii"), job.sibling_definition_sha256
        )
    except (DefinitionRefusedError, UnicodeEncodeError):
        raise ScenarioRunError("CompiledRefused") from None
    if sibling.id != job.connector_id:
        raise ScenarioRunError("CompiledRefused")
    return sibling


def _shipped(job: CheckJob) -> CompiledDefinition | None:
    if job.shipped_definition is None and job.shipped_definition_sha256 is None:
        return None
    if job.shipped_definition is None or job.shipped_definition_sha256 is None:
        raise ScenarioRunError("CompiledRefused")
    try:
        shipped = verify_compiled(
            job.shipped_definition.encode("ascii"), job.shipped_definition_sha256
        )
    except (DefinitionRefusedError, UnicodeEncodeError):
        raise ScenarioRunError("CompiledRefused") from None
    if shipped.id != job.connector_id:
        raise ScenarioRunError("CompiledRefused")
    return shipped


async def check_purity(
    checker: Checker, request_names: Sequence[str], action_ids: Sequence[str]
) -> list[ConnectorScenarioFailure]:
    """CG7, K6: every operation that sends a named read, and every native dry run, leaves
    the digest unchanged. A query whose example needs an action first gets it performed
    for real before its digest is taken (``_prepare``), so only the read is proven.

    A timeout proves nothing: the outcome is unknown, and the product may still act after
    the digest is taken (BD-003). Nor does a request the product refused (CN-040): an
    endpoint the mock world does not model answers 4xx and changes nothing. A script's dry
    run proves the state it leaves, not which of its requests it sent: its non-GET reads
    are proven only where a declarative operation sends them (CN-040)."""
    failures: list[ConnectorScenarioFailure] = []
    covered: set[str] = set()
    performed: set[str] = set()
    names = set(request_names)
    for operation in replay.operations(checker.compiled):
        dry = operation.kind == "action"
        script_dry_run = dry and operation.script and checker.runs(operation)
        if dry and operation.name not in action_ids and not script_dry_run:
            continue
        if not dry and operation.request not in names:
            continue
        expectation = f"purity-{operation.slug}"
        if not checker.runs(operation):
            failures.append(_failure(expectation, Reason.MISSING, operation.request, ["script"]))
            continue
        unprepared = await _prepare(checker, operation, performed)
        if unprepared is not None:
            failures.append(unprepared)
            continue
        before = await checker.digest()
        try:
            await checker.call(operation, dry_run=True, key=f"purity-{operation.slug}")
        except (ConnectorError, ExampleMissingError) as error:
            if not _sent(error):
                failures.append(_failure(expectation, Reason.MISSING, operation.request))
                continue
            if isinstance(error, ConnectorTimeoutError):
                failures.append(_failure(expectation, Reason.TIMEOUT, operation.request))
                continue
            if not operation.script:
                failures.append(
                    _failure(expectation, Reason.UNEXPECTED, operation.request, ["status"])
                )
                continue
        changed = before.changed(await checker.digest())
        if changed:
            failures.append(
                _failure(
                    expectation, Reason.STATE_CHANGED, operation.request, _collections(changed)
                )
            )
        if not operation.script:
            covered.add(operation.request)
    for name in sorted(names - covered):
        if not any(f.request_name == name for f in failures):
            failures.append(_failure(f"purity-{name}".replace("_", "-"), Reason.MISSING, name))
    return failures


def _actions(checker: Checker, action_ids: Sequence[str]) -> list[Operation]:
    wanted = set(action_ids)
    return [
        o
        for o in replay.operations(checker.compiled)
        if o.kind == "action" and (not wanted or o.name in wanted)
    ]


async def check_confinement(
    checker: Checker, action_ids: Sequence[str]
) -> list[ConnectorScenarioFailure]:
    """CG12: an action changes only objects of its targets."""
    failures: list[ConnectorScenarioFailure] = []
    for operation in _actions(checker, action_ids):
        expectation = f"confinement-{operation.slug}"
        params = replay.example_action(operation.name or "")
        if not checker.runs(operation) or params is None:
            reason_fields = ["params"] if checker.runs(operation) else ["script"]
            failures.append(_failure(expectation, Reason.MISSING, operation.request, reason_fields))
            continue
        before = await checker.digest()
        try:
            await checker.call(operation, key=f"confine-{operation.slug}")
        except ConnectorError as error:
            failures.append(_failure(expectation, Reason.UNEXPECTED, operation.request, ["status"]))
            log.info("confinement call failed", code=replay.failure_code(error))
        changed = before.changed(await checker.digest())
        targets = _targets(params)
        outside = [c for c in changed if not (c.entity_ids & targets)]
        if outside:
            failures.append(
                _failure(
                    expectation, Reason.OUTSIDE_TARGETS, operation.request, _collections(outside)
                )
            )
    return failures


async def check_idempotency(
    checker: Checker, action_ids: Sequence[str]
) -> list[ConnectorScenarioFailure]:
    """CG13: the same idempotency key twice acts once."""
    failures: list[ConnectorScenarioFailure] = []
    for operation in _actions(checker, action_ids):
        expectation = f"idempotency-{operation.slug}"
        if not checker.runs(operation) or replay.example_action(operation.name or "") is None:
            fields = ["params"] if checker.runs(operation) else ["script"]
            failures.append(_failure(expectation, Reason.MISSING, operation.request, fields))
            continue
        key = f"idem-{operation.slug}-{secrets.token_hex(4)}"
        try:
            await checker.call(operation, key=key)
        except ConnectorError:
            failures.append(_failure(expectation, Reason.UNEXPECTED, operation.request, ["status"]))
            continue
        once = await checker.digest()
        try:
            await checker.call(operation, key=key)
        except ConnectorError:
            failures.append(_failure(expectation, Reason.UNEXPECTED, operation.request, ["status"]))
        changed = once.changed(await checker.digest())
        if changed:
            failures.append(
                _failure(expectation, Reason.ACTED_TWICE, operation.request, _collections(changed))
            )
    return failures


EXPECTED: Final[dict[FaultMode, tuple[type[ConnectorError], ...]]] = {
    "refused": (PermanentConnectorError,),
    "rate_limited": (RateLimitedError,),
    "unavailable": (ConnectorUnavailableError,),
    "timeout": (ConnectorTimeoutError,),
    "malformed": (InvalidConnectorResponseError,),
}


def _family_ok(mode: FaultMode, error: ConnectorError) -> bool:
    if not isinstance(error, EXPECTED[mode]):
        return False
    return mode != "refused" or not isinstance(error, InvalidConnectorResponseError)


async def check_error_mapping(checker: Checker) -> list[ConnectorScenarioFailure]:
    """Each request, through the first operation that sends it, with each fault."""
    failures: list[ConnectorScenarioFailure] = []
    seen: set[str] = set()
    checker.build(timeout=checker.settings.error_timeout_seconds)
    admin = checker.world.admin
    for operation in replay.operations(checker.compiled):
        if operation.script or operation.request in seen:
            continue
        seen.add(operation.request)
        for mode in FAULTS:
            expectation = f"errors-{operation.slug}-{mode.replace('_', '-')}"
            try:
                await admin.inject_fault(
                    checker.tenant_id,
                    checker.compiled.id,
                    mode,
                    hang_seconds=checker.settings.hang_seconds,
                )
            except ConnectorError as error:
                raise ScenarioRunError(f"FaultUnavailable: {type(error).__name__}") from None
            try:
                await checker.call(operation, key=f"errors-{operation.slug}-{mode}")
            except ExampleMissingError:
                failures.append(
                    _failure(expectation, Reason.MISSING, operation.request, ["params"])
                )
            except ConnectorError as error:
                if not _sent(error):
                    failures.append(_failure(expectation, Reason.UNEXPECTED, operation.request))
                elif not _family_ok(mode, error):
                    failures.append(
                        _failure(expectation, Reason.WRONG_ERROR_FAMILY, operation.request)
                    )
            else:
                failures.append(
                    _failure(expectation, Reason.WRONG_ERROR_FAMILY, operation.request, ["status"])
                )
            with contextlib.suppress(ConnectorError):
                await admin.inject_fault(checker.tenant_id, checker.compiled.id, "none")
    return failures


def step_status(error: BaseException) -> StepStatus:
    if isinstance(error, RateLimitedError):
        return "rate_limited"
    if isinstance(error, ConnectorTimeoutError):
        return "timeout"
    if isinstance(error, InvalidConnectorResponseError):
        return "invalid_response"
    if isinstance(error, PermanentConnectorError | ExampleMissingError):
        return "refused"
    return "unavailable"


@dataclass(frozen=True)
class _Seen:
    count: int | None = None
    ids: frozenset[str] = frozenset()
    kinds: frozenset[str] = frozenset()


def _seen(result: object) -> _Seen:
    if isinstance(result, list):
        events = [r for r in result if isinstance(r, ConnectorEvent)]
        items = [r for r in result if isinstance(r, InventoryItem)]
        if events:
            return _Seen(
                len(result), frozenset(e.id for e in events), frozenset(e.kind for e in events)
            )
        if items:
            return _Seen(
                len(result),
                frozenset(i.entity_id for i in items),
                frozenset(i.kind.value for i in items),
            )
        return _Seen(len(result))
    if isinstance(result, QueryResult):
        ids = frozenset(str(i["id"]) for i in result.items if isinstance(i.get("id"), str | int))
        return _Seen(len(result.items), ids)
    if isinstance(result, ExecutionResult):
        return _Seen(len(result.targets), frozenset(result.targets))
    return _Seen()


async def _run_step(
    checker: Checker, step: ScenarioStep, scenario_id: str
) -> tuple[StepStatus, str | None, _Seen]:
    compiled = checker.compiled
    plan = compiled.connector
    if step.inject is not None:
        spec = step.inject
        try:
            event = InjectEvent(
                product=compiled.id,
                kind=spec.kind,
                payload=dict(spec.payload),
                at=spec.at,
                event_id=spec.event_id,
                entity_ids=list(spec.entity_ids),
                target=spec.target,
            )
            await checker.world.admin.inject(checker.tenant_id, [event])
        except (ConnectorError, ValidationError) as error:
            return (
                ("refused" if not isinstance(error, ConnectorError) else step_status(error)),
                None,
                _Seen(),
            )
        return "ok", None, _Seen()
    role: replay.Role
    if step.fetch is not None:
        role = step.role or ("source" if compiled.source is not None else "connector")
        connector = checker.connectors.get(role)
        if connector is None:
            return "refused", None, _Seen()
        block = compiled.source if role == "source" else compiled.connector
        plan_of = getattr(block, step.fetch, None) if block is not None else None
        request = getattr(plan_of, "request", None)
        try:
            if step.fetch == "events":
                since = step.since or fixture_since(checker.world.clock)
                found: object = await connector.fetch_events(since)
            else:
                found = await connector.fetch_inventory()
        except ConnectorError as error:
            return step_status(error), request if isinstance(request, str) else None, _Seen()
        return "ok", request if isinstance(request, str) else None, _seen(found)
    connector = checker.connectors.get("connector")
    if connector is None or plan is None:
        return "refused", None, _Seen()
    if step.query is not None:
        request = plan.queries.get(step.query)
        sibling = checker.sibling.connector if checker.sibling is not None else None
        if request is None and checker.queries is not None and sibling is not None:
            connector, request = checker.queries, sibling.queries.get(step.query)
        try:
            result: object = await connector.query(step.query, dict(step.params))
        except ConnectorError as error:
            return step_status(error), request, _Seen()
        return "ok", request, _seen(result)
    action_id = step.action or ""
    implementation = plan.actions.get(action_id)
    request = implementation.request_names()[0] if implementation is not None else None
    try:
        params = action_kind(action_id).params_model.model_validate(dict(step.params))
    except (ValidationError, ConnectorError, ValueError):
        return "refused", request, _Seen()
    key = step.idempotency_key or f"scn-{scenario_id}-{step.id}"[:100]
    try:
        result = await connector.execute(
            action_id, params, dry_run=step.dry_run, idempotency_key=key
        )
    except ConnectorError as error:
        return step_status(error), request, _Seen()
    return "ok", request, _seen(result)


async def run_author_scenario(
    checker: Checker, loaded: LoadedConnectorScenario
) -> list[ConnectorScenarioFailure]:
    failures: list[ConnectorScenarioFailure] = []
    for step in loaded.scenario.steps:
        before = await checker.digest()
        status, request, seen = await _run_step(checker, step, loaded.scenario_id)
        changed = before.changed(await checker.digest())
        observed = ObservedStep(
            status=status,
            request_name=request,
            count=seen.count,
            ids=seen.ids,
            kinds=seen.kinds,
            world_changed=bool(changed),
            changed=tuple(c.entity_ids for c in changed),
        )
        failures.extend(check_step(step, observed))
    return failures


def _compiled(job: CheckJob) -> CompiledDefinition:
    try:
        compiled = verify_compiled(job.compiled.encode("ascii"), job.compiled_sha256)
    except (DefinitionRefusedError, UnicodeEncodeError):
        raise ScenarioRunError("CompiledRefused") from None
    if compiled.id != job.connector_id:
        raise ScenarioRunError("CompiledRefused")
    return compiled


def _scenario(job: CheckJob) -> LoadedConnectorScenario:
    if job.scenario is None or job.scenario_id is None:
        raise ScenarioRunError("ScenarioMissing")
    try:
        raw = base64.b64decode(job.scenario, validate=True)
    except ValueError:
        raise ScenarioRunError("ScenarioInvalid") from None
    if scenario_sha256(raw) != job.scenario_sha256:
        raise ScenarioRunError("HashMismatch: scenario")
    try:
        return parse_connector_scenario(raw, job.scenario_id)
    except ConnectorScenarioError:
        raise ScenarioRunError("ScenarioInvalid") from None


async def run_check(
    job: CheckJob, world: ScenarioWorld, settings: ConnectorScenarioSettings | None = None
) -> ScenarioResult:
    """One generated check or author scenario of ``job`` on a fresh TEST tenant of
    ``world``; the tenant is deleted afterwards."""
    config = settings if settings is not None else ConnectorScenarioSettings()
    try:
        compiled = _compiled(job)
        shipped = _shipped(job)
        sibling = _sibling(job)
        loaded = _scenario(job) if job.check is ConnectorScenarioCheck.AUTHOR_SCENARIO else None
        baseline: Literal["demo", "inventory"] = (
            loaded.scenario.baseline if loaded is not None else "demo"
        )
        tenant = await world.create_tenant(baseline)
    except ScenarioRunError as error:
        return ScenarioResult(status=ConnectorRunStatus.ERROR, error_summary=error.summary)
    try:
        scripts = _decoded_scripts(job)
    except ScenarioRunError as error:
        await world.delete_tenant(tenant)
        return ScenarioResult(status=ConnectorRunStatus.ERROR, error_summary=error.summary)
    checker = Checker(
        world,
        compiled,
        tenant,
        config,
        scripts=scripts,
        shipped_prerequisites=job.shipped_prerequisites,
        shipped=shipped,
        sibling=sibling,
    )
    try:
        checker.build()
        if job.check is ConnectorScenarioCheck.READ_PURITY:
            failures = await check_purity(checker, job.request_names, job.action_ids)
        elif job.check is ConnectorScenarioCheck.TARGET_CONFINEMENT:
            failures = await check_confinement(checker, job.action_ids)
        elif job.check is ConnectorScenarioCheck.IDEMPOTENCY:
            failures = await check_idempotency(checker, job.action_ids)
        elif job.check is ConnectorScenarioCheck.ERROR_MAPPING:
            failures = await check_error_mapping(checker)
        elif loaded is not None:
            failures = await run_author_scenario(checker, loaded)
        else:
            failures = []
    except ScenarioRunError as error:
        return ScenarioResult(status=ConnectorRunStatus.ERROR, error_summary=error.summary)
    except ConnectorError as error:
        summary = f"ConnectorError: {replay.failure_code(error)}"
        return ScenarioResult(status=ConnectorRunStatus.ERROR, error_summary=summary)
    finally:
        await world.delete_tenant(tenant)
    script_only = [f for f in failures if f.fields == ["script"]]
    if script_only and len(script_only) == len(failures):
        return ScenarioResult(
            status=ConnectorRunStatus.ERROR,
            failures=failures[:MAX_FAILURES],
            error_summary="ScriptsNotRun",
        )
    status = ConnectorRunStatus.FAILED if failures else ConnectorRunStatus.PASSED
    return ScenarioResult(status=status, failures=failures[:MAX_FAILURES])


def _existing(paths: Sequence[str]) -> list[str]:
    seen: list[str] = []
    for candidate in paths:
        for path in (candidate, os.path.realpath(candidate)):
            if path and os.path.exists(path) and path not in seen:
                seen.append(path)
    return seen


def _port(url: str) -> int | None:
    try:
        parts = urlsplit(url)
        return parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:
        return None


def child_policy(private: Path, env: Mapping[str, str]) -> "ChildPolicy":
    """The child's allow-list: the code, the system files name resolution and TLS read,
    in ``http`` mode the dev secrets file (its scenario token) and the mock world's port;
    its private directory. No database, no repository, no ``/proc``."""
    from knots.sandbox import default_read_paths

    from vibesoar_worker.flows import confine

    http = env.get("VIBESOAR_DEMO_CONNECTORS") == "http"
    code = [*default_read_paths(), *(p for p in sys.path if p), *confine.SYSTEM_DIRS]
    read = [*confine.SYSTEM_SHARE, *confine.ETC_FILES, *confine.DEV_FILES]
    secrets_file = env.get("VIBESOAR_DEV_SECRETS_FILE")
    if http and secrets_file:
        read.append(secrets_file)
    ports: list[int] = []
    world = env.get("VIBESOAR_MOCK_WORLD_URL")
    if http:
        port = _port(world or "http://127.0.0.1:8010")
        if port is not None:
            ports.append(port)
    return confine.ChildPolicy(
        read_exec=tuple(_existing(code)),
        read=tuple(_existing(read)),
        write=tuple(_existing([str(private)])),
        ports=tuple(sorted(set(ports))),
        http=http,
    )


def child_main() -> int:
    from vibesoar_worker.flows import confine

    try:
        job = CheckJob.model_validate_json(sys.stdin.buffer.read(8 * 1024 * 1024))
    except ValidationError:
        return 2
    policy = child_policy(Path.cwd(), os.environ)
    refused = confine.confine_child(policy)
    if refused is not None:
        result = ScenarioResult(status=ConnectorRunStatus.ERROR, error_summary=refused)
    else:
        result = asyncio.run(_child(job))
    Path(job.result_path).write_text(result.model_dump_json(), encoding="utf-8")
    return 0


async def _child(job: CheckJob) -> ScenarioResult:
    try:
        world = world_from_env()
    except (ValueError, OSError) as error:
        return ScenarioResult(
            status=ConnectorRunStatus.ERROR,
            error_summary=f"WorldUnavailable: {type(error).__name__}",
        )
    try:
        return await run_check(job, world)
    finally:
        await world.aclose()


def child_environment() -> dict[str, str]:
    """No database URL and no ``VIBESOAR_*`` setting but the mock world's, the egress
    policy's and this harness's own. The connector CA setting is not taken from here: it
    names the copy :func:`run_in_child` writes (``write_child_ca``, AN-052)."""
    return {
        k: v
        for k, v in os.environ.items()
        if k in CHILD_ENV or k in WORLD_ENV or k.startswith("VIBESOAR_CONNECTOR_SCENARIOS_")
    }


async def run_in_child(job: CheckJob, budget_seconds: float) -> ScenarioResult:
    """Run ``job`` in a confined child process with a private directory; kill it after
    ``budget_seconds``. Only its result file is read, and validated. The child trusts a
    copy of this process's checked connector CA bundle in that directory (AN-052)."""
    with tempfile.TemporaryDirectory(prefix="knots-connector-check-") as private:
        try:
            ca = write_child_ca(Path(private))
        except ConnectorCaFileError as error:
            summary = f"ConnectorCaRefused: {error.reason.value}"
            return ScenarioResult(status=ConnectorRunStatus.ERROR, error_summary=summary)
        result_path = Path(private) / "result.json"
        payload = job.model_copy(update={"result_path": str(result_path)})
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            "-m",
            "vibesoar_worker.connectors.scenarios",
            "child",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            cwd=private,
            env={**child_environment(), **ca, "HOME": private, "TMPDIR": private},
            start_new_session=True,
        )
        try:
            async with asyncio.timeout(budget_seconds):
                await process.communicate(payload.model_dump_json(by_alias=True).encode())
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()
            return ScenarioResult(status=ConnectorRunStatus.ERROR, error_summary="Timeout")
        try:
            return ScenarioResult.model_validate_json(
                await asyncio.to_thread(result_path.read_bytes)
            )
        except (OSError, ValidationError):
            summary = f"RunnerCrashed: exit {process.returncode}"
            return ScenarioResult(status=ConnectorRunStatus.ERROR, error_summary=summary)


class Runner(Protocol):
    def __call__(self, job: CheckJob, budget_seconds: float) -> Awaitable[ScenarioResult]: ...


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class ScenarioRunOutcome:
    run_id: uuid.UUID
    check: ConnectorScenarioCheck
    status: ConnectorRunStatus
    invalidated: bool


async def _job_of(
    sessions: async_sessionmaker[AsyncSession], run_id: uuid.UUID, files: FileSettings
) -> tuple[CheckJob | ScenarioResult, db.ConnectorScenarioRun, db.ConnectorVersion] | None:
    async with sessions() as session, session.begin():
        run = await session.get(db.ConnectorScenarioRun, run_id)
        if run is None or run.status is not ConnectorRunStatus.RUNNING:
            return None
        row = await session.get(db.ConnectorVersion, run.version_id)
        if row is None:
            return None
    data = replay.stored_compiled(row)
    if data is None or row.compiled_sha256 is None:
        return (
            ScenarioResult(status=ConnectorRunStatus.ERROR, error_summary="NotCompiled"),
            run,
            row,
        )
    if row.commit_sha is not None and run.commit_sha != row.commit_sha:
        return (
            ScenarioResult(status=ConnectorRunStatus.ERROR, error_summary="StaleCommit"),
            run,
            row,
        )
    scenario: str | None = None
    scripts: dict[str, str] = {}
    needs_scripts = _has_scripts(data)
    if run.check is ConnectorScenarioCheck.AUTHOR_SCENARIO or needs_scripts:
        try:
            version = await replay.version_files(files, row)
        except VersionFilesError as error:
            return (
                ScenarioResult(status=ConnectorRunStatus.ERROR, error_summary=error.code),
                run,
                row,
            )
        scripts = script_files(row.connector_id, version) if needs_scripts else {}
    if run.check is ConnectorScenarioCheck.AUTHOR_SCENARIO:
        found = scenario_files(version)
        raw = found.get(run.scenario_id or "")
        if raw is None:
            return (
                ScenarioResult(status=ConnectorRunStatus.ERROR, error_summary="ScenarioMissing"),
                run,
                row,
            )
        scenario = base64.b64encode(raw).decode("ascii")
    job = CheckJob(
        connector_id=row.connector_id,
        compiled=data.decode("ascii"),
        compiled_sha256=row.compiled_sha256,
        check=run.check,
        request_names=list(run.request_names),
        action_ids=list(run.action_ids),
        scenario_id=run.scenario_id,
        scenario_sha256=run.scenario_sha256,
        scenario=scenario,
        scripts=scripts,
    )
    return job, run, row


def _has_scripts(compiled: bytes) -> bool:
    """Whether a stored compiled value implements an action with a script."""
    try:
        found = CompiledDefinition.model_validate_json(compiled)
    except ValidationError:
        return False
    plan = found.connector
    return plan is not None and any(
        isinstance(a, ScriptImplementation) for a in plan.actions.values()
    )


async def _in_process(job: CheckJob, budget_seconds: float) -> ScenarioResult:
    world = world_from_env()
    try:
        async with asyncio.timeout(budget_seconds):
            return await run_check(job, world)
    except TimeoutError:
        return ScenarioResult(status=ConnectorRunStatus.ERROR, error_summary="Timeout")
    finally:
        await world.aclose()


async def finish_scenario_run(
    sessions: async_sessionmaker[AsyncSession],
    run_id: uuid.UUID,
    result: ScenarioResult,
    now: datetime,
) -> ScenarioRunOutcome | None:
    """Store a result on a ``running`` row; a failed purity proof makes the version
    ``invalid`` (CG7)."""
    async with sessions() as session, session.begin():
        run = await session.get(db.ConnectorScenarioRun, run_id, with_for_update=True)
        if run is None or run.status is not ConnectorRunStatus.RUNNING:
            return None
        status = result.status
        failures = result.failures
        if status is ConnectorRunStatus.FAILED and not failures:
            status = ConnectorRunStatus.ERROR
        run.status = status
        run.failures = [
            f.model_dump(mode="json", by_alias=True, exclude_none=True) for f in failures
        ]
        run.finished_at = max(now, run.started_at)
        invalidated = False
        if run.check is ConnectorScenarioCheck.READ_PURITY and status is ConnectorRunStatus.FAILED:
            version = await session.get(db.ConnectorVersion, run.version_id, with_for_update=True)
            if version is not None and version.commit_sha == run.commit_sha:
                invalidated = await replay.invalidate(
                    session,
                    version,
                    check=ConnectorScenarioCheck.READ_PURITY.value,
                    run_ids=[run.id],
                    codes=[f.reason.value for f in failures],
                    now=run.finished_at,
                )
        return ScenarioRunOutcome(run.id, run.check, status, invalidated)


async def execute_scenario_runs(
    sessions: async_sessionmaker[AsyncSession],
    run_ids: Sequence[uuid.UUID],
    *,
    settings: ConnectorScenarioSettings | None = None,
    files: FileSettings | None = None,
    runner: Runner | None = None,
    now: Clock = _now,
) -> list[ScenarioRunOutcome]:
    """Fill the ``running`` scenario runs ``run_ids`` one after the other, each in a fresh
    TEST tenant (a child process each unless ``in_child`` is off)."""
    config = settings if settings is not None else ConnectorScenarioSettings()
    places = files if files is not None else FileSettings.from_env()
    run_one: Runner = runner or (run_in_child if config.in_child else _in_process)
    done: list[ScenarioRunOutcome] = []
    for run_id in list(run_ids)[:MAX_RUNS_PER_JOB]:
        found = await _job_of(sessions, run_id, places)
        if found is None:
            continue
        job, run, row = found
        result = (
            job if isinstance(job, ScenarioResult) else await run_one(job, config.timeout_seconds)
        )
        outcome = await finish_scenario_run(sessions, run_id, result, now())
        log.info(
            "connector scenario run finished",
            run=str(run_id),
            connector=row.connector_id,
            version=row.version,
            check=run.check.value,
            scenario=run.scenario_id,
            status=result.status.value,
            error=result.error_summary,
        )
        if outcome is not None:
            done.append(outcome)
    return done


class RunJob(ContractModel):
    run_ids: list[uuid.UUID] = Field(min_length=1, max_length=MAX_RUNS_PER_JOB)


def _sessions() -> async_sessionmaker[AsyncSession]:
    from vibesoar_db.engine import async_engine
    from vibesoar_db.rls import system_sessions
    from vibesoar_worker.settings import Settings

    return system_sessions(async_engine(Settings().database_url.get_secret_value()))


_SESSIONS: list[async_sessionmaker[AsyncSession]] = []


def worker_sessions() -> async_sessionmaker[AsyncSession]:
    if not _SESSIONS:
        _SESSIONS.append(_sessions())
    return _SESSIONS[0]


def _job(run_ids: list[str]) -> RunJob | None:
    try:
        return RunJob.model_validate({"run_ids": run_ids})
    except ValidationError:
        log.warning("connector job rejected")
        return None


async def run_tests_task(run_ids: list[str]) -> None:
    """``vibesoar.connectors.run_tests`` (CN-020 queues it with the running test runs)."""
    job = _job(run_ids)
    if job is not None:
        await replay.execute_test_runs(worker_sessions(), job.run_ids)


async def run_scenarios_task(run_ids: list[str]) -> None:
    """``vibesoar.connectors.run_scenarios`` (CN-020 queues it at deploy and on request)."""
    job = _job(run_ids)
    if job is not None:
        await execute_scenario_runs(worker_sessions(), job.run_ids)


def register_tasks(app: procrastinate.App | None = None) -> None:
    """Register both tasks on the worker's app (idempotent). The package's
    ``__init__`` calls it, so a child started with ``-m`` never registers them twice."""
    if app is None:
        from vibesoar_worker.app import app as worker_app

        app = worker_app
    if TEST_TASK not in app.tasks:
        app.task(name=TEST_TASK, queue=QUEUE)(run_tests_task)
    if SCENARIO_TASK not in app.tasks:
        app.task(name=SCENARIO_TASK, queue=QUEUE)(run_scenarios_task)


@dataclass
class DefinitionReport:
    connector_id: str
    replay_total: int = 0
    replay_failed: list[str] = field(default_factory=list)
    checks: dict[str, ScenarioResult] = field(default_factory=dict)
    refused: str | None = None

    @property
    def passed(self) -> bool:
        if self.refused is not None or self.replay_failed:
            return False
        return all(r.status is ConnectorRunStatus.PASSED for r in self.checks.values())


def planned_jobs(
    compiled: CompiledDefinition, canonical: bytes, digest: str, files: Mapping[str, bytes]
) -> list[CheckJob]:
    """The checks CN-020 starts at deploy (``facts.planned_checks``), for the working tree."""
    plan = compiled.connector
    actions = sorted(plan.actions) if plan is not None else []
    base = CheckJob(
        connector_id=compiled.id,
        compiled=canonical.decode("ascii"),
        compiled_sha256=digest,
        check=ConnectorScenarioCheck.ERROR_MAPPING,
        scripts=script_files(compiled.id, files),
    )
    jobs: list[CheckJob] = []
    proven = sorted(replay.proven_names(compiled))
    if proven:
        native = sorted(purity_required(compiled).native_dry_runs)
        jobs.append(
            base.model_copy(
                update={
                    "check": ConnectorScenarioCheck.READ_PURITY,
                    "request_names": proven[:50],
                    "action_ids": native[:50],
                }
            )
        )
    jobs.append(base)
    if actions:
        for check in (
            ConnectorScenarioCheck.IDEMPOTENCY,
            ConnectorScenarioCheck.TARGET_CONFINEMENT,
        ):
            jobs.append(base.model_copy(update={"check": check, "action_ids": actions[:50]}))
    for scenario_id, raw in sorted(scenario_files(files).items()):
        jobs.append(
            base.model_copy(
                update={
                    "check": ConnectorScenarioCheck.AUTHOR_SCENARIO,
                    "scenario_id": scenario_id,
                    "scenario_sha256": scenario_sha256(raw),
                    "scenario": base64.b64encode(raw).decode("ascii"),
                }
            )
        )
    return jobs


async def test_definition(directory: Path, settings: ConnectorScenarioSettings) -> DefinitionReport:
    """Replay tests and every generated check and scenario of one working-tree folder."""
    report = DefinitionReport(directory.name)
    try:
        folder = read_directory(directory)
        compilation = folder.compile()
    except DefinitionRefusedError as error:
        report.refused = error.refusals[0].reason.value if error.refusals else "refused"
        return report
    compiled = compilation.compiled
    replayed = await replay.replay_definition(compiled, folder.files)
    await replay.run_script_tests(compiled, folder.files, replayed)
    report.replay_total = replayed.total
    report.replay_failed = [f"{t.test_id} ({t.reason})" for t in replayed.failed]
    report.replay_failed += [f"script:{a} (not run)" for a in replayed.scripts_not_run]
    if not replay.modelled(compiled.id):
        return report
    for job in planned_jobs(compiled, compilation.canonical_json, compilation.sha256, folder.files):
        world = in_process_world()
        try:
            result = await run_check(job, world, settings)
        finally:
            await world.aclose()
        label = job.check.value if job.scenario_id is None else f"scenario:{job.scenario_id}"
        report.checks[label] = result
    return report


def _describe(report: DefinitionReport) -> list[str]:
    if report.refused is not None:
        return [f"FAIL {report.connector_id}: refused ({report.refused})"]
    word = "ok  " if report.passed else "FAIL"
    checks = ", ".join(f"{k} {v.status.value}" for k, v in report.checks.items())
    lines = [
        f"{word} {report.connector_id}: replay {report.replay_total - len(report.replay_failed)}"
        f"/{report.replay_total}" + (f"; {checks}" if checks else "")
    ]
    lines += [f"     replay {t}" for t in report.replay_failed[:20]]
    for label, result in report.checks.items():
        for failure in result.failures[:10]:
            fields = ",".join(failure.fields)
            lines.append(
                f"     {label}: {failure.expectation_id} {failure.reason.value}"
                + (f" [{failure.request_name}]" if failure.request_name else "")
                + (f" ({fields})" if fields else "")
            )
        if result.error_summary:
            lines.append(f"     {label}: error {result.error_summary}")
    return lines


def definition_folders(root: Path) -> list[Path]:
    return sorted(p for p in root.iterdir() if p.is_dir() and (p / "connector.yaml").is_file())


async def run_working_tree(
    root: Path, names: Sequence[str], settings: ConnectorScenarioSettings
) -> list[DefinitionReport]:
    folders = await asyncio.to_thread(definition_folders, root)
    if names:
        folders = [p for p in folders if p.name in set(names)]
    return [await test_definition(p, settings) for p in folders]


def _quiet() -> None:
    """The in-process mock world logs every request; the CLI prints its own summary."""
    import logging

    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.WARNING))


def cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m vibesoar_worker.connectors.scenarios")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser(
        "run", help="replay tests and generated checks (make connectors-test)"
    )
    run.add_argument("--root", type=Path, default=Path("connectors"))
    run.add_argument("names", nargs="*")
    commands.add_parser("child", help="one check in a confined child (the worker starts it)")
    args = parser.parse_args(argv)
    if args.command == "child":
        return child_main()
    _quiet()
    settings = ConnectorScenarioSettings(error_timeout_seconds=0.3, hang_seconds=1.0)
    started = time.monotonic()
    reports = asyncio.run(run_working_tree(args.root, args.names, settings))
    for report in reports:
        for line in _describe(report):
            print(line)  # noqa: T201 - the CLI's output
    failed = [r for r in reports if not r.passed]
    print(  # noqa: T201 - the CLI's output
        f"{len(reports) - len(failed)} of {len(reports)} definitions passed "
        f"in {time.monotonic() - started:.1f} s"
    )
    return 1 if failed or not reports else 0


__all__ = [
    "FIXTURE_LOOKBACK",
    "FIXTURE_WORLD_AT",
    "SCENARIO_TASK",
    "TEST_TASK",
    "CheckJob",
    "ConnectorScenarioSettings",
    "ScenarioResult",
    "ScenarioRunOutcome",
    "ScenarioWorld",
    "check_confinement",
    "check_error_mapping",
    "check_idempotency",
    "check_purity",
    "cli",
    "execute_scenario_runs",
    "finish_scenario_run",
    "fixture_since",
    "in_process_world",
    "planned_jobs",
    "register_tasks",
    "run_author_scenario",
    "run_check",
    "run_in_child",
    "run_scenarios_task",
    "run_tests_task",
    "test_definition",
    "wall_clock",
    "with_shipped_definition",
    "world_from_env",
]


if __name__ == "__main__":
    sys.exit(cli())
