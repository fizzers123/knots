"""Replay tests of connector definitions and the ``run_tests`` job (ADR 0018 section 5
step 2, CN-022).

**Replay tests** run a compiled definition through the real ``DeclarativeConnector`` and
``RequestBroker`` (every guardrail of the broker applies) against a transport that never
leaves the process:

- every operation the definition offers is called once with the kinds' example params
  (``vibesoar_connectors_mock.examples``): ``health``, ``fetch_events`` and
  ``fetch_inventory`` of each block, every query kind, every declarative action dry and
  for real. So every request is **rendered** against the example params, and its answer
  is decoded: the envelope checked, every record **mapped** and validated as the SDK model
  or the query kind's result model;
- the answer of a request comes from ``connectors/<id>/fixtures/<request>.json`` (one
  page; a later call of the same request in one test from ``<request>-<n>.json`` when it
  exists). A request without a fixture is answered by a fresh in-process copy of the mock
  world with a fixed clock (the synthetic world the definition is written against), so
  the shipped baseline needs no fixtures; a product the mock world does not model needs
  them (``fixture_missing``).

Test ids are ``replay:<role>:<operation>`` (``replay:source:events``,
``replay:connector:query:device``, ``replay:connector:action:endpoint.isolate:dry``);
a failure is the test id and a reason code (the broker's refusal code, or an error family),
with the guardrail where the code is one. Never a value.

**Script tests** (``actions/test_<action>.py``) belong to CN-023: when
``vibesoar_worker.connectors.scripts.run_script_tests`` exists it runs them (in the flow
sandbox, with coverage); without it a version with scripts gets an ``error`` run with
``script:<action>`` reported as not run.

**The job** (``vibesoar.connectors.run_tests``, queued by CN-020 with the ``running``
rows of ``connector_test_runs``): for each run it verifies the stored compiled value
against its hash and today's guardrails (the guardrail suite again, ``guardrail_failures``),
reads the version's files at its commit (or the shipped baseline) and checks their content
hash, runs the replay and script tests, fills the run (counts and test ids), writes one
``replay`` check on the compiled hash (``connector_checks``), and moves a ``validated`` or
``in_test`` version whose replay or guardrails failed to ``invalid`` (with one audit
record ``connector.validated``, and any running shadow aborted). An ``error`` (files
unreadable, scripts not run) never makes a version invalid.
"""

import asyncio
import contextlib
import hashlib
import importlib
import json
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, Literal, Protocol, cast

import httpx
import structlog
from knots.repository import LocalGitRepository, RepositoryError
from pydantic import JsonValue, SecretStr, ValidationError
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ActionParams,
    Connector,
    ConnectorError,
    SecretNotFoundError,
    SecretRedactor,
    SecretsProvider,
)
from vibesoar_connector_sdk.broker import (
    ConnectorInstance,
    DeclarativeConnector,
    EgressPolicy,
    RequestBroker,
)
from vibesoar_connector_sdk.broker.broker import error_code
from vibesoar_connector_sdk.content import (
    DefinitionRefusedError,
    folder_sha256,
    purity_required,
    read_directory,
    verify_compiled,
)
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.kinds import action_kind
from vibesoar_connector_sdk.plan import CompiledDefinition, ScriptImplementation
from vibesoar_connectors_mock.examples import EXAMPLE_ACTION_PARAMS, EXAMPLE_QUERIES
from vibesoar_connectors_mock.taxii import RootEndpoint, root_endpoint
from vibesoar_contracts.connector_content import (
    AUDIT_VALIDATED,
    MAX_FAILURES,
    MAX_TESTS,
    ConnectorCheckKind,
    ConnectorFailure,
    ConnectorRole,
    ConnectorRunStatus,
    ConnectorShadowStatus,
    ConnectorTestEnvironment,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_contracts.cti import JSON_TYPE, TAXII_MEDIA_TYPE, taxii_media_type
from vibesoar_db import models as db
from vibesoar_worker.connectors.loader import LoaderSettings

log = structlog.get_logger("vibesoar.connectors.replay")

CONTENT_FOLDER: Final = "connectors"
WORLD_URL: Final = "http://mock-world"
"""The in-process mock world's base URL (never resolved: the transport is in process)."""
WORLD_HOST: Final = "mock-world"
REPLAY_NOW: Final = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
"""The fixed clock of the replay world, so answers are reproducible."""
REPLAY_SINCE: Final = REPLAY_NOW - timedelta(hours=1)
FIXTURE_MISSING: Final = "fixture_missing"
EXAMPLE_MISSING: Final = "example_missing"
SCRIPT_NOT_RUN: Final = "script_tests_not_run"
HASH_MISMATCH: Final = "hash_mismatch"
FILES_UNAVAILABLE: Final = "files_unavailable"
UNREADABLE: Final = frozenset({HASH_MISMATCH, "plan_invalid", "not_canonical"})
"""A stored value that cannot be read back: an ``error`` run, never a content failure."""
INVALIDATING: Final = frozenset({ConnectorVersionStatus.VALIDATED, ConnectorVersionStatus.IN_TEST})
"""The statuses a failed replay or purity proof moves to ``invalid`` (the state machine)."""
AGGREGATE_VERSION: Final = "connector_version"
GUARDRAILS: Final = {
    "secret_unavailable": "CG1",
    "egress_denied": "CG2",
    "path_refused": "CG3",
    "next_link_refused": "CG3",
    "header_refused": "CG4",
    "input_refused": "CG4",
    "too_many_pages": "CG5",
    "write_in_read_mode": "CG7",
    "read_not_proven": "CG7",
    "envelope_invalid": "CG8",
    "record_invalid": "CG8",
    "params_refused": "CG10",
    "definition_unsupported": "CG10",
    "write_budget_exceeded": "CG12",
    "testing_dry_run_only": "CG14",
}
"""The guardrail a broker code belongs to, for the failure records."""
Role = Literal["source", "connector"]


class MemorySecrets:
    """A secrets provider over values in memory (the replay world's own tokens)."""

    def __init__(self, values: Mapping[str, str]) -> None:
        self._values = dict(values)
        self._redactor = SecretRedactor()
        for value in self._values.values():
            self._redactor.register(value)

    def __repr__(self) -> str:
        return f"MemorySecrets(references={len(self._values)})"

    @property
    def redactor(self) -> SecretRedactor:
        return self._redactor

    async def get(self, reference: str) -> SecretStr:
        value = self._values.get(reference)
        if value is None:
            msg = "secret reference not found"
            raise SecretNotFoundError(msg)
        return SecretStr(value)


@dataclass(frozen=True)
class Operation:
    """One call a definition offers, and the request it sends."""

    role: Role
    kind: Literal["health", "events", "inventory", "query", "action"]
    request: str
    name: str | None = None
    """The query kind or the action id."""
    script: bool = False

    @property
    def label(self) -> str:
        if self.name is None:
            return f"{self.role}:{self.kind}"
        return f"{self.role}:{self.kind}:{self.name}"

    @property
    def slug(self) -> str:
        """The operation as an expectation id part (``query-device``, ``action-endpoint-
        isolate``)."""
        base = self.kind if self.name is None else f"{self.kind}-{self.name}"
        return base.replace(".", "-").replace("_", "-")


def operations(compiled: CompiledDefinition) -> list[Operation]:
    """Every operation of the definition: the source block's reads, then the connector
    block's reads, actions (in the examples' order) and queries (after the actions, so a
    query of what an action made has it: ``vuln.scan`` reads the scan ``vuln.start_scan``
    started)."""
    found: list[Operation] = []
    source = compiled.source
    if source is not None:
        found.append(Operation("source", "health", source.health))
        if source.events is not None:
            found.append(Operation("source", "events", source.events.request))
        if source.inventory is not None:
            found.append(Operation("source", "inventory", source.inventory.request))
    plan = compiled.connector
    if plan is not None:
        if plan.health is not None:
            found.append(Operation("connector", "health", plan.health))
        if plan.events is not None:
            found.append(Operation("connector", "events", plan.events.request))
        if plan.inventory is not None:
            found.append(Operation("connector", "inventory", plan.inventory.request))
        for action_id in ordered_actions(plan.actions):
            implementation = plan.actions[action_id]
            if isinstance(implementation, ScriptImplementation):
                found.append(
                    Operation("connector", "action", implementation.uses[0], action_id, True)
                )
            else:
                found.append(Operation("connector", "action", implementation.request, action_id))
        for kind, request in sorted(plan.queries.items()):
            found.append(Operation("connector", "query", request, kind))
    return found


def ordered_actions(actions: Mapping[str, object]) -> list[str]:
    """The definition's actions in the examples' order (valid in it, one after the other,
    against one world), then any without an example."""
    known = [a for a in EXAMPLE_ACTION_PARAMS if a in actions]
    return [*known, *sorted(set(actions) - set(known))]


def proven_names(compiled: CompiledDefinition) -> frozenset[str]:
    """Every request that needs the purity proof (non-``GET`` reads and native dry runs):
    the broker sends them in replay and in a TEST tenant, which is where they are proven."""
    purity = purity_required(compiled)
    names = set(purity.non_get_reads)
    plan = compiled.connector
    for action_id in purity.native_dry_runs if plan is not None else ():
        if plan is not None:
            names.update(plan.actions[action_id].request_names())
    return frozenset(names)


@dataclass(frozen=True)
class PreparedQuery:
    """A query example that names an object a fresh world does not have: ``prerequisite``
    is the action whose example, run for real once in that world, makes it."""

    params: dict[str, JsonValue]
    prerequisite: str


EXTRA_QUERIES: Final[dict[tuple[str, str], PreparedQuery]] = {
    ("tenable", "scan"): PreparedQuery({"scanId": 1001}, "vuln.start_scan"),
    ("taxii-cti-publish", "status"): PreparedQuery(
        {"statusId": "647a5d57-e3bc-5909-94ef-c5d4a3a13931"}, "cti.publish_objects"
    ),
}
"""Examples the mocks leave out because they need an action first: the scan the example
``vuln.start_scan`` starts in a fresh world is 1001; the status of the POST of the example
``cti.publish_objects`` (``UNMOCKED_ACTIONS``) is the mock's ``status_id_of`` its collection
and its objects' ids and versions (AN-034). Replay runs every action for real
before the queries (``operations``); ``read_purity``, which runs actions only as dry runs,
performs the prerequisite itself before it takes the read's digest (BD-004)."""


def query_prerequisite(connector_id: str, kind: str) -> str | None:
    """The action a query's example needs run first in a fresh world, or ``None``."""
    prepared = EXTRA_QUERIES.get((connector_id, kind))
    return None if prepared is None else prepared.prerequisite


def shipped_definitions() -> Path:
    """The shipped connector definitions (``connectors/<id>/``) where the loader finds its
    baseline: ``VIBESOAR_CONNECTOR_BASELINE_DIR``, else ``connectors/`` of the repository.
    The worker image installs the packages into its virtual environment and ships the
    definitions at ``/app/connectors`` (NB-025): never a path next to this file."""
    return LoaderSettings().connector_baseline_dir


def prerequisite_action(definition: CompiledDefinition, action_id: str) -> Operation | None:
    """The action ``action_id`` of ``definition`` as an operation, or ``None``."""
    return next(
        (o for o in operations(definition) if o.kind == "action" and o.name == action_id), None
    )


def shipped_prerequisite(compiled: CompiledDefinition, kind: str) -> CompiledDefinition | None:
    """**Only for a Bronze requests notebook (NB-020), and only when its caller asks for
    it** (NB-016's jobs: ``shipped_prerequisites``): the source's shipped connector
    definition when ``compiled`` lacks the prerequisite action of the query ``kind``'s
    example and the shipped one declares it; the actions stay there until the Act
    notebooks of NB-050. A connector definition never borrows an action: without its
    prerequisite its read stays unproven (CN-022)."""
    action_id = query_prerequisite(compiled.id, kind)
    if action_id is None:
        return None
    if compiled.connector is not None and action_id in compiled.connector.actions:
        return None
    try:
        shipped = read_directory(shipped_definitions() / compiled.id).compile().compiled
    except (DefinitionRefusedError, OSError):
        return None
    return shipped if prerequisite_action(shipped, action_id) is not None else None


UNMOCKED_QUERIES: Final[dict[tuple[str, str], dict[str, JsonValue]]] = {
    ("databricks-lakehouse", "hunt"): {
        "templateId": "sign_ins_of_user",
        "entityId": "user:jmeier",
        "since": "2026-05-10T00:00:00Z",
        "until": "2026-11-06T00:00:00Z",
    },
    ("databricks-lakehouse", "peer_baseline"): {
        "peerGroupId": "group:gg-zh-finance",
        "since": "2026-05-01",
        "until": "2026-11-01",
    },
    ("taxii-cti", "objects"): {"collectionId": "ebc76be2-9180-5b2d-810d-269de39a3b17"},
    ("taxii-cti", "object"): {
        "collectionId": "ebc76be2-9180-5b2d-810d-269de39a3b17",
        "objectId": "indicator--627a5ee1-7fc1-50f5-831c-256a269ef95a",
    },
}
"""Examples of kinds with no code mock at all (the lakehouse kinds, LY-032; ``cti.objects``
of the TAXII 2.1 server, AN-032, the read collection ``knots-cti``): the mock world's
model answers them, nothing has to run first."""


def example_query(
    connector_id: str, kind: str, *, compiled: CompiledDefinition | None = None
) -> dict[str, JsonValue] | None:
    """The example params of a query kind. A root-relative version (AN-038) tested at the
    mock world's endpoint of its product (:func:`mock_endpoint`) takes that endpoint's
    examples, which name its collection."""
    endpoint = None if compiled is None else mock_endpoint(compiled)
    if endpoint is not None and kind in endpoint.examples:
        return dict(endpoint.examples[kind])
    found = EXAMPLE_QUERIES.get((connector_id, kind))
    if found is None and (connector_id, kind) in EXTRA_QUERIES:
        found = EXTRA_QUERIES[(connector_id, kind)].params
    if found is None:
        found = UNMOCKED_QUERIES.get((connector_id, kind))
    if found is None:
        found = next((v for (_, k), v in sorted(EXAMPLE_QUERIES.items()) if k == kind), None)
    return None if found is None else dict(found)


_BANK: Final = "identity--e8523bf0-914a-5d7f-a9a4-c4c01afcd151"
_AMBER: Final[list[JsonValue]] = [
    "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
]
UNMOCKED_ACTIONS: Final[dict[str, dict[str, JsonValue]]] = {
    "cti.publish_objects": {
        "collectionId": "f2f265ab-38aa-5470-bad4-875f14209a37",
        "objects": [
            {
                "type": "identity",
                "spec_version": "2.1",
                "id": _BANK,
                "created": "2026-10-28T06:00:00.000Z",
                "modified": "2026-10-28T06:00:00.000Z",
                "name": "Example Privatbank AG",
                "identity_class": "organization",
                "object_marking_refs": list(_AMBER),
            },
            {
                "type": "sighting",
                "spec_version": "2.1",
                "id": "sighting--7d2b4c6e-8f1a-5b3c-9d4e-6f8a0b2c4d6e",
                "created": "2026-10-27T07:42:00.000Z",
                "modified": "2026-10-27T07:42:00.000Z",
                "created_by_ref": _BANK,
                "sighting_of_ref": "indicator--627a5ee1-7fc1-50f5-831c-256a269ef95a",
                "where_sighted_refs": [_BANK],
                "count": 1,
                "object_marking_refs": list(_AMBER),
            },
        ],
    },
}
"""Examples of action kinds with no code mock (AN-034: ``cti.publish_objects`` of
``taxii-cti-publish``, a fictional sighting of the C2 indicator into ``knots-sightings``):
the replay answers it from the definition's fixtures. Not a canary example: the kind has
no canary entity."""


def example_action(action_id: str) -> ActionParams | None:
    raw = EXAMPLE_ACTION_PARAMS.get(action_id) or UNMOCKED_ACTIONS.get(action_id)
    if raw is None:
        return None
    try:
        return action_kind(action_id).params_model.model_validate(raw)
    except (ValidationError, ConnectorError, ValueError):
        return None


class ExampleMissingError(Exception):
    """No example params for a query kind or an action (a kind without examples)."""


async def call(
    connector: Connector,
    operation: Operation,
    *,
    connector_id: str,
    since: datetime,
    dry_run: bool = False,
    idempotency_key: str = "replay",
    compiled: CompiledDefinition | None = None,
) -> object:
    """Call ``operation`` on ``connector`` with the example params (``compiled``: the
    version under test, for a root-relative one's examples, AN-038). Raises
    ``ConnectorError`` as the connector does, ``ExampleMissingError`` without examples."""
    if operation.kind == "health":
        return await connector.health()
    if operation.kind == "events":
        return await connector.fetch_events(since)
    if operation.kind == "inventory":
        return await connector.fetch_inventory()
    if operation.kind == "query" and operation.name is not None:
        params = example_query(connector_id, operation.name, compiled=compiled)
        if params is None:
            raise ExampleMissingError
        return await connector.query(operation.name, params)
    action = example_action(operation.name or "")
    if action is None or operation.name is None:
        raise ExampleMissingError
    return await connector.execute(
        operation.name, action, dry_run=dry_run, idempotency_key=idempotency_key
    )


def failure_code(error: BaseException) -> str:
    if isinstance(error, ExampleMissingError):
        return EXAMPLE_MISSING
    return error_code(error)


TOKEN_PATH_SUFFIX: Final = "/v1/token"  # noqa: S105 - a route, not a credential
REPLAY_TOKEN: Final[dict[str, JsonValue]] = {
    "access_token": "replay-access-token-0001",
    "token_type": "Bearer",
    "expires_in": 3600,
}


def _media(request: httpx.Request) -> str:
    """A fixture is answered in the media type the request asks for: TAXII 2.1's for a
    ``taxii`` request (AN-032), JSON otherwise."""
    return TAXII_MEDIA_TYPE if taxii_media_type(request.headers.get("Accept")) else JSON_TYPE


class ReplayTransport(httpx.AsyncBaseTransport):
    """Answers the request in progress from its fixture, else from ``fallback``."""

    def __init__(
        self, fixtures: Mapping[str, bytes], fallback: httpx.AsyncBaseTransport | None
    ) -> None:
        self._fixtures = dict(fixtures)
        self._fallback = fallback
        self.current: str | None = None
        self.calls = 0
        self.missing = False

    def start(self, request: str) -> None:
        self.current, self.calls, self.missing = request, 0, False

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """An OAuth M2M token request (LY-030's workspace) is never a fixture: the fallback
        answers it, else a replay token."""
        if request.method == "POST" and request.url.path.endswith(TOKEN_PATH_SUFFIX):
            if self._fallback is not None:
                return await self._fallback.handle_async_request(request)
            return httpx.Response(200, json=REPLAY_TOKEN)
        self.calls += 1
        name = self.current or ""
        data = self._fixtures.get(f"fixtures/{name}-{self.calls}.json") if self.calls > 1 else None
        if data is None:
            data = self._fixtures.get(f"fixtures/{name}.json")
        if data is not None:
            return httpx.Response(200, content=data, headers={"Content-Type": _media(request)})
        if self._fallback is not None:
            return await self._fallback.handle_async_request(request)
        self.missing = True
        return httpx.Response(404, json={"error": {"code": FIXTURE_MISSING, "message": "-"}})


def _clock() -> datetime:
    return REPLAY_NOW


def replay_world(connector_ids: Sequence[str]) -> tuple[httpx.AsyncBaseTransport, MemorySecrets]:
    """A fresh in-process mock world (PROD tenant, the demo baseline, signal sources that
    generate their rhythm on a fixed clock) and its connector tokens, in memory."""
    from vibesoar_connectors_mock.remote.wire import (
        ADMIN_TOKEN_REF,
        PROD_TENANT,
        token_ref,
    )
    from vibesoar_connectors_mock.scenario import build_demo_suite
    from vibesoar_connectors_mock.sources import build_sources
    from vibesoar_mockworld.app import create_app
    from vibesoar_mockworld.settings import MockWorldSettings
    from vibesoar_mockworld.world import World, Worlds

    tokens = {token_ref(c): f"replay-{uuid.uuid4().hex}" for c in connector_ids}
    secrets = MemorySecrets(tokens)
    world = World(
        PROD_TENANT,
        build_demo_suite(now=_clock),
        build_sources(generate=True, scheduled_outages=False, now=_clock),
        "demo",
        "off",
    )
    app = create_app(
        MockWorldSettings(),
        secrets_provider=secrets,
        admin_secrets=MemorySecrets({ADMIN_TOKEN_REF: f"replay-admin-{uuid.uuid4().hex}"}),
        worlds=Worlds(world),
        load_planters=False,
    )
    return httpx.ASGITransport(app=app), secrets


def modelled(connector_id: str) -> bool:
    """Whether the mock world models the product (K13): a wire profile, the Databricks
    workspace (LY-030), an OAuth product of its own (FT-021, Exabeam), or the TAXII 2.1
    servers (AN-031, ``taxii-cti``; AN-034, its writer ``taxii-cti-publish``, whose
    credential is a tenant's ``WRITER_CREDENTIAL``)."""
    from vibesoar_connectors_mock.remote.wire import (
        LAKEHOUSE_PROFILES,
        OAUTH_PRODUCTS,
        PROFILES,
    )
    from vibesoar_connectors_mock.taxii import TAXII_ID, WRITER_CREDENTIAL

    ids = {p.connector_id for p in PROFILES} | {p.connector_id for p in LAKEHOUSE_PROFILES}
    return connector_id in ids | OAUTH_PRODUCTS | {TAXII_ID, WRITER_CREDENTIAL}


async def _no_sleep(_seconds: float) -> None:
    return None


def root_relative(compiled: CompiledDefinition) -> bool:
    """Whether every block of ``compiled`` has the empty base path (AN-038): its API root is
    the instance's endpoint URL, not content."""
    blocks = [b for b in (compiled.source, compiled.connector) if b is not None]
    return bool(blocks) and all(b.base_path == "" for b in blocks)


def mock_endpoint(compiled: CompiledDefinition) -> RootEndpoint | None:
    """The mock world's endpoint of a root-relative version (AN-038,
    ``vibesoar_connectors_mock.taxii.ROOT_ENDPOINTS``), else ``None``: a version with its
    own base paths is tested at the mock world's URL as before, and a root-relative one of
    a product the mock models nowhere else gets nothing (its reads miss, K13)."""
    return root_endpoint(compiled.id) if root_relative(compiled) else None


def broker_for(
    compiled: CompiledDefinition,
    secrets: SecretsProvider,
    transport: httpx.AsyncBaseTransport | None,
    *,
    base_url: str = WORLD_URL,
    tenant: str = "prod",
    egress: EgressPolicy | None = None,
    policy: HttpPolicy | None = None,
) -> RequestBroker:
    """The broker of a definition under test on one mock world tenant: the tenant as the
    instance's attribute, the slot mapped to ``<id>/api-token`` of ``secrets``; a product
    the mock world serves with OAuth M2M (LY-030) gets the tenant's token route, through
    the same transport.

    A root-relative version (AN-038, :func:`root_relative`) takes its API root and its
    collection from the instance. TEST then replaces the instance's endpoint by the mock
    world's model of the product, as it replaces the host (:func:`mock_endpoint`): the
    base URL is the mock world's URL plus that API root, and the instance gains the
    attributes the mock answers to (``readCollections``). The tenant stays the TEST
    tenant's."""
    from vibesoar_worker.connectors.instances import mock_world_oauth

    endpoint = mock_endpoint(compiled)
    url = base_url if endpoint is None else base_url.rstrip("/") + endpoint.path
    attributes = {**(endpoint.attributes if endpoint is not None else {}), "tenant": tenant}
    instance = ConnectorInstance(
        connector_id=compiled.id,
        base_url=url,
        attributes=attributes,
        secret_refs={compiled.auth.slot: f"{compiled.id}/api-token"},
        oauth=mock_world_oauth(compiled.id, base_url=base_url, tenant=tenant),
    )
    http = HttpTransport(
        url,
        secrets,
        service="mock-world",
        policy=policy or HttpPolicy(max_retries=0),
        transport=transport,
        egress=egress or EgressPolicy([WORLD_HOST]),
        sleep=_no_sleep,
    )
    return RequestBroker(
        instance,
        compiled,
        secrets,
        http,
        proven=proven_names(compiled),
        token_transport=transport,
    )


def connector_for(broker: RequestBroker, role: Role) -> DeclarativeConnector:
    return DeclarativeConnector(broker.compiled, broker, role=ConnectorRole(role))


@dataclass(frozen=True)
class TestResult:
    test_id: str
    reason: str | None = None
    script: bool = False
    """A script test (CN-023), counted in ``ReplayReport.script_tests``."""

    @property
    def passed(self) -> bool:
        return self.reason is None

    def failure(self) -> ConnectorFailure:
        code = self.reason or "failed"
        return ConnectorFailure(test_id=self.test_id, reason=code, guardrail=GUARDRAILS.get(code))


@dataclass
class ReplayReport:
    tests: list[TestResult] = field(default_factory=list)
    """The replay tests, then the failed script tests."""
    script_tests: int = 0
    """Script tests run (CN-023), passed and failed."""
    scripts_not_run: list[str] = field(default_factory=list)
    script_coverage_percent: float | None = None

    @property
    def failed(self) -> list[TestResult]:
        return [t for t in self.tests if not t.passed]

    @property
    def total(self) -> int:
        return len([t for t in self.tests if not t.script]) + self.script_tests


async def replay_definition(
    compiled: CompiledDefinition,
    files: Mapping[str, bytes],
    *,
    shipped_prerequisites: bool = False,
) -> ReplayReport:
    """Every operation of ``compiled`` answered from ``files``' fixtures (else the
    in-process mock world). Never raises for content. ``shipped_prerequisites`` (a Bronze
    requests notebook, NB-016's jobs only): the prerequisite actions it does not declare
    are sent first through the source's shipped definition (:func:`shipped_prerequisite`)."""
    fallback: httpx.AsyncBaseTransport | None = None
    secrets: SecretsProvider = MemorySecrets({f"{compiled.id}/api-token": "replay-token-0001"})
    if modelled(compiled.id):
        fallback, secrets = replay_world([compiled.id])
    transport = ReplayTransport(files, fallback)
    report = ReplayReport()
    try:
        broker = broker_for(compiled, secrets, transport)
        connectors = {r: connector_for(broker, r) for r in _roles(compiled)}
    except ConnectorError as error:
        code = failure_code(error)
        for operation in operations(compiled):
            if not operation.script:
                report.tests.append(TestResult(f"replay:{operation.label}", code))
        return report
    if shipped_prerequisites:
        await _prerequisites(compiled, secrets, transport)
    for operation in operations(compiled):
        if operation.script:
            continue
        runs = [False]
        if operation.kind == "action":
            runs = [True, False]
        for dry in runs:
            suffix = ":dry" if dry and operation.kind == "action" else ""
            test_id = f"replay:{operation.label}{suffix}"
            transport.start(operation.request)
            try:
                await call(
                    connectors[operation.role],
                    operation,
                    connector_id=compiled.id,
                    since=REPLAY_SINCE,
                    dry_run=dry,
                    idempotency_key=f"replay-{operation.slug}-{'dry' if dry else 'real'}",
                    compiled=compiled,
                )
            except (ConnectorError, ExampleMissingError) as error:
                code = FIXTURE_MISSING if transport.missing else failure_code(error)
                report.tests.append(TestResult(test_id, code))
                continue
            report.tests.append(TestResult(test_id))
    return report


async def _prerequisites(
    compiled: CompiledDefinition, secrets: SecretsProvider, transport: "ReplayTransport"
) -> None:
    """A requests notebook's query examples whose prerequisite action it does not declare
    (NB-020): each action sent once for real through the shipped definition before the
    queries; a failure leaves the query's replay to fail as it would."""
    done: set[str] = set()
    for operation in operations(compiled):
        if operation.kind != "query" or operation.name is None:
            continue
        donor = shipped_prerequisite(compiled, operation.name)
        action_id = query_prerequisite(compiled.id, operation.name)
        action = prerequisite_action(donor, action_id) if donor and action_id else None
        if donor is None or action is None or action.name is None or action.name in done:
            continue
        done.add(action.name)
        transport.start(action.request)
        with contextlib.suppress(ConnectorError, ExampleMissingError):
            await call(
                connector_for(broker_for(donor, secrets, transport), "connector"),
                action,
                connector_id=donor.id,
                since=REPLAY_SINCE,
                idempotency_key=f"replay-prerequisite-{action.slug}",
            )


def _roles(compiled: CompiledDefinition) -> list[Role]:
    roles: list[Role] = []
    if compiled.source is not None:
        roles.append("source")
    if compiled.connector is not None:
        roles.append("connector")
    return roles


class ScriptRunner(Protocol):
    """CN-023: ``run_script_tests(compiled, files)``, one ``ScriptTestReport`` per script
    action (``action_id``, ``passed``, ``reason``, ``tests_run``, ``failed_test_ids``,
    ``coverage_percent``, ...), an empty list without scripts."""

    def __call__(
        self, compiled: CompiledDefinition, files: Mapping[str, bytes]
    ) -> Awaitable[object]: ...


SCRIPTS_MODULE: Final = "vibesoar_worker.connectors.scripts"


def script_actions(compiled: CompiledDefinition) -> list[str]:
    plan = compiled.connector
    if plan is None:
        return []
    return sorted(a for a, i in plan.actions.items() if isinstance(i, ScriptImplementation))


def _int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


async def run_script_tests(
    compiled: CompiledDefinition, files: Mapping[str, bytes], report: ReplayReport
) -> None:
    """CN-023's script tests, when its module exists; else every script is not run. A
    crashed runner is an error run, never a pass."""
    actions = script_actions(compiled)
    if not actions:
        return
    try:
        module = importlib.import_module(SCRIPTS_MODULE)
    except ImportError:
        module = None
    runner = getattr(module, "run_script_tests", None) if module is not None else None
    if not callable(runner):
        report.scripts_not_run = actions
        return
    try:
        outcome: object = await cast(ScriptRunner, runner)(compiled, files)
    except Exception as error:
        log.warning("script tests crashed", connector=compiled.id, error=type(error).__name__)
        report.scripts_not_run = actions
        return
    apply_script_reports(actions, outcome, report)


def _text(value: object, default: str) -> str:
    raw = getattr(value, "value", value)
    return raw if isinstance(raw, str) and raw else default


def apply_script_reports(actions: Sequence[str], outcome: object, report: ReplayReport) -> None:
    """CN-023's reports onto the run: every test counted, the failed test ids, the lowest
    line coverage. A report passes only with every test passing at 100 %; one that failed
    without a failed test (coverage, a crash, a refusal) fails as ``script:<action>`` with
    its reason. A script action without a report is not run."""
    reports = list(outcome) if isinstance(outcome, list | tuple) else []
    seen: set[str] = set()
    coverages: list[float] = []
    for item in reports:
        action_id = getattr(item, "action_id", None)
        if not isinstance(action_id, str) or action_id not in actions:
            continue
        seen.add(action_id)
        failed_ids = getattr(item, "failed_test_ids", ())
        failed = [str(t) for t in failed_ids] if isinstance(failed_ids, list | tuple) else []
        tests_run = max(_int(getattr(item, "tests_run", 0)), len(failed))
        report.script_tests += tests_run
        coverage = getattr(item, "coverage_percent", None)
        if isinstance(coverage, int | float) and not isinstance(coverage, bool):
            coverages.append(min(max(float(coverage), 0.0), 100.0))
        else:
            coverages.append(0.0)
        for test_id in failed:
            report.tests.append(TestResult(test_id, "script_test_failed", script=True))
        passed = getattr(item, "passed", False) is True and not failed and coverages[-1] == 100.0
        if not passed and not failed:
            reason = _text(getattr(item, "reason", None), "script_test_failed")
            report.tests.append(TestResult(f"script:{action_id}", reason, script=True))
            report.script_tests += 1
    if coverages:
        report.script_coverage_percent = min(coverages)
    report.scripts_not_run = [a for a in actions if a not in seen]


class VersionFilesError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def content_sha256(connector_id: str, files: Mapping[str, bytes]) -> str:
    return folder_sha256(
        {
            f"{CONTENT_FOLDER}/{connector_id}/{path}": hashlib.sha256(data).hexdigest()
            for path, data in files.items()
        }
    )


@dataclass(frozen=True)
class FileSettings:
    """Where a version's files are: the content repository (K8) and the shipped baseline."""

    repository: Path
    branch: str = "main"
    baseline_dir: Path = Path("connectors")

    @classmethod
    def from_env(cls) -> "FileSettings":
        from vibesoar_worker.connectors.loader import LoaderSettings
        from vibesoar_worker.flows.runner import RepositorySettings

        repository = RepositorySettings()
        return cls(
            repository.repository, repository.branch, LoaderSettings().connector_baseline_dir
        )


def _read_commit(settings: FileSettings, connector_id: str, commit: str) -> dict[str, bytes]:
    repository = LocalGitRepository(settings.repository, branch=settings.branch, subdir="flows")
    prefix = f"{CONTENT_FOLDER}/{connector_id}/"
    paths = repository.list_paths(commit, f"{CONTENT_FOLDER}/{connector_id}")
    return {p.removeprefix(prefix): repository.read_path(commit, p) for p in paths}


def _read_baseline(settings: FileSettings, connector_id: str) -> dict[str, bytes]:
    directory = settings.baseline_dir / connector_id
    if directory.is_symlink() or not directory.is_dir():
        raise VersionFilesError(FILES_UNAVAILABLE)
    found: dict[str, bytes] = {}
    for entry in sorted(directory.rglob("*")):
        if entry.is_symlink():
            raise VersionFilesError(FILES_UNAVAILABLE)
        if entry.is_file():
            found[entry.relative_to(directory).as_posix()] = entry.read_bytes()
    return found


async def version_files(settings: FileSettings, row: db.ConnectorVersion) -> dict[str, bytes]:
    """The version's files, their content hash checked against the row (fail closed)."""
    try:
        if row.origin is ConnectorVersionOrigin.BASELINE or row.commit_sha is None:
            found = await asyncio.to_thread(_read_baseline, settings, row.connector_id)
        else:
            found = await asyncio.to_thread(
                _read_commit, settings, row.connector_id, row.commit_sha
            )
    except (RepositoryError, OSError):
        raise VersionFilesError(FILES_UNAVAILABLE) from None
    if content_sha256(row.connector_id, found) != row.content_sha256:
        raise VersionFilesError(HASH_MISMATCH)
    return found


def stored_compiled(row: db.ConnectorVersion) -> bytes | None:
    """The stored compiled value in its canonical form (as CN-020's ``store``)."""
    if row.compiled is None:
        return None
    text = json.dumps(
        row.compiled, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return text.encode("ascii")


@dataclass(frozen=True)
class Verified:
    compiled: CompiledDefinition | None
    guardrail_failures: int = 0
    code: str | None = None


def verify_row(row: db.ConnectorVersion, expected_sha256: str) -> Verified:
    """The stored value against ``expected_sha256`` and today's kinds and guardrails."""
    data = stored_compiled(row)
    if data is None:
        return Verified(None, code=HASH_MISMATCH)
    try:
        return Verified(verify_compiled(data, expected_sha256))
    except DefinitionRefusedError as error:
        reasons = [r.reason.value for r in error.refusals]
        unreadable = [r for r in reasons if r in UNREADABLE]
        if unreadable or not reasons:
            return Verified(None, code=unreadable[0] if unreadable else HASH_MISMATCH)
        return Verified(None, len(reasons), reasons[0])


Clock = Callable[[], datetime]


def _now() -> datetime:
    return datetime.now(UTC)


async def invalidate(
    session: AsyncSession,
    row: db.ConnectorVersion,
    *,
    check: str,
    run_ids: Sequence[uuid.UUID],
    codes: Sequence[str],
    now: datetime,
) -> bool:
    """``validated`` or ``in_test`` → ``invalid`` after a failed replay or purity proof:
    running shadows end, one audit record (no work item: the system did it)."""
    if row.status not in INVALIDATING:
        return False
    row.status = ConnectorVersionStatus.INVALID
    await session.execute(
        update(db.ConnectorShadowRun)
        .where(
            db.ConnectorShadowRun.version_id == row.id,
            db.ConnectorShadowRun.status == ConnectorShadowStatus.RUNNING,
        )
        .values(status=ConnectorShadowStatus.ABORTED, ended_at=now)
        .execution_options(synchronize_session=False)
    )
    payload: dict[str, JsonValue] = {
        "connectorId": row.connector_id,
        "version": row.version,
        "commitSha": row.commit_sha,
        "contentSha256": row.content_sha256,
        "compiledSha256": row.compiled_sha256,
        "status": ConnectorVersionStatus.INVALID.value,
        "check": check,
        "runIds": list[JsonValue]([str(r) for r in run_ids][:50]),
        "codes": list[JsonValue](sorted(set(codes))[:20]),
    }
    session.add(
        db.OutboxEvent(
            event_type=AUDIT_VALIDATED,
            aggregate_type=AGGREGATE_VERSION,
            aggregate_id=f"{row.connector_id}:{row.version}",
            actor_id=None,
            payload=payload,
        )
    )
    log.warning(
        "connector version invalid",
        connector=row.connector_id,
        version=row.version,
        check=check,
    )
    return True


@dataclass(frozen=True)
class TestRunOutcome:
    run_id: uuid.UUID
    status: ConnectorRunStatus
    tests_total: int
    tests_failed: int
    invalidated: bool


def _outcome_of(
    report: ReplayReport, verified: Verified, error: str | None
) -> tuple[ConnectorRunStatus, list[ConnectorFailure]]:
    failures = [t.failure() for t in report.failed]
    if verified.guardrail_failures:
        failures.insert(
            0,
            ConnectorFailure(test_id="guardrails", reason=verified.code or "guardrails_failed"),
        )
    if failures:
        return ConnectorRunStatus.FAILED, failures
    if error is not None:
        return ConnectorRunStatus.ERROR, [ConnectorFailure(test_id="replay", reason=error)]
    if report.scripts_not_run:
        return ConnectorRunStatus.ERROR, [
            ConnectorFailure(test_id=f"script:{a}", reason=SCRIPT_NOT_RUN)
            for a in report.scripts_not_run
        ]
    return ConnectorRunStatus.PASSED, []


async def _test_one(
    sessions: async_sessionmaker[AsyncSession],
    run_id: uuid.UUID,
    settings: FileSettings,
    now: Clock,
) -> TestRunOutcome | None:
    async with sessions() as session, session.begin():
        run = await session.get(db.ConnectorTestRun, run_id)
        if run is None or run.status is not ConnectorRunStatus.RUNNING:
            return None
        row = await session.get(db.ConnectorVersion, run.version_id)
        if row is None:
            return None
        expected = run.compiled_sha256
    verified = verify_row(row, expected)
    report = ReplayReport()
    error: str | None = None
    if verified.compiled is None:
        error = verified.code if not verified.guardrail_failures else None
    else:
        try:
            files = await version_files(settings, row)
        except VersionFilesError as refused:
            error = refused.code
        else:
            report = await replay_definition(verified.compiled, files)
            await run_script_tests(verified.compiled, files, report)
    status, failures = _outcome_of(report, verified, error)
    failed_ids = list(dict.fromkeys(t.test_id for t in report.failed))[:MAX_TESTS]
    total = max(report.total, len(report.failed))
    finished = now()
    async with sessions() as session, session.begin():
        run = await session.get(db.ConnectorTestRun, run_id, with_for_update=True)
        version = await session.get(db.ConnectorVersion, row.id, with_for_update=True)
        if run is None or version is None or run.status is not ConnectorRunStatus.RUNNING:
            return None
        run.status = status
        run.guardrail_failures = verified.guardrail_failures
        run.tests_total = total
        run.tests_failed = len(report.failed)
        run.tests_passed = total - len(report.failed)
        run.failed_test_ids = failed_ids
        run.script_coverage_percent = report.script_coverage_percent
        run.finished_at = max(finished, run.started_at)
        session.add(
            db.ConnectorCheck(
                version_id=version.id,
                kind=ConnectorCheckKind.REPLAY,
                passed=not failures,
                compiled_sha256=expected,
                failures=[
                    f.model_dump(mode="json", by_alias=True, exclude_none=True)
                    for f in failures[:MAX_FAILURES]
                ],
                failure_count=len(failures),
                checked_at=run.finished_at,
            )
        )
        invalidated = False
        if (
            status is ConnectorRunStatus.FAILED
            and run.environment is not ConnectorTestEnvironment.PROD
            and version.compiled_sha256 == expected
        ):
            invalidated = await invalidate(
                session,
                version,
                check=ConnectorCheckKind.REPLAY.value,
                run_ids=[run.id],
                codes=[f.reason for f in failures],
                now=run.finished_at,
            )
    log.info(
        "connector test run finished",
        run=str(run_id),
        connector=row.connector_id,
        version=row.version,
        status=status.value,
        tests=total,
        failed=len(report.failed),
    )
    return TestRunOutcome(run_id, status, total, len(report.failed), invalidated)


async def execute_test_runs(
    sessions: async_sessionmaker[AsyncSession],
    run_ids: Sequence[uuid.UUID],
    *,
    settings: FileSettings | None = None,
    now: Clock = _now,
) -> list[TestRunOutcome]:
    """Fill the ``running`` test runs ``run_ids`` one after the other (CN-020 queued them)."""
    config = settings if settings is not None else FileSettings.from_env()
    done: list[TestRunOutcome] = []
    for run_id in run_ids:
        outcome = await _test_one(sessions, run_id, config, now)
        if outcome is not None:
            done.append(outcome)
    return done


__all__ = [
    "FIXTURE_MISSING",
    "REPLAY_NOW",
    "WORLD_URL",
    "ExampleMissingError",
    "FileSettings",
    "MemorySecrets",
    "Operation",
    "PreparedQuery",
    "ReplayReport",
    "ReplayTransport",
    "TestResult",
    "TestRunOutcome",
    "VersionFilesError",
    "broker_for",
    "call",
    "connector_for",
    "content_sha256",
    "example_action",
    "example_query",
    "execute_test_runs",
    "failure_code",
    "invalidate",
    "mock_endpoint",
    "modelled",
    "operations",
    "proven_names",
    "query_prerequisite",
    "replay_definition",
    "replay_world",
    "root_relative",
    "run_script_tests",
    "verify_row",
    "version_files",
]
