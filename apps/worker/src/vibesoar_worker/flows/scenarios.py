"""Scenario tests of flow versions and automation rules (LIVE L7, ADR 0015).

A scenario (``knots.scenario``) injects raw product events into an isolated TEST tenant
of the mock world and checks the **effects**: the signals, the work item, its context
sections and the automation runs. This module runs one scenario end to end:

1. **World.** :class:`ScenarioWorld` creates a tenant, takes the injected events and
   gives the intake and the enrichment the tenant's products. :class:`InProcessWorld` is
   a fresh copy of the mock world (``build_sources()`` / ``build_suite()``), the events go
   in through the sources' ``publish``. The HTTP mock world of LV-010 plugs in here
   (``WorldAdmin``: ``create_tenant``, ``inject``, ``delete_tenant``).
2. **Scratch store.** Every run gets a database of its own on the scenario server
   (:func:`scratch_database`): created, migrated (half a second), used by this run only
   and dropped afterwards. The PROD code paths run unchanged against it: the signal
   intake, ``SignalCorrelator``, ``EnrichmentService`` with ``FlowServiceLinker`` and the
   automation evaluation. Nothing of the run reaches a PROD table; the only PROD write
   is the ``scenario_runs`` row (ids, statuses, expectation ids, field names).
3. **The version under test** is staged in the scratch database as that database's PROD
   version of its flow (synthetic actors, the real commit and hashes), so the intake's
   ``FlowNormaliser`` and the enrichment's ``FlowServiceLinker`` run exactly that commit
   in the flow sandbox, hashes checked, as PROD would. Every other source keeps its
   built-in normaliser. Automation rules are written by ``install_builtin_rules`` and the
   ones a scenario names switched on; they fire through :class:`DryRunStarter`, which
   only previews the playbook (no action, nothing reaches a product).
4. **Check.** :func:`observe` reads the effects back from the scratch database and
   ``knots.scenario.check`` compares them with the expectations.

Registering the normalisers is process-wide, so a run never shares its process with the
PROD intake: the worker's task starts a child process per scenario
(``python -m vibesoar_worker.flows.scenarios child``) that knows only the scratch
database's URL, never the PROD one; ``make flows-scenarios`` is a process of its own.

Where an automation rule's scenarios are: ``capabilities/orchestration/automations/<rule>/
scenarios/`` (NB-030), and only where the commit has no such folder for the rule the legacy
``flows/automations/<rule>/scenarios/`` (:func:`automation_source`, the API's lookup in
``vibesoar_api.flows.content_tests``). A broken file in ``capabilities/`` is an error and
never falls back to ``flows/``.

Time is fixed: the scenario starts at :data:`SCENARIO_START`, input ``i`` is published
``offsetSeconds`` later and the world is read one minute after the last input, so
payload times can be literal and runs are reproducible.
"""

import argparse
import asyncio
import contextlib
import json
import os
import re
import secrets
import sys
import tempfile
import uuid
from collections.abc import AsyncIterator, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Final, Protocol

import psycopg
import structlog
from knots.notebook import Notebook, NotebookError, sha256
from knots.repository import (
    FLOW_ID,
    NOTEBOOK,
    TEST,
    Commit,
    FlowRepository,
    LocalGitRepository,
    RepositoryError,
)
from knots.scenario import (
    AUTOMATIONS,
    SCENARIOS,
    FolderSource,
    GitSource,
    LoadedScenario,
    Observed,
    ObservedAutomationRun,
    ObservedDecision,
    ObservedSection,
    ObservedSignal,
    ObservedWorkItem,
    ScenarioError,
    ScenarioSource,
    check,
    load_scenarios,
    parse_scenario,
    scenario_names,
    section_has_items,
    subject_folder,
)
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict
from pydantic import Field, SecretStr, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import select
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    Connector,
    ConnectorError,
    ConnectorRegistry,
    DevFileSecretsProvider,
    PermanentConnectorError,
)
from vibesoar_connector_sdk.ca_bundle import ConnectorCaFileError, write_child_ca
from vibesoar_connector_sdk.errors import SecretNotFoundError
from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE
from vibesoar_connectors_mock.devsecrets import ensure_scenario_db_secrets
from vibesoar_connectors_mock.remote import DEFAULT_WORLD_URL, InjectEvent, WorldAdmin
from vibesoar_connectors_mock.sources import SourceSuite, build_sources
from vibesoar_connectors_mock.suite import MockSuite, build_suite
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.content_tests import (
    MAX_SUMMARY,
    ScenarioFailure,
    ScenarioRunStatus,
)
from vibesoar_contracts.enums import Capability, Role
from vibesoar_contracts.flows import (
    DecisionPoint,
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.ids import Slug
from vibesoar_contracts.notebooks import CAPABILITIES_FOLDER
from vibesoar_contracts.playbooks import PlaybookRun, PlaybookRunStatus, PlaybookStart
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import apply_system_scope, system_sessions
from vibesoar_db.rolecheck import RoleCheckSettings
from vibesoar_worker.actions.service import ActionService
from vibesoar_worker.detection.signals import SignalCorrelator
from vibesoar_worker.enrichment.pipeline import EnrichmentService
from vibesoar_worker.flows import automations, decisions
from vibesoar_worker.flows.confine import child_policy, confine_child
from vibesoar_worker.flows.enrichment import FlowServiceLinker
from vibesoar_worker.flows.lookups import StaticInventory, static_lookups
from vibesoar_worker.flows.normaliser import FlowNormaliser, SyncRuntime
from vibesoar_worker.flows.runner import FlowRunner, RepositorySettings
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.store import VersionRef
from vibesoar_worker.playbooks.builtin import DbChildTaskWriter, OrchestrationConnector
from vibesoar_worker.playbooks.engine import (
    PlaybookEngine,
    PlaybookNotApplicableError,
    PlaybookNotReadyError,
    UnknownPlaybookError,
)
from vibesoar_worker.playbooks.loader import PlaybookLibrary
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.intake import IntakeSettings, SignalIntake
from vibesoar_worker.signals.runtime import FLOORS, LABELS

log = structlog.get_logger("vibesoar.flows.scenarios")

SCENARIO_START: Final = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
"""A working-day morning; payload times in scenarios are literal times near it."""
SETTLE: Final = timedelta(seconds=60)
"""The world is read this long after the last input was published."""
WORKING_TREE: Final = "0" * 40
"""The commit id of a working-tree run (``make flows-scenarios``), stored nowhere."""
AUTHOR: Final = "scenario-author"
DEPLOYER: Final = "scenario-deployer"
PROMOTER: Final = "scenario-promoter"
SOC_LEAD: Final = "scenario-soc-lead"
SOC_LEAD_REQUESTER: Final = "scenario-soc-lead-2"
"""Synthetic actors of the scratch database only (never PROD users)."""
LOST_FACTOR: Final = 60
"""A run still ``running`` after this many timeouts lost its job (runs of one request
are run one after the other, at most 50)."""
CHILD_ENV: Final = ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR", "VIRTUAL_ENV")
"""Variables a child process inherits besides ``VIBESOAR_FLOWS_*`` and
``VIBESOAR_AUTOMATIONS_*``; no other ``VIBESOAR_*`` (and so no PROD database URL)."""

AUTOMATIONS_HOME: Final = f"{CAPABILITIES_FOLDER}/{Capability.ORCHESTRATION.value}"
"""The folder whose ``automations/<rule>/scenarios/`` holds the automation rules'
scenarios since NB-030 (the orchestration capability folder, ADR 0021 section 2)."""

Clock = Callable[[], datetime]


class _MovedRule:
    """A rule's folder of ``capabilities/`` read as ``knots.scenario`` reads the legacy
    one, as the moved notebooks' scenarios are (``vibesoar_api.notebooks.facts``): the
    contract's ``ScenarioPath`` names ``flows/``, so ``flows/automations/<rule>/<rest>`` is
    ``capabilities/orchestration/automations/<rule>/<rest>``. A scenario's ``path`` keeps
    the legacy form (it is the file's place below the rule's folder); its ``sha256`` is the
    moved file's. Nothing outside the rule's folder is readable through it."""

    def __init__(self, source: ScenarioSource, legacy: str, moved: str) -> None:
        self._source = source
        self._legacy = legacy
        self._moved = moved

    def _map(self, path: str) -> str | None:
        if path == self._legacy:
            return self._moved
        if path.startswith(f"{self._legacy}/"):
            return self._moved + path.removeprefix(self._legacy)
        return None

    def list(self, folder: str) -> list[str]:
        moved = self._map(folder.rstrip("/"))
        return [] if moved is None else self._source.list(moved)

    def read(self, path: str) -> bytes:
        moved = self._map(path)
        if moved is None:
            msg = f"{path}: missing"
            raise ScenarioError(msg)
        return self._source.read(moved)


def automation_source(source: ScenarioSource, subdir: str, automation_id: str) -> ScenarioSource:
    """Where a rule's scenarios are read (``knots.scenario.load_scenarios`` with ``subdir``):
    ``capabilities/orchestration/automations/<rule>/`` when the commit has any entry there,
    else ``subdir/automations/<rule>/`` (``flows``, a repository from before NB-060). Raises
    ``ScenarioError`` for an invalid rule id. The choice is by folder, never by whether its
    files parse, so a broken or empty folder in ``capabilities/`` fails and never falls
    back to ``flows/``. The same rule as the API's (``vibesoar_api.flows.content_tests``)."""
    legacy = subject_folder(subdir, automation_id=automation_id)
    moved = subject_folder(AUTOMATIONS_HOME, automation_id=automation_id)
    if source.list(moved) or source.list(f"{moved}/{SCENARIOS}"):
        return _MovedRule(source, legacy, moved)
    return source


class ScenarioSettings(BaseSettings):
    """``VIBESOAR_SCENARIOS_*``."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_SCENARIOS_", env_file=".env", extra="ignore", frozen=True
    )

    server_url: SecretStr | None = None
    """The PostgreSQL server where scratch databases are created and dropped: a login
    with ``CREATEDB`` (and ``CREATEROLE`` for a role per run), never a superuser, on a
    server of its own. **No default** (LR-8): without it scenario runs are ``error``
    (``ScratchUnavailable: NoScenarioServer``); a server at the PROD database's host and
    port is refused (``ScratchUnavailable: ProdServer``)."""
    password_ref: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9_/-]{0,99}$")
    """The login's password as a secret reference (for example ``scenario-db/password``),
    resolved through the secrets provider over ``secrets_file`` (NFR-08); the URL then
    carries none."""
    secrets_file: Path | None = None
    role_per_run: bool = True
    """Each run gets a login role of its own (``app_rw`` and ``CONNECT`` on its own
    database only), so a child never holds the ``CREATEDB`` login. Needs ``CREATEROLE``
    and ``ADMIN`` on ``app_rw``; without them the run uses the server login (logged)."""
    local_shared_server: bool = False
    """Local development only (``scripts/demo_flows.py`` on a laptop with one PostgreSQL):
    accept a scenario server on the PROD database's loopback host and port. Ignored
    unless ``VIBESOAR_ENVIRONMENT`` is ``local`` and every host is a loopback address."""
    max_age_minutes: int = Field(default=60, ge=10, le=24 * 60)
    """Scratch databases and roles older than this are dropped by the sweep (a worker
    killed during a run leaves them behind)."""
    timeout_seconds: float = Field(default=240.0, gt=0, le=1800)
    """One scenario run, including the scratch database; a child is killed after it."""
    database_prefix: str = Field(default="vibesoar_scenario_", pattern=r"^[a-z][a-z0-9_]{1,30}$")


class _ServerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    database_url: SecretStr = SecretStr("postgresql://vibesoar@127.0.0.1:5432/vibesoar")


class ScenarioRunError(Exception):
    """The run cannot check its expectations; ``summary`` names classes only."""

    def __init__(self, summary: str) -> None:
        super().__init__(summary)
        self.summary = summary[:MAX_SUMMARY]


LOOPBACK: Final = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0", "::"})  # noqa: S104 - host names compared, never bound


def _endpoints(url: str) -> set[tuple[str, str]]:
    """Every (host, port) libpq would connect to for ``url``: the URL's host and the
    ``host`` / ``hostaddr`` / ``port`` query parameters (LR-9), loopback names as one."""
    try:
        parsed = make_url(url).set(drivername="postgresql")
        info = conninfo_to_dict(parsed.render_as_string(hide_password=False))
    except Exception:
        return {("?", "?")}
    hosts = [h for key in ("host", "hostaddr") for h in str(info.get(key) or "").split(",") if h]
    ports = [p for p in str(info.get("port") or "").split(",") if p] or ["5432"]
    found: set[tuple[str, str]] = set()
    for host in hosts or ["/local-socket"]:
        name = host.strip().lower().strip("[]")
        if name in LOOPBACK or name.startswith("127.") or name.startswith("/"):
            name = "loopback"
        found.update((name, port.strip()) for port in ports)
    return found


def same_server(url: str, other: str) -> bool:
    """Whether ``url`` may reach the server of ``other`` (host and port)."""
    return bool(_endpoints(url) & _endpoints(other))


async def resolve_server(settings: ScenarioSettings | None = None) -> str:
    """The scenario server's URL with its password from the secrets provider. Refused
    without a configured server and at the PROD database's host and port (LR-8)."""
    config = settings if settings is not None else ScenarioSettings()
    if config.server_url is None:
        raise ScenarioRunError("ScratchUnavailable: NoScenarioServer")
    server = config.server_url.get_secret_value()
    if same_server(server, _ServerSettings().database_url.get_secret_value()):
        local = (
            config.local_shared_server
            and RoleCheckSettings().profile == "local"
            and {host for host, _port in _endpoints(server)} == {"loopback"}
        )
        if not local:
            raise ScenarioRunError("ScratchUnavailable: ProdServer")
        log.warning("scenario server shared with the database (local development only)")
    if config.password_ref is None:
        return server
    provider = DevFileSecretsProvider(config.secrets_file or DEV_SECRETS_FILE)
    try:
        password = await provider.get(config.password_ref)
    except (SecretNotFoundError, ValueError, OSError):
        raise ScenarioRunError("ScratchUnavailable: NoScenarioPassword") from None
    return (
        make_url(server)
        .set(password=password.get_secret_value())
        .render_as_string(hide_password=False)
    )


def scenario_server(settings: ScenarioSettings | None = None) -> str:
    """:func:`resolve_server` for synchronous callers (the CLI)."""
    return asyncio.run(resolve_server(settings))


TEST_SERVER_ENV: Final = "VIBESOAR_TEST_DATABASE_URL"
SCENARIO_SERVER_ENV: Final = "VIBESOAR_SCENARIOS_SERVER_URL"
LOCAL_DATABASE_ENV: Final = "VIBESOAR_DATABASE_URL"
NOT_LOCAL: Final = (
    f"ScratchUnavailable: NoScenarioServer ({LOCAL_DATABASE_ENV} is not local development)"
)
LOCAL_FALLBACK_LINE: Final = (
    f"scenario server: {LOCAL_DATABASE_ENV} (local development only;"
    f" set {TEST_SERVER_ENV} or {SCENARIO_SERVER_ENV} for another server)"
)


@dataclass(frozen=True)
class CheckServer:
    """The scratch database server of a check command and the variable it came from."""

    url: str = field(repr=False)
    source: str


def loopback_only(url: str) -> bool:
    """Whether every host libpq would connect to for ``url`` is a loopback one."""
    return {host for host, _port in _endpoints(url)} == {"loopback"}


def _is_local_database(url: str) -> bool:
    return RoleCheckSettings().profile == "local" and loopback_only(url)


async def check_server(settings: ScenarioSettings | None = None) -> CheckServer:
    """The scratch database server of the check commands (``make flows-scenarios`` and
    ``make notebooks-test``), in the order of the pytest conftests (AN-133):
    ``VIBESOAR_TEST_DATABASE_URL``, else the scenario server (:func:`resolve_server`, its
    refusals final), else ``VIBESOAR_DATABASE_URL`` from the environment or ``.env``.

    The last fallback is local development only: the variable must be set (its built-in
    default never counts), the profile ``local`` and every libpq host a loopback one, as
    ``local_shared_server`` requires. The worker's own scenario runs never call this:
    they keep :func:`resolve_server` without a default (LR-8)."""
    explicit = os.environ.get(TEST_SERVER_ENV)
    if explicit:
        return CheckServer(url=explicit, source=TEST_SERVER_ENV)
    config = settings if settings is not None else ScenarioSettings()
    if config.server_url is not None:
        return CheckServer(url=await resolve_server(config), source=SCENARIO_SERVER_ENV)
    database = _ServerSettings()
    if "database_url" not in database.model_fields_set:
        raise ScenarioRunError("ScratchUnavailable: NoScenarioServer")
    url = database.database_url.get_secret_value()
    if not _is_local_database(url):
        raise ScenarioRunError(NOT_LOCAL)
    return CheckServer(url=url, source=LOCAL_DATABASE_ENV)


def describe_check_server(server: CheckServer) -> str | None:
    """The one line a check command prints for its server: only for the local fallback,
    naming the variable, never its URL, host, user or password."""
    return LOCAL_FALLBACK_LINE if server.source == LOCAL_DATABASE_ENV else None


class Tenant(Protocol):
    """One isolated copy of the mock world for one scenario run."""

    @property
    def id(self) -> str: ...

    def sources(self) -> dict[str, Connector]:
        """The signal sources the intake reads (``fetch_events``)."""
        ...

    async def register_products(self, registry: ConnectorRegistry) -> None:
        """The products enrichment and playbook previews ask (endpoint, NAC, ...)."""
        ...


class ScenarioWorld(Protocol):
    """Create a tenant, inject raw events, read it back through ``Tenant``, delete it.
    LV-010's HTTP client (``vibesoar_connectors_mock.remote.WorldAdmin``) implements the
    same steps over ``/_world/*`` with its own admin token."""

    async def create_tenant(self, now: Clock) -> Tenant: ...

    async def inject(
        self,
        tenant: Tenant,
        product: str,
        kind: str,
        payload: dict[str, object],
        *,
        at: datetime,
        event_id: str,
    ) -> None: ...

    async def delete_tenant(self, tenant: Tenant) -> None: ...


@dataclass
class InProcessTenant:
    id: str
    signal_sources: SourceSuite
    products: MockSuite

    def sources(self) -> dict[str, Connector]:
        return {s.connector_id: s for s in self.signal_sources.all()}

    async def register_products(self, registry: ConnectorRegistry) -> None:
        await self.products.register(registry)


class InProcessWorld:
    """Each tenant a fresh copy of the in-process mock world: the sources publish only
    what a scenario injects (no generated traffic, no scheduled outages), the products
    hold the demo baseline (``build_suite``)."""

    def __init__(self) -> None:
        self.tenants: dict[str, InProcessTenant] = {}

    async def create_tenant(self, now: Clock) -> Tenant:
        tenant = InProcessTenant(
            id=f"test-{secrets.token_hex(6)}",
            signal_sources=build_sources(generate=False, scheduled_outages=False, now=now),
            products=build_suite(now=now),
        )
        self.tenants[tenant.id] = tenant
        return tenant

    async def inject(
        self,
        tenant: Tenant,
        product: str,
        kind: str,
        payload: dict[str, object],
        *,
        at: datetime,
        event_id: str,
    ) -> None:
        own = self.tenants.get(tenant.id)
        if own is None:
            raise ScenarioRunError("UnknownTenant")
        try:
            source = own.signal_sources.get(product)
        except KeyError:
            raise ScenarioRunError("UnknownProduct") from None
        source.publish(kind, json.loads(json.dumps(payload)), at=at, event_id=event_id)

    async def delete_tenant(self, tenant: Tenant) -> None:
        self.tenants.pop(tenant.id, None)


@dataclass
class HttpTenant:
    """A TEST tenant of the mock world over HTTP: its sources and products with the
    connector tokens, the tenant in the ``X-Mock-World-Tenant`` header."""

    id: str
    admin: WorldAdmin

    def sources(self) -> dict[str, Connector]:
        return {c.connector_id: c for c in self.admin.sources(self.id).all()}

    async def register_products(self, registry: ConnectorRegistry) -> None:
        await self.admin.suite(self.id).register(registry)


class HttpWorld:
    """The mock world's TEST tenants over its admin API (LV-010, ``WorldAdmin``): each run
    gets a fresh ``inventory`` world with generated signals off, so only what the scenario
    injects reaches the intake; the tenant is deleted afterwards. The mock world runs on
    real time: it serves an item once its time has passed (the scenario inputs lie in the
    past).

    It works with the scenario credential only (``mock-world/scenario-token``, LR-6): it
    creates TEST tenants and reaches nothing but the tenants it created, never PROD. The
    tenant's own product tokens stay inside ``WorldAdmin``; the admin token is neither
    needed nor read here."""

    def __init__(self, admin: WorldAdmin) -> None:
        self.admin = admin.for_scenarios()

    async def create_tenant(self, now: Clock) -> Tenant:
        """A fresh TEST tenant; ``now`` is unused, since the mock world keeps its own clock."""
        del now
        try:
            info = await self.admin.create_tenant(label="scenario")
        except ConnectorError as error:
            raise ScenarioRunError(f"WorldUnavailable: {type(error).__name__}") from None
        return HttpTenant(info.tenant_id, self.admin)

    async def inject(
        self,
        tenant: Tenant,
        product: str,
        kind: str,
        payload: dict[str, object],
        *,
        at: datetime,
        event_id: str,
    ) -> None:
        try:
            event = InjectEvent(
                product=product,
                kind=kind,
                payload=json.loads(json.dumps(payload)),
                at=at,
                event_id=event_id,
            )
            await self.admin.inject(tenant.id, [event])
        except ValidationError:
            raise ScenarioRunError("UnknownProduct") from None
        except PermanentConnectorError:
            raise ScenarioRunError("UnknownProduct") from None
        except ConnectorError as error:
            raise ScenarioRunError(f"WorldUnavailable: {type(error).__name__}") from None

    async def delete_tenant(self, tenant: Tenant) -> None:
        with contextlib.suppress(ConnectorError):
            await self.admin.delete_tenant(tenant.id)


WORLD_ENV: Final = (
    "VIBESOAR_DEMO_CONNECTORS",
    "VIBESOAR_MOCK_WORLD_URL",
    "VIBESOAR_DEV_SECRETS_FILE",
)
"""What a child needs to reach the mock world in ``http`` mode (no database URL)."""
BASELINE_ENV: Final = "VIBESOAR_CONNECTOR_BASELINE_DIR"
"""The shipped connector definitions, which the mock world's client compiles (``/app/
connectors`` in the image; LY-040: without it every flow scenario on a stack ended
``RunnerCrashed: BaselineUnavailableError``). Read only (``confine.child_policy``)."""


def scenario_world(env: Mapping[str, str] | None = None) -> ScenarioWorld:
    """``HttpWorld`` when ``VIBESOAR_DEMO_CONNECTORS=http`` (the demo stack), else the
    in-process world (unit tests, ``make flows-scenarios`` in CI)."""
    values = os.environ if env is None else env
    if values.get("VIBESOAR_DEMO_CONNECTORS") != "http":
        return InProcessWorld()
    url = values.get("VIBESOAR_MOCK_WORLD_URL") or DEFAULT_WORLD_URL
    secrets_file = Path(values.get("VIBESOAR_DEV_SECRETS_FILE") or DEV_SECRETS_FILE)
    return HttpWorld(WorldAdmin(url, DevFileSecretsProvider(secrets_file)))


def _admin(server: str) -> psycopg.Connection[tuple[object, ...]]:
    return psycopg.connect(server, autocommit=True, connect_timeout=5)


SCRATCH_NAME: Final = re.compile(r"^(?P<epoch>[0-9]{10})_[0-9a-f]{12}$")
"""What follows the prefix in a scratch database's (and its role's) name: the creation
time in epoch seconds, so the sweep knows its age, and a random part."""
RUN_ROLE_GROUP: Final = "app_rw"
"""What a run's own role is granted: the worker's privileges, nothing more."""


def scratch_name(prefix: str, now: datetime | None = None) -> str:
    at = int((now or datetime.now(UTC)).timestamp())
    return f"{prefix}{at:010d}_{secrets.token_hex(6)}"


def _can_make_roles(admin: psycopg.Connection[tuple[object, ...]]) -> bool:
    row = admin.execute(
        "SELECT r.rolsuper OR (r.rolcreaterole AND pg_has_role(current_user, %s, 'USAGE')"
        " AND EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles g ON g.oid = m.roleid"
        " WHERE m.member = r.oid AND g.rolname = %s AND m.admin_option))"
        " FROM pg_roles r WHERE r.rolname = current_user",
        (RUN_ROLE_GROUP, RUN_ROLE_GROUP),
    ).fetchone()
    return bool(row and row[0])


def _create(server: str, name: str, role_per_run: bool = False) -> str:
    """Create and migrate the database ``name``; with ``role_per_run`` also a login role
    of the same name that may connect to this database only. Returns the run's URL."""
    with _admin(server) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        admin.execute(sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(sql.Identifier(name)))
        own_role = role_per_run and _can_make_roles(admin)
    url = make_url(server).set(database=name)
    upgrade(url.render_as_string(hide_password=False))
    if not own_role:
        if role_per_run:
            log.warning("scenario run without a role of its own", reason="no CREATEROLE")
        return url.render_as_string(hide_password=False)
    password = secrets.token_urlsafe(24)
    with _admin(server) as admin:
        admin.execute(
            sql.SQL(
                "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS "
                "NOREPLICATION CONNECTION LIMIT 40 PASSWORD {}"
            ).format(sql.Identifier(name), sql.Literal(password))
        )
        admin.execute(
            sql.SQL("GRANT {} TO {}").format(sql.Identifier(RUN_ROLE_GROUP), sql.Identifier(name))
        )
        admin.execute(
            sql.SQL("GRANT CONNECT, TEMPORARY ON DATABASE {} TO {}").format(
                sql.Identifier(name), sql.Identifier(name)
            )
        )
    return url.set(username=name, password=password).render_as_string(hide_password=False)


def _drop(server: str, name: str) -> None:
    with _admin(server) as admin:
        admin.execute(
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
        )
        admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(name)))


@contextlib.asynccontextmanager
async def scratch_database(
    server: str, settings: ScenarioSettings | None = None
) -> AsyncIterator[str]:
    """A migrated database of its own for one run (and, with ``role_per_run``, a login
    role of its own), dropped afterwards (also on error; the sweep catches the rest)."""
    config = settings if settings is not None else ScenarioSettings()
    name = scratch_name(config.database_prefix)
    try:
        url = await asyncio.to_thread(_create, server, name, config.role_per_run)
    except Exception as error:
        with contextlib.suppress(Exception):
            await asyncio.to_thread(_drop, server, name)
        raise ScenarioRunError(f"ScratchUnavailable: {type(error).__name__}") from None
    try:
        yield url
    finally:
        with contextlib.suppress(Exception):
            await asyncio.to_thread(_drop, server, name)


def _sweep(server: str, prefix: str, cutoff: datetime) -> list[str]:
    """Drop this login's scratch databases (and run roles) created before ``cutoff``;
    names without a creation time are from before LR-8 and always stale."""
    dropped: list[str] = []
    pattern = prefix.replace("_", r"\_") + "%"
    with _admin(server) as admin:
        databases = [
            str(row[0])
            for row in admin.execute(
                "SELECT d.datname FROM pg_database d WHERE d.datname LIKE %s"
                " AND pg_has_role(current_user, d.datdba, 'USAGE')",
                (pattern,),
            ).fetchall()
        ]
        roles = [
            str(row[0])
            for row in admin.execute(
                "SELECT rolname FROM pg_roles WHERE rolname LIKE %s AND NOT rolsuper"
                " AND pg_has_role(current_user, oid, 'USAGE')",
                (pattern,),
            ).fetchall()
        ]
    for name in sorted(set(databases) | set(roles)):
        found = SCRATCH_NAME.match(name[len(prefix) :])
        if found is not None and datetime.fromtimestamp(int(found["epoch"]), UTC) >= cutoff:
            continue
        with contextlib.suppress(psycopg.Error):
            _drop(server, name)
            dropped.append(name)
    return dropped


async def sweep_scratch(
    now: datetime, settings: ScenarioSettings | None = None, *, server: str | None = None
) -> list[str]:
    """The periodic sweep (``vibesoar.flows.content_tests_expire``, LR-8): scratch
    databases and run roles older than ``max_age_minutes``, left behind by a worker that
    was killed during a run. Returns the names dropped."""
    config = settings if settings is not None else ScenarioSettings()
    target = server if server is not None else await resolve_server(config)
    cutoff = now - timedelta(minutes=config.max_age_minutes)
    return await asyncio.to_thread(_sweep, target, config.database_prefix, cutoff)


@dataclass(frozen=True)
class Subject:
    """What a scenario tests: a flow version (``ref``) or an automation rule."""

    ref: VersionRef | None = None
    automation_id: str | None = None
    name: str = ""

    @property
    def flow_id(self) -> str | None:
        return self.ref.flow_id if self.ref is not None else None


async def _stage(
    sessions: async_sessionmaker[AsyncSession],
    subject: Subject,
    rules: Sequence[str],
    library: PlaybookLibrary,
    registry: ConnectorRegistry,
    now: datetime,
) -> None:
    """Write the synthetic actors, the version under test as this database's PROD
    version, and the automation rules the run needs (switched on). The version reaches
    PROD only after a clean TEST run (migration 0013): TEST, the run, then PROD."""
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        for login, role in (
            (AUTHOR, Role.PLATFORM_ADMIN),
            (DEPLOYER, Role.PLATFORM_ADMIN),
            (PROMOTER, Role.PLATFORM_ADMIN),
            (SOC_LEAD, Role.SOC_LEAD),
            (SOC_LEAD_REQUESTER, Role.SOC_LEAD),
        ):
            session.add(db.User(id=login, display_name=login, roles=[role.value]))
        await session.flush()
        ref = subject.ref
        if ref is not None:
            session.add(
                db.Flow(
                    id=ref.flow_id,
                    name=subject.name or ref.flow_id,
                    stage=ref.stage,
                    source_id=ref.source_id,
                    decision_point=ref.decision_point,
                    repository_path=f"flows/{ref.flow_id}/",
                    enabled=True,
                )
            )
            await session.flush()
            version = db.FlowVersion(
                flow_id=ref.flow_id,
                version=ref.version,
                commit_sha=ref.commit_sha,
                branch="scenario",
                notebook_sha256=ref.notebook_sha256,
                test_sha256=ref.test_sha256,
                author_id=AUTHOR,
                committed_at=now,
                contributor_ids=[AUTHOR],
                test_passed=True,
                tests_run=1,
                tests_failed=0,
                coverage_percent=Decimal(100),
                test_ran_at=now,
                status=FlowVersionStatus.IN_TEST,
                environment=FlowEnvironment.TEST,
                deployed_by=DEPLOYER,
                deployed_at=now,
                created_at=now,
            )
            session.add(version)
            await session.flush()
            session.add(
                db.FlowRun(
                    id=uuid.uuid4(),
                    flow_id=ref.flow_id,
                    version=ref.version,
                    environment=RunEnvironment.TEST,
                    started_at=now - timedelta(minutes=1),
                    ended_at=now - timedelta(minutes=1),
                    status=FlowRunStatus.SUCCEEDED,
                    input_count=0,
                    output_count=0,
                    rejected_count=0,
                )
            )
            await session.flush()
            version.status, version.environment = FlowVersionStatus.IN_PROD, FlowEnvironment.PROD
            version.promoted_by, version.promoted_at = PROMOTER, now
            await session.flush()
        if rules:
            await automations.install_builtin_rules(session, library, registry.catalog, now)
            for rule_id in rules:
                rule = await session.get(db.AutomationRule, rule_id)
                if rule is None:
                    raise ScenarioRunError("UnknownRule")
                if rule.requires_approval:
                    rule.enable_requested_by = SOC_LEAD_REQUESTER
                    rule.enable_requested_at = now - timedelta(minutes=2)
                rule.enabled, rule.enabled_by = True, SOC_LEAD
                rule.enabled_at = now - timedelta(minutes=1)
            await session.flush()


class DryRunStarter:
    """The ``PlaybookStarter`` of a scenario: the same refusals as
    ``PlaybookEngine.start`` (unknown playbook, not for this work item type, inputs,
    not ready), but only the preview runs: no action, no approval request, no event."""

    def __init__(self, engine: PlaybookEngine) -> None:
        self.engine = engine
        self.previews = 0

    async def start(
        self, ticket_id: str, request: PlaybookStart, *, started_by: str
    ) -> PlaybookRun:
        try:
            definition = self.engine.library.get(request.playbook_id)
        except LookupError:
            raise UnknownPlaybookError(request.playbook_id) from None
        async with self.engine._sessions() as session:
            ticket = await session.get(db.Ticket, ticket_id)
            ticket_type = ticket.type.value if ticket is not None else None
        if ticket_type not in {t.value for t in definition.applies_to}:
            msg = f"playbook {definition.id} does not apply here"
            raise PlaybookNotApplicableError(msg)
        preview = await self.engine.preview(
            request.playbook_id, ticket_id, request.inputs, requested_by=started_by
        )
        if not preview.ready:
            raise PlaybookNotReadyError(preview)
        self.previews += 1
        run_id = uuid.uuid5(uuid.NAMESPACE_URL, f"dry-run:{ticket_id}:{request.idempotency_key}")
        return PlaybookRun(
            id=str(run_id),
            playbook_id=definition.id,
            playbook_version=definition.version,
            ticket_id=ticket_id,
            started_by=started_by,
            inputs=dict(request.inputs),
            mode=definition.mode,
            status=PlaybookRunStatus.SUCCEEDED,
        )


async def _no_defer(_run_id: uuid.UUID) -> None:
    """Scenario runs never queue an action."""


class ScenarioRuntime(SyncRuntime):
    """The intake's flow runtime on the scratch database, with a way to stop it."""

    def close(self, timeout: float = 10.0) -> None:
        """Dispose of the scratch engine on its loop, then stop and close the loop."""
        loop, runner = self._loop, self._runner
        if loop is not None and runner is not None:
            bind = runner.sessions.kw.get("bind")
            if isinstance(bind, AsyncEngine):
                with contextlib.suppress(Exception):
                    asyncio.run_coroutine_threadsafe(bind.dispose(), loop).result(timeout)
        super().close(timeout)


@contextlib.contextmanager
def scratch_normalisers(runtime: SyncRuntime) -> Iterator[None]:
    """Every source's normaliser runs its flow from the scratch database (the version
    under test for its source, the built-in normaliser for every other). Process-wide:
    see the module docstring. The previous normalisers come back afterwards."""
    previous = {s: normalisers.normaliser_for(s) for s in normalisers.sources()}
    for builtin in normalisers.BUILTIN:
        normalisers.register(FlowNormaliser(builtin.source_id, builtin, runtime))
    try:
        yield
    finally:
        for normaliser in previous.values():
            if normaliser is not None:
                normalisers.register(normaliser)


class ScenarioResult(ContractModel):
    """What a run reports (also the child's answer to its parent, validated there)."""

    status: ScenarioRunStatus
    failures: list[ScenarioFailure] = Field(default_factory=list, max_length=100)
    error_summary: str | None = Field(default=None, max_length=MAX_SUMMARY)


def _rules_of(subject: Subject, loaded: LoadedScenario) -> list[str]:
    named = [e.rule_id for e in loaded.scenario.expect.automation_runs]
    own = [subject.automation_id] if subject.automation_id is not None else []
    return list(dict.fromkeys([*own, *named]))


async def observe(sessions: async_sessionmaker[AsyncSession]) -> Observed:
    """Every effect in the scratch database (it holds this run only)."""
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        signals = list(await session.scalars(select(db.Signal).order_by(db.Signal.observed_at)))
        tickets = list(await session.scalars(select(db.Ticket).order_by(db.Ticket.created_at)))
        tags = list(await session.scalars(select(db.TicketTag)))
        sections = list(await session.scalars(select(db.ContextSection)))
        runs = list(await session.scalars(select(db.AutomationRun)))
    return Observed(
        signals=tuple(
            ObservedSignal(
                kind=s.kind.value,
                severity=s.severity.value,
                entity_refs=tuple(r for r in s.entity_refs if isinstance(r, str)),
                title=s.title,
            )
            for s in signals
        ),
        work_items=tuple(
            ObservedWorkItem(
                id=t.id,
                type=t.type.value,
                priority=t.priority.value,
                assignment_group_id=t.assignment_group_id,
                tags=tuple(g.tag_id for g in tags if g.ticket_id == t.id),
                sections=tuple(
                    ObservedSection(
                        kind=c.kind.value,
                        status=c.status.value,
                        non_empty=section_has_items(c.data),
                    )
                    for c in sections
                    if c.ticket_id == t.id
                ),
            )
            for t in tickets
        ),
        automation_runs=tuple(
            ObservedAutomationRun(rule_id=r.rule_id, status=r.status.value, dry_run=True)
            for r in runs
        ),
    )


async def _failed_flow_runs(sessions: async_sessionmaker[AsyncSession], flow_id: str) -> list[str]:
    async with sessions() as session, session.begin():
        rows = await session.scalars(
            select(db.FlowRun).where(
                db.FlowRun.flow_id == flow_id,
                db.FlowRun.environment == RunEnvironment.PROD,
                db.FlowRun.status != FlowRunStatus.SUCCEEDED,
            )
        )
        return [r.error_summary or r.status.value for r in rows]


async def _drive(
    url: str,
    subject: Subject,
    loaded: LoadedScenario,
    world: ScenarioWorld,
    repository: FlowRepository,
    sandbox: SandboxSettings,
) -> Observed:
    """Inject the scenario into a fresh tenant, poll the intake once and observe the
    scratch database. A failed run holds its batch (LR-7), so it is named by its run."""
    scenario = loaded.scenario
    last = max(i.offset_seconds for i in scenario.inputs)
    at = SCENARIO_START + timedelta(seconds=last) + SETTLE

    def clock() -> datetime:
        return at

    engine = async_engine(url)
    sessions = system_sessions(engine)
    tenant = await world.create_tenant(clock)
    runtime = ScenarioRuntime(
        lambda: FlowRunner(
            system_sessions(async_engine(url)), repository, sandbox, now=clock, shadow=False
        )
    )
    try:
        for index, item in enumerate(scenario.inputs):
            await world.inject(
                tenant,
                item.product,
                item.kind,
                dict(loaded.payloads[item.payload_ref]),
                at=SCENARIO_START + timedelta(seconds=item.offset_seconds),
                event_id=f"scenario-{scenario.id}-{index:02d}",
            )
        registry = ConnectorRegistry()
        await tenant.register_products(registry)
        await registry.register(OrchestrationConnector(DbChildTaskWriter(sessions)))
        library = PlaybookLibrary.builtin()
        rules = _rules_of(subject, loaded)
        await _stage(sessions, subject, rules, library, registry, at)
        lookback = min(24 * 60, int((at - SCENARIO_START).total_seconds() // 60) + 2)
        with scratch_normalisers(runtime):
            intake = SignalIntake(
                sessions,
                tenant.sources(),
                correlator=SignalCorrelator(sessions, labels=LABELS, now=clock),
                settings=IntakeSettings(lookback_minutes=lookback),
                floors=FLOORS,
                now=clock,
            )
            reports = await intake.poll_once()
        if subject.ref is not None:
            failed_runs = await _failed_flow_runs(sessions, subject.ref.flow_id)
            if failed_runs:
                raise ScenarioRunError(f"FlowRunFailed: {failed_runs[0]}")
        if any(r.error is not None for r in reports):
            failed = sorted({r.error for r in reports if r.error is not None})
            raise ScenarioRunError(f"SourceUnavailable: {', '.join(failed)}")
        flows = FlowRunner(sessions, repository, sandbox, now=clock, shadow=False)
        enrichment = EnrichmentService(
            sessions, registry, now=clock, service_linker=FlowServiceLinker(flows)
        )
        async with sessions() as session, session.begin():
            tickets = list(await session.scalars(select(db.Ticket.id)))
            linked = list(await session.execute(select(db.Signal.ticket_id, db.Signal.entity_refs)))
        for ticket_id in tickets:
            refs = [
                r
                for owner, entity_refs in linked
                if owner == ticket_id
                for r in entity_refs
                if isinstance(r, str)
            ]
            await enrichment.enrich(ticket_id, entity_ids=list(dict.fromkeys(refs))[:50])
        if rules:
            service = ActionService(sessions, registry, defer=_no_defer, now=clock)
            starter = DryRunStarter(PlaybookEngine(service, sessions, library))
            await automations.evaluate(sessions, starter, library, at)
        if subject.ref is not None:
            failed_runs = await _failed_flow_runs(sessions, subject.ref.flow_id)
            if failed_runs:
                raise ScenarioRunError(f"FlowRunFailed: {failed_runs[0]}")
        return await observe(sessions)
    finally:
        await asyncio.to_thread(runtime.close)
        await world.delete_tenant(tenant)
        await engine.dispose()


async def _decide(
    url: str,
    ref: VersionRef,
    loaded: LoadedScenario,
    repository: FlowRepository,
    sandbox: SandboxSettings,
) -> Observed:
    """A decision flow's scenario (SIMPLE S3): the scenario's decision inputs, its
    synthetic lookups, the version under test in the sandbox (TEST: cap ``internal``,
    nothing recorded), the records resolved exactly as PROD resolves them (contract,
    point, catalog, fallback)."""
    point = ref.decision_point
    if point is None:
        raise ScenarioRunError("NotADecisionFlow")
    scenario = loaded.scenario
    try:
        inventory = (
            decisions.static_inventory_of(loaded.payloads[scenario.lookups_ref])
            if scenario.lookups_ref is not None
            else StaticInventory()
        )
    except decisions.ScenarioLookupsError:
        raise ScenarioRunError("ScenarioInvalid: lookups") from None
    items = decisions.scenario_items(
        point,
        scenario.id,
        [(i.subject, loaded.payloads[i.context_ref]) for i in scenario.decision_inputs],
    )
    engine = async_engine(url)
    try:
        flows = FlowRunner(system_sessions(engine), repository, sandbox, shadow=False)
        outcome, resolved = await decisions.evaluate(
            flows,
            ref,
            items,
            environment=RunEnvironment.TEST,
            lookups=static_lookups(inventory),
            record=False,
            parameters=dict(scenario.parameters) or None,
        )
    finally:
        await engine.dispose()
    if resolved is None:
        summary = outcome.record.error_summary or outcome.record.status.value
        raise ScenarioRunError(f"FlowRunFailed: {summary}")
    return Observed(
        decisions=tuple(
            ObservedDecision(
                subject=o.subject,
                status=o.status,
                verdict=o.verdict,
                risk_class=o.risk_class,
                score=o.score,
                finding_kinds=o.finding_kinds,
                factors=o.factors,
                rule_ids=o.rule_ids,
            )
            for o in (decisions.observed_of(r) for r in resolved)
        )
    )


async def run_scenario(
    subject: Subject,
    loaded: LoadedScenario,
    *,
    database_url: str,
    world: ScenarioWorld,
    repository: FlowRepository,
    sandbox: SandboxSettings | None = None,
) -> ScenarioResult:
    """Run one scenario in ``world`` against the (empty, migrated) scratch database
    ``database_url``. Never raises: an error is a result with a value-free summary.
    A decision flow's scenario runs its decision inputs through the decision runner
    instead (:func:`_decide`): no world, no intake, synthetic lookups only."""
    try:
        if subject.ref is not None and subject.ref.decision_point is not None:
            observed = await _decide(
                database_url, subject.ref, loaded, repository, sandbox or SandboxSettings()
            )
        else:
            observed = await _drive(
                database_url, subject, loaded, world, repository, sandbox or SandboxSettings()
            )
    except ScenarioRunError as error:
        return ScenarioResult(status=ScenarioRunStatus.ERROR, error_summary=error.summary)
    except Exception as error:
        log.warning("scenario run crashed", error=type(error).__name__)
        return ScenarioResult(
            status=ScenarioRunStatus.ERROR,
            error_summary=f"RunnerCrashed: {type(error).__name__}"[:MAX_SUMMARY],
        )
    failures = check(loaded.scenario.expect, observed)
    status = ScenarioRunStatus.FAILED if failures else ScenarioRunStatus.PASSED
    return ScenarioResult(status=status, failures=failures[:100])


class WorkingTreeRepository:
    """The ``FlowRepository`` of a checkout's working tree: what ``make flows-scenarios``
    tests before anything is committed (like ``make flows-test``). Every "commit" is the
    working tree; nothing of such a run is stored."""

    def __init__(self, root: Path, subdir: str = "flows") -> None:
        self.root = root.resolve()
        self.subdir = subdir

    @property
    def branch(self) -> str:
        return "working-tree"

    def head(self) -> str:
        return WORKING_TREE

    def flow_ids(self, commit: str) -> list[str]:
        del commit
        folder = self.root / self.subdir
        return sorted(
            p.name
            for p in folder.iterdir()
            if p.is_dir()
            and FLOW_ID.match(p.name)
            and (p / NOTEBOOK).is_file()
            and (p / TEST).is_file()
        )

    def commits(self, flow_id: str) -> list[Commit]:
        del flow_id
        return []

    def read(self, commit: str, flow_id: str, name: str) -> bytes:
        del commit
        if not FLOW_ID.match(flow_id) or name not in (NOTEBOOK, TEST):
            msg = "invalid flow file"
            raise RepositoryError(msg)
        try:
            return (self.root / self.subdir / flow_id / name).read_bytes()
        except OSError:
            msg = "flow file not readable"
            raise RepositoryError(msg) from None


def version_ref(
    repository: FlowRepository, flow_id: str, commit: str, *, version: int = 1
) -> tuple[VersionRef, str]:
    """The ref of ``flow_id`` at ``commit`` (stage and source from its notebook), and the
    flow's name."""
    notebook = repository.read(commit, flow_id, NOTEBOOK)
    test = repository.read(commit, flow_id, TEST)
    try:
        meta = Notebook.parse(notebook).flow_meta()
        stage = FlowStage(meta.stage)
        point = DecisionPoint(meta.decision_point) if meta.decision_point is not None else None
    except (NotebookError, ValueError):
        raise ScenarioRunError("NotebookInvalid") from None
    ref = VersionRef(
        flow_id=flow_id,
        version=version,
        commit_sha=commit,
        notebook_sha256=sha256(notebook),
        test_sha256=sha256(test),
        stage=stage,
        source_id=meta.source_id,
        status=FlowVersionStatus.IN_PROD,
        decision_point=point,
    )
    return ref, meta.name


class ChildJob(ContractModel):
    """What the worker hands a child process on stdin (validated there, NFR-11)."""

    database_url: SecretStr
    repository: str = Field(min_length=1, max_length=1000)
    branch: str = Field(default="main", max_length=200)
    folder: Slug = "flows"
    commit_sha: str = Field(pattern=r"^[0-9a-f]{40}([0-9a-f]{24})?$")
    flow_id: Slug | None = None
    version: int | None = Field(default=None, ge=1)
    automation_id: Slug | None = None
    scenario_id: Slug
    scenario_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    result_path: str = Field(min_length=1, max_length=1000)


async def _child(job: ChildJob) -> ScenarioResult:
    repository = LocalGitRepository(Path(job.repository), branch=job.branch, subdir=job.folder)
    try:
        source: ScenarioSource = GitSource(repository, job.commit_sha)
        if job.automation_id is not None:
            source = automation_source(source, job.folder, job.automation_id)
        folder = subject_folder(job.folder, flow_id=job.flow_id, automation_id=job.automation_id)
        loaded = parse_scenario(
            source,
            folder,
            f"{job.scenario_id}.yaml",
            flow_id=job.flow_id,
            automation_id=job.automation_id,
        )
        if loaded.scenario.sha256 != job.scenario_sha256:
            raise ScenarioRunError("HashMismatch: scenario")
        subject = Subject(automation_id=job.automation_id)
        if job.flow_id is not None:
            ref, name = version_ref(
                repository, job.flow_id, job.commit_sha, version=job.version or 1
            )
            subject = Subject(ref=ref, name=name)
    except (ScenarioError, RepositoryError):
        return ScenarioResult(status=ScenarioRunStatus.ERROR, error_summary="ScenarioInvalid")
    except ScenarioRunError as error:
        return ScenarioResult(status=ScenarioRunStatus.ERROR, error_summary=error.summary)
    return await run_scenario(
        subject,
        loaded,
        database_url=job.database_url.get_secret_value(),
        world=scenario_world(),
        repository=repository,
    )


def child_main() -> int:
    """One scenario run in the child process. Landlock comes before anything is read or
    connected (LR-6): the venv, the job's git directory, its private directory (the
    working directory), two TCP ports."""
    try:
        job = ChildJob.model_validate_json(sys.stdin.buffer.read(1024 * 1024))
    except ValidationError:
        return 2
    policy = child_policy(
        database_url=job.database_url.get_secret_value(),
        repository=Path(job.repository),
        private=Path.cwd(),
        env=os.environ,
    )
    refused = confine_child(policy)
    if refused is not None:
        result = ScenarioResult(status=ScenarioRunStatus.ERROR, error_summary=refused)
    else:
        result = asyncio.run(_child(job))
    Path(job.result_path).write_text(result.model_dump_json(), encoding="utf-8")
    return 0


def child_environment() -> dict[str, str]:
    """The child's environment: no PROD database URL and no other ``VIBESOAR_*``
    setting except the flow sandbox's and the automations' own. The connector CA setting
    names the copy the spawning function writes (``write_child_ca``, AN-052)."""
    env = {k: v for k, v in os.environ.items() if k in CHILD_ENV}
    env.update(
        {
            k: v
            for k, v in os.environ.items()
            if k.startswith(("VIBESOAR_FLOWS_", "VIBESOAR_AUTOMATIONS_", "VIBESOAR_SIGNALS_"))
            or k in WORLD_ENV
            or k == BASELINE_ENV
        }
    )
    return env


async def run_in_child(job: ChildJob, budget_seconds: float) -> ScenarioResult:
    """Run ``job`` in a child process with a private working directory; kill it after
    ``budget_seconds``. Its output goes nowhere; only its result file is read and
    validated. The directory is private (``mkdtemp``: mode 0700). The child trusts a copy
    of this process's checked connector CA bundle in that directory (AN-052)."""
    with tempfile.TemporaryDirectory(prefix="knots-scenario-") as private:
        try:
            ca = write_child_ca(Path(private))
        except ConnectorCaFileError as error:
            summary = f"ConnectorCaRefused: {error.reason.value}"
            return ScenarioResult(status=ScenarioRunStatus.ERROR, error_summary=summary)
        result_path = Path(private) / "result.json"
        payload = job.model_copy(update={"result_path": str(result_path)})
        raw = json.dumps(
            {
                **payload.model_dump(mode="json", by_alias=True),
                "databaseUrl": payload.database_url.get_secret_value(),
            }
        ).encode()
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            "-m",
            "vibesoar_worker.flows.scenarios",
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
                await process.communicate(raw)
        except TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()
            return ScenarioResult(status=ScenarioRunStatus.ERROR, error_summary="Timeout")
        try:
            return ScenarioResult.model_validate_json(
                await asyncio.to_thread(result_path.read_bytes)
            )
        except (OSError, ValidationError):
            summary = f"RunnerCrashed: exit {process.returncode}"
            return ScenarioResult(status=ScenarioRunStatus.ERROR, error_summary=summary)


@dataclass
class StoredRun:
    id: uuid.UUID
    flow_id: str | None
    version: int | None
    automation_id: str | None
    commit_sha: str
    scenario_id: str
    scenario_sha256: str


async def _pending(
    sessions: async_sessionmaker[AsyncSession], run_ids: Sequence[uuid.UUID]
) -> list[StoredRun]:
    async with sessions() as session, session.begin():
        rows = await session.scalars(
            select(db.ScenarioRun).where(
                db.ScenarioRun.id.in_(list(run_ids)),
                db.ScenarioRun.status == ScenarioRunStatus.RUNNING,
            )
        )
        return [
            StoredRun(
                r.id,
                r.flow_id,
                r.version,
                r.automation_id,
                r.commit_sha,
                r.scenario_id,
                r.scenario_sha256,
            )
            for r in rows
        ]


async def finish_run(
    sessions: async_sessionmaker[AsyncSession],
    run_id: uuid.UUID,
    result: ScenarioResult,
    now: datetime,
) -> None:
    """Store a result on a ``running`` row (ids, statuses, expectation ids, field names)."""
    async with sessions() as session, session.begin():
        row = await session.get(db.ScenarioRun, run_id, with_for_update=True)
        if row is None or row.status is not ScenarioRunStatus.RUNNING:
            return
        row.status = result.status
        row.failures = [f.model_dump(mode="json", by_alias=True) for f in result.failures]
        row.error_summary = result.error_summary
        row.ended_at = max(now, row.started_at)


async def execute_runs(
    sessions: async_sessionmaker[AsyncSession],
    repository: RepositorySettings,
    run_ids: Sequence[uuid.UUID],
    *,
    settings: ScenarioSettings | None = None,
    now: Clock = lambda: datetime.now(UTC),
) -> list[ScenarioResult]:
    """Run the ``running`` scenario runs ``run_ids`` one after the other, each in a child
    process with a scratch database of its own, and store each result. Without a
    scenario server, with the PROD server or without a password every run is refused
    (LR-8)."""
    config = settings if settings is not None else ScenarioSettings()
    results: list[ScenarioResult] = []
    try:
        server: str | None = await resolve_server(config)
        refused: ScenarioRunError | None = None
    except ScenarioRunError as error:
        server, refused = None, error
    for run in await _pending(sessions, run_ids):
        try:
            if refused is not None or server is None:
                raise refused or ScenarioRunError("ScratchUnavailable: NoScenarioServer")
            async with scratch_database(server, config) as url:
                job = ChildJob(
                    database_url=SecretStr(url),
                    repository=str(repository.repository.resolve()),
                    branch=repository.branch,
                    folder=repository.folder,
                    commit_sha=run.commit_sha,
                    flow_id=run.flow_id,
                    version=run.version,
                    automation_id=run.automation_id,
                    scenario_id=run.scenario_id,
                    scenario_sha256=run.scenario_sha256,
                    result_path="-",
                )
                result = await run_in_child(job, config.timeout_seconds)
        except ScenarioRunError as error:
            result = ScenarioResult(status=ScenarioRunStatus.ERROR, error_summary=error.summary)
        await finish_run(sessions, run.id, result, now())
        log.info(
            "scenario run finished",
            run=str(run.id),
            flow=run.flow_id,
            automation=run.automation_id,
            scenario=run.scenario_id,
            status=result.status.value,
        )
        results.append(result)
    return results


async def expire_lost_runs(
    sessions: async_sessionmaker[AsyncSession],
    now: datetime,
    settings: ScenarioSettings | None = None,
) -> int:
    """Scenario runs still ``running`` long after any child would have been killed (the
    job was lost) become ``error`` with ``Lost``."""
    config = settings if settings is not None else ScenarioSettings()
    cutoff = now - timedelta(seconds=config.timeout_seconds * LOST_FACTOR)
    async with sessions() as session, session.begin():
        rows = list(
            await session.scalars(
                select(db.ScenarioRun)
                .where(
                    db.ScenarioRun.status == ScenarioRunStatus.RUNNING,
                    db.ScenarioRun.started_at < cutoff,
                )
                .with_for_update(skip_locked=True)
            )
        )
        for row in rows:
            row.status, row.error_summary, row.ended_at = ScenarioRunStatus.ERROR, "Lost", now
    return len(rows)


@dataclass
class CliRun:
    subject: str
    scenario: str
    result: ScenarioResult


@dataclass
class _Plan:
    subject: Subject
    label: str
    scenarios: list[LoadedScenario] = field(default_factory=list)


def _plans(root: Path, names: Sequence[str], subdir: str) -> list[_Plan]:
    repository = WorkingTreeRepository(root, subdir)
    source: ScenarioSource = FolderSource(root)
    flows = repository.flow_ids(WORKING_TREE)
    rules = sorted(
        {
            p.name
            for folder in (root / subdir / AUTOMATIONS, root / AUTOMATIONS_HOME / AUTOMATIONS)
            if folder.is_dir()
            for p in folder.iterdir()
            if p.is_dir() and FLOW_ID.match(p.name)
        }
    )
    plans: list[_Plan] = []
    for flow_id in flows:
        if names and flow_id not in names:
            continue
        ref, name = version_ref(repository, flow_id, WORKING_TREE)
        plans.append(
            _Plan(
                Subject(ref=ref, name=name),
                flow_id,
                load_scenarios(source, subdir, flow_id=flow_id),
            )
        )
    for rule_id in rules:
        if names and f"automations/{rule_id}" not in names and rule_id not in names:
            continue
        rule_source = automation_source(source, subdir, rule_id)
        loaded = load_scenarios(rule_source, subdir, automation_id=rule_id)
        plans.append(_Plan(Subject(automation_id=rule_id), f"automations/{rule_id}", loaded))
    return plans


async def run_working_tree(
    root: Path,
    names: Sequence[str] = (),
    *,
    server: str,
    subdir: str = "flows",
    world: ScenarioWorld | None = None,
) -> list[CliRun]:
    """Every scenario of the working tree's flows and automation rules (environment
    ``CI``: printed, never stored). A flow without scenarios is a failure."""
    plans = _plans(root, names, subdir)
    repository = WorkingTreeRepository(root, subdir)
    runs: list[CliRun] = []
    for plan in plans:
        if not plan.scenarios:
            missing = ScenarioResult(status=ScenarioRunStatus.ERROR, error_summary="NoScenarios")
            runs.append(CliRun(plan.label, "-", missing))
            continue
        for loaded in plan.scenarios:
            try:
                async with scratch_database(server) as url:
                    result = await run_scenario(
                        plan.subject,
                        loaded,
                        database_url=url,
                        world=world or InProcessWorld(),
                        repository=repository,
                    )
            except ScenarioRunError as error:
                result = ScenarioResult(status=ScenarioRunStatus.ERROR, error_summary=error.summary)
            runs.append(CliRun(plan.label, loaded.scenario.id, result))
    return runs


def _describe(run: CliRun) -> str:
    state = {"passed": "ok  ", "failed": "FAIL", "error": "ERR "}.get(run.result.status.value, "?")
    line = f"{state} {run.subject} / {run.scenario}"
    if run.result.error_summary:
        line += f": {run.result.error_summary}"
    for failure in run.result.failures:
        fields = f" [{', '.join(failure.fields)}]" if failure.fields else ""
        line += f"\n     {failure.expectation_id}: {failure.reason.value}{fields}"
    return line + "\n"


def cli(argv: Sequence[str] | None = None) -> int:
    """``make flows-scenarios``. The scratch database server comes from
    :func:`check_server`: ``VIBESOAR_TEST_DATABASE_URL`` (CI, the merge queue), else the
    scenario server, else a local ``VIBESOAR_DATABASE_URL`` (a fresh clone's ``.env``)."""
    parser = argparse.ArgumentParser(prog="python -m vibesoar_worker.flows.scenarios")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="every scenario of the working tree (environment CI)")
    run.add_argument("names", nargs="*", help="flow ids or automations/<rule> (default: all)")
    run.add_argument("--root", type=Path, default=Path())
    commands.add_parser("child", help="internal: one scenario run of the worker")
    secrets_cmd = commands.add_parser(
        "db-secrets", help="demo: generate the scenario server's passwords (compose, LR-8)"
    )
    secrets_cmd.add_argument("--dir", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "child":
        return child_main()
    if args.command == "db-secrets":
        added = ensure_scenario_db_secrets(args.dir)
        sys.stdout.write(f"scenario-db secrets: {len(added)} added\n")
        return 0
    try:
        server = asyncio.run(check_server())
        line = describe_check_server(server)
        if line is not None:
            sys.stdout.write(f"{line}\n")
        runs = asyncio.run(
            run_working_tree(args.root, list(args.names), server=server.url, world=scenario_world())
        )
    except ScenarioRunError as error:
        sys.stdout.write(f"FAIL scenarios: {error.summary}\n")
        return 1
    except (ScenarioError, RepositoryError, OSError) as error:
        sys.stdout.write(f"FAIL scenarios: {error}\n")
        return 1
    for item in runs:
        sys.stdout.write(_describe(item))
    passed = sum(1 for r in runs if r.result.status is ScenarioRunStatus.PASSED)
    sys.stdout.write(f"{passed} of {len(runs)} scenarios passed (environment CI)\n")
    return 0 if runs and passed == len(runs) else 1


__all__ = [
    "SCENARIO_START",
    "WORKING_TREE",
    "CheckServer",
    "ChildJob",
    "DryRunStarter",
    "HttpWorld",
    "InProcessWorld",
    "Observed",
    "ScenarioResult",
    "ScenarioRunError",
    "ScenarioSettings",
    "ScenarioWorld",
    "Subject",
    "Tenant",
    "WorkingTreeRepository",
    "check_server",
    "cli",
    "describe_check_server",
    "execute_runs",
    "expire_lost_runs",
    "finish_run",
    "loopback_only",
    "observe",
    "resolve_server",
    "run_in_child",
    "run_scenario",
    "run_working_tree",
    "same_server",
    "scenario_names",
    "scenario_world",
    "scratch_database",
    "sweep_scratch",
    "version_ref",
]

if __name__ == "__main__":
    sys.exit(cli())
