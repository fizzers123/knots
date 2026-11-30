"""The byte-exact proof of the Bronze notebooks (NB-020, ADR 0021 section 9 step 1).

Every case of ``test_content_equivalence.py`` (the mock world's and the scripted ones) is
sent twice: through today's ``DeclarativeConnector`` on ``connectors/<id>/`` and through
the Bronze notebooks of ``capabilities/<home>/`` in the notebook runtime (NB-014's
``KernelHost`` in this process with local leases, the kernels in the real sandbox:
Landlock, seccomp, no network, an empty environment). A recording transport keeps every
request. The two recordings must be equal **byte for byte** (method, raw path with the
query in its order, every header with its value, the body), the two answers must be equal,
and the notebooks' recording in the golden format must equal ``golden/wire-2026-11.jsonl``
byte for byte (that file is never rewritten here).

The notebook side (:class:`NotebookConnector`, what NB-021 and NB-022 build for the worker
and the API): ``fetch_events`` and ``fetch_inventory`` are one tick of the source's intake
kernel, ``query`` one tick of its requests kernel; every ``knots.fetch`` goes through the
broker of the notebook's compiled definition (``capability.yaml`` plus the declared
requests, ND1) and the ``Sealer`` (an in-memory sink), so every item is sealed before the
kernel sees it (ND3). The caller delivers the sealed values, never the notebook's list.
``health`` is sent broker-direct (ND7). ``describe`` and ``execute`` stay the connector
definition's until the Act notebooks of NB-050.

**One difference, ND3's** (:data:`SEALED_DIFFERENCES`): an events item whose record does
not map fails today's read; the sealing broker seals it as a ``transport_schema`` reject and
delivers the rest. The same bytes are sent; a test proves that this is all.

**The lakehouse.** ``databricks-lakehouse`` is not in the golden wire log of CN-013 (it is
optional, LY-032). Its wire log was recorded first, from today's ``DeclarativeConnector``
on ``connectors/databricks-lakehouse/`` against the mock world's Databricks workspace
(``vibesoar_mockworld.lakehouse_fixture``), in the golden format, as
``golden/wire-lakehouse-2026-11.jsonl``; its requests notebook must send the same. The
world is deterministic for it: the hunter's client secret is a fixed synthetic value, and
the workspace's access tokens and statement ids come from a counter instead of
``secrets`` (so chunk paths and ``Authorization`` values repeat run after run). The
cases: ``describe``, ``health``, ``fetch_events`` and ``fetch_inventory`` (refused before
sending: the lakehouse offers queries only), both hunt templates and the peer baseline,
the same three with one chunk per two rows (the statement chunks followed), and the
refusals of the scenario ``no-free-sql`` plus a window that is too long.

Rewrite the lakehouse log only on purpose, and review its diff::

    cd packages/connectors-mock && uv run python -m tests.remote.test_notebook_equivalence --write
"""

import asyncio
import hashlib
import importlib.util
import ipaddress
import json
import os
import platform
import re
import sys
import tempfile
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Final

import httpx
import pytest
from knots.protocol import TickOperation
from knots.sandbox import landlock_abi
from pydantic import BaseModel, ValidationError

import vibesoar_connectors_mock.databricks as databricks
from vibesoar_connector_sdk import (
    ActionParams,
    Connector,
    ConnectorDescription,
    ConnectorError,
    DevFileSecretsProvider,
    PermanentConnectorError,
)
from vibesoar_connector_sdk.broker import (
    BrokerRefusal,
    BrokerRefusedError,
    ConnectorInstance,
    DeclarativeConnector,
    OAuthClient,
    RequestBroker,
)
from vibesoar_connector_sdk.broker.broker import error_code
from vibesoar_connector_sdk.broker.refusals import BrokerResponseError
from vibesoar_connector_sdk.broker.render import Inputs
from vibesoar_connector_sdk.broker.seal import (
    Build,
    SealCandidate,
    SealContext,
    SealedSet,
    Sealer,
    SealReceipt,
    SealState,
)
from vibesoar_connector_sdk.content import load_yaml, read_directory, resolve_query_kind
from vibesoar_connector_sdk.content.capability import check_homes, read_capability_directory
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.content.notebooks import NotebookCompilation
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport, parse_response
from vibesoar_connector_sdk.kinds import QueryKind
from vibesoar_connector_sdk.models import (
    ConnectorEvent,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    QueryResult,
)
from vibesoar_connector_sdk.plan import CompiledDefinition, Limits
from vibesoar_connectors_mock import ensure_dev_secrets
from vibesoar_connectors_mock.remote.wire import HUNTER, MAX_PAGE_SIZE, token_ref
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.connector_content import ConnectorRole
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.layers import BronzeStep
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld, lakehouse_world
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.kernels.lease import LocalLeases
from vibesoar_worker.kernels.settings import KernelSettings
from vibesoar_worker.kernels.spec import KernelSpec, StaticCatalog
from vibesoar_worker.kernels.tick import (
    Fetched,
    JsonObject,
    PortRefusedError,
    Query,
    TickOutcome,
    TickPort,
    TickRequest,
    TickStatus,
)
from vibesoar_worker.notebooks.folder import SOURCE_NAMESPACES

from .test_content_equivalence import (
    BASE_URL,
    BASELINE_IDS,
    CONNECTORS,
    DOC_NETWORKS,
    EGRESS,
    EMAIL,
    GOLDEN,
    IPV4,
    KNOWN_DIFFERENCES,
    REAL_TLDS,
    ROOT,
    USER_AGENT,
    Difference,
    Recorder,
    Role,
    Run,
    Scripted,
    _strings,
    attempt,
    baseline,
    full_request,
    golden_log,
    instance,
    proven_requests,
    record_all,
    scripted_cases,
    serve_world,
    world_cases,
)
from .test_content_equivalence import build as build_content

LAKEHOUSE: Final = "databricks-lakehouse"
LAKEHOUSE_GOLDEN: Final = (
    Path(__file__).resolve().parent / "golden" / "wire-lakehouse-2026-11.jsonl"
)
LAKEHOUSE_NOW: Final = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
HUNTER_SECRET: Final = "nb020-synthetic-hunter-client-secret-0000000"  # noqa: S105 - synthetic
"""The hunter's client secret in the recording's dev secrets file: synthetic and fixed, so
the token request's body hash repeats (no real credential exists in the mock world)."""
CHUNK_ROWS: Final = (1000, 2)
"""The mock world's rows per chunk: its default, and two (the statement chunks followed)."""
PROVEN: Final = frozenset({"hunt", "peer_baseline"})
"""CG7: both ``POST /statements`` reads are proven pure (CN-014 passes the same names)."""

CAPABILITIES: Final = ROOT / "capabilities"


async def _no_sleep(_seconds: float) -> None:
    return None


@pytest.fixture
def provider(tmp_path: Path) -> DevFileSecretsProvider:
    path = tmp_path / "secrets.json"
    ensure_dev_secrets(path)
    return DevFileSecretsProvider(path)


class CountingSecrets:
    """``secrets`` for the mock workspace during a recording: access tokens and statement
    ids from a counter, so both implementations meet the very same world."""

    def __init__(self) -> None:
        self.count = 0

    def token_urlsafe(self, nbytes: int | None = None) -> str:
        self.count += 1
        return f"nb020-lakehouse-token-{self.count:04d}"

    def token_hex(self, nbytes: int | None = None) -> str:
        self.count += 1
        return f"{self.count:0{2 * (nbytes or 16)}x}"


def write_secrets(directory: Path) -> None:
    """The hunter's fixed synthetic client secret, before the fixture adds the others."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "dev-secrets.json"
    if path.exists():
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump({token_ref(HUNTER.credential): HUNTER_SECRET}, handle)


def lakehouse_instance(world: LakehouseWorld) -> ConnectorInstance:
    """The instance of ``apps/api/tests/lakehouse_hunts/conftest.py``: OAuth M2M as the
    hunter, the tenant header from the instance."""
    return ConnectorInstance(
        connector_id=LAKEHOUSE,
        base_url=BASE_URL,
        attributes={"tenant": world.tenant},
        secret_refs={"api-token": token_ref(LAKEHOUSE)},
        oauth=OAuthClient(token_url=world.token_url, client_id=HUNTER.client_id, scope="all-apis"),
    )


def lakehouse_http(world: LakehouseWorld, recorder: Recorder) -> HttpTransport:
    return HttpTransport(
        BASE_URL,
        world.secrets,
        service="mock-world",
        policy=HttpPolicy(max_retries=0, timeout_seconds=30),
        transport=recorder,
        user_agent=USER_AGENT,
        egress=EGRESS,
    )


LakehouseFactory = Callable[[LakehouseWorld, Recorder], Connector]


def content_lakehouse(world: LakehouseWorld, recorder: Recorder) -> Connector:
    """Today's ``DeclarativeConnector`` on ``connectors/databricks-lakehouse/``; the token
    request goes through the recorder too."""
    compiled = read_directory(CONNECTORS / LAKEHOUSE).compile().compiled
    broker = RequestBroker(
        lakehouse_instance(world),
        compiled,
        world.secrets,
        lakehouse_http(world, recorder),
        proven=PROVEN,
        token_transport=recorder,
    )
    return DeclarativeConnector(compiled, broker)


LakehouseCall = Callable[[Connector], Awaitable[object]]


@dataclass(frozen=True)
class LakehouseCase:
    name: str
    call: LakehouseCall
    chunk_rows: int = CHUNK_ROWS[0]


def _lake_query(kind: str, params: dict[str, JsonValue]) -> LakehouseCall:
    async def call(connector: Connector) -> object:
        return await connector.query(kind, params)

    return call


async def _lake_describe(connector: Connector) -> object:
    return await connector.describe()


async def _lake_health(connector: Connector) -> object:
    return await connector.health()


async def _lake_events(connector: Connector) -> object:
    return await connector.fetch_events(LAKEHOUSE_NOW)


async def _lake_inventory(connector: Connector) -> object:
    return await connector.fetch_inventory()


SIGN_INS: Final[dict[str, JsonValue]] = {
    "templateId": "sign_ins_of_user",
    "entityId": "user:jmeier",
    "since": "2026-05-10T00:00:00Z",
    "until": "2026-11-06T00:00:00Z",
}
"""``replay.UNMOCKED_QUERIES``' hunt example."""
PROXY_HITS: Final[dict[str, JsonValue]] = {
    "templateId": "proxy_hits_to_ip",
    "entityId": "ip:203.0.113.47",
    "since": "2026-10-01T00:00:00Z",
    "until": "2026-10-29T00:00:00Z",
}
PEER_BASELINE: Final[dict[str, JsonValue]] = {
    "peerGroupId": "group:gg-zh-finance",
    "since": "2026-05-01",
    "until": "2026-11-01",
}
"""``replay.UNMOCKED_QUERIES``' peer baseline example."""
REFUSED_HUNTS: Final[dict[str, dict[str, JsonValue]]] = {
    "unknown-template": {**SIGN_INS, "templateId": "drop_the_views"},
    "wrong-entity-kind": {**SIGN_INS, "entityId": "ip:203.0.113.47"},
    "a-statement-is-no-parameter": {**SIGN_INS, "statement": "SELECT 1"},
    "window-too-long": {**SIGN_INS, "since": "2025-01-01T00:00:00Z"},
}
"""The scenario ``no-free-sql`` and a window over the kind's limit: refused before sending."""


def lakehouse_cases() -> list[LakehouseCase]:
    at = f"{LAKEHOUSE}/connector"
    queries = [
        ("query/hunt/sign_ins_of_user", "hunt", SIGN_INS),
        ("query/hunt/proxy_hits_to_ip", "hunt", PROXY_HITS),
        ("query/peer_baseline", "peer_baseline", PEER_BASELINE),
    ]
    cases = [
        LakehouseCase(f"{at}/describe", _lake_describe),
        LakehouseCase(f"{at}/health", _lake_health),
        LakehouseCase(f"{at}/fetch_events", _lake_events),
        LakehouseCase(f"{at}/fetch_inventory", _lake_inventory),
    ]
    cases += [LakehouseCase(f"{at}/{name}", _lake_query(k, p)) for name, k, p in queries]
    cases += [
        LakehouseCase(f"{at}/query/hunt/refused/{name}", _lake_query("hunt", params))
        for name, params in REFUSED_HUNTS.items()
    ]
    cases += [
        LakehouseCase(f"{at}/{name}/chunks-{CHUNK_ROWS[1]}", _lake_query(k, p), CHUNK_ROWS[1])
        for name, k, p in queries
    ]
    return cases


@dataclass
class LakehouseRun(Run):
    worlds: list[LakehouseWorld] = field(default_factory=list)


async def run_lakehouse(directory: Path, factory: LakehouseFactory) -> LakehouseRun:
    """Every lakehouse case through ``factory``'s connector, one fresh deterministic world
    per chunk size, every request (the token's included) recorded under its case."""
    write_secrets(directory)
    run = LakehouseRun({}, [])
    for rows in CHUNK_ROWS:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(databricks, "secrets", CountingSecrets())
            world = lakehouse_world(
                directory,
                start=LAKEHOUSE_NOW,
                settings=MockWorldSettings(lakehouse_chunk_rows=rows),
            )
            run.worlds.append(world)
            recorder = Recorder(world.transport)
            for case in (c for c in lakehouse_cases() if c.chunk_rows == rows):
                recorder.case = case.name
                run.outcomes[case.name] = await attempt(case.call(factory(world, recorder)))
            run.requests += recorder.requests
    return run


def lakehouse_log(requests: list[tuple[str, httpx.Request]]) -> str:
    log: str = baseline.wire_log([baseline.wire_entry(case, r) for case, r in requests])
    return log


async def test_the_lakehouse_recording_is_its_golden_log(tmp_path: Path) -> None:
    run = await run_lakehouse(tmp_path, content_lakehouse)
    golden = LAKEHOUSE_GOLDEN.read_text(encoding="utf-8")
    assert baseline.log_mismatches(golden, lakehouse_log(run.requests)) == []
    assert lakehouse_log(run.requests) == golden
    answered = [n for n, v in run.outcomes.items() if not (isinstance(v, dict) and "error" in v)]
    assert len(answered) == 7, "describe and the six queries answer; the rest are refusals"


def test_the_lakehouse_log_holds_no_value_but_the_synthetic_inputs() -> None:
    """Header names and body hashes only. The token request carries no ``Authorization``
    (the client authenticates in its form body); every statement request does."""
    lines = LAKEHOUSE_GOLDEN.read_text(encoding="utf-8").splitlines()
    assert lines
    for line in lines:
        entry = json.loads(line)
        assert set(entry) == {"bodySha256", "case", "headers", "method", "path", "query"}
        assert entry["case"].startswith(f"{LAKEHOUSE}/connector/query/")
        token = str(entry["path"]).endswith("/token")
        assert ("authorization" in entry["headers"]) is not token
        assert HUNTER_SECRET not in line


def sandbox_available() -> bool:
    """Long-lived kernels need Linux x86-64 with Landlock ABI 6 (NB-014)."""
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        return False
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


needs_sandbox: Final = pytest.mark.skipif(
    not sandbox_available() and os.environ.get("VIBESOAR_REQUIRE_SANDBOX") != "1",
    reason="Bronze kernels need Linux x86-64 with Landlock ABI 6 (CI requires them)",
)
"""Skipped only where the sandbox cannot run at all, and never in CI
(``VIBESOAR_REQUIRE_SANDBOX=1``: there a missing sandbox fails closed, as the kernel)."""
SEALED_AT: Final = datetime(2026, 10, 28, 9, 0, 1, tzinfo=UTC)
SEAL_IDS: Final = uuid.UUID("2d6a7f0e-5b1c-4e0f-9a6d-0b2e4c8f1a20")
TICK_SECONDS: Final = 60.0
"""A tick's timeout here: far above a tick's milliseconds, for a machine under load."""


@dataclass(frozen=True)
class SourceNotebooks:
    """The Bronze notebooks of one source in its home folder (``capabilities/<home>/``)."""

    source_id: str
    capability: Capability
    files: dict[str, bytes]
    intake: NotebookCompilation | None
    requests: NotebookCompilation | None

    def spec(self, compilation: NotebookCompilation) -> KernelSpec:
        stem = compilation.notebook.stem
        return KernelSpec(
            notebook_id=f"{self.capability.value}/{stem}",
            version=1,
            notebook=self.files[file_of(stem)],
        )

    def specs(self) -> list[KernelSpec]:
        return [self.spec(c) for c in (self.intake, self.requests) if c is not None]


def load_capabilities() -> dict[str, SourceNotebooks]:
    """Every capability folder read and compiled with NB-011's rules (and NB-016's action
    namespaces of the identity sources), one home per source."""
    found: dict[str, SourceNotebooks] = {}
    manifests = []
    for directory in sorted(p for p in CAPABILITIES.iterdir() if p.is_dir()):
        if directory.name.startswith("."):
            continue
        folder = read_capability_directory(directory)
        compiled = folder.compile(namespaces=SOURCE_NAMESPACES)
        compiled.raise_if_refused()
        manifests.append(folder.manifest)
        for source_id in folder.manifest.sources:
            found[source_id] = SourceNotebooks(
                source_id=source_id,
                capability=folder.capability,
                files=dict(folder.files),
                intake=compiled.notebooks.get(f"bronze-{source_id}"),
                requests=compiled.notebooks.get(f"bronze-{source_id}-requests"),
            )
    assert check_homes(manifests) == ()
    return found


class MemorySink:
    """A ``SealSink`` in memory (``BronzeSealWriter`` writes to Bronze): every candidate is
    confirmed in order, with a canonical hash and an id; a transport reject as rejected."""

    def __init__(self) -> None:
        self.contexts: list[SealContext] = []
        self.count = 0

    async def seal(
        self, context: SealContext, candidates: Sequence[SealCandidate]
    ) -> Sequence[SealReceipt]:
        self.contexts.append(context)
        receipts: list[SealReceipt] = []
        for candidate in candidates:
            self.count += 1
            canonical = json.dumps(
                dict(candidate.payload), sort_keys=True, separators=(",", ":"), ensure_ascii=False
            )
            receipts.append(
                SealReceipt(
                    item_id=uuid.uuid5(SEAL_IDS, f"{context.source_id}/{self.count}"),
                    received_at=SEALED_AT,
                    sha256=hashlib.sha256(canonical.encode("utf-8", "surrogatepass")).hexdigest(),
                    size=candidate.size,
                    state=SealState.REJECTED if candidate.reject else SealState.STORED,
                )
            )
        return receipts


class TickFailedError(PermanentConnectorError):
    """The notebook's tick failed without a broker error (its code only, never a value)."""


def _query_kind(compilation: NotebookCompilation, kind: str) -> QueryKind:
    compiled = compilation.compiled
    assert compiled is not None
    found = resolve_query_kind(compiled, kind, compilation.kinds)
    assert isinstance(found, QueryKind), kind
    return found


def _record_invalid(source_id: str, request: str, error: ValidationError) -> BrokerResponseError:
    """``DeclarativeConnector._query_result``'s refusal: the first field, never its value."""
    loc = error.errors(include_input=False, include_url=False)[0]["loc"]
    field_name = str(loc[0]) if loc else "<item>"
    return BrokerResponseError(source_id, request, BrokerRefusal.RECORD_INVALID, field_name)


class BronzePort(TickPort):
    """The caller's side of one Bronze tick (NB-014's ``TickPort``), as NB-021 and NB-022
    build it: every ``knots.fetch`` goes through the broker of the notebook's compiled
    definition (manifest plus declared requests) and the ``Sealer``, so every item is
    sealed before the kernel gets it (ND3). It keeps what the caller delivers: the sealed
    values in order (events, inventory items, query items), never the notebook's own list.
    A broker error is kept as it was raised and the kernel gets its code."""

    def __init__(
        self,
        notebooks: SourceNotebooks,
        compilation: NotebookCompilation,
        broker: RequestBroker,
        sealer: Sealer,
        request: TickRequest,
    ) -> None:
        compiled = compilation.compiled
        assert compiled is not None
        self.notebooks = notebooks
        self.compilation = compilation
        self.compiled = compiled
        self.broker = broker
        self.sealer = sealer
        self.request = request
        self.values: list[object] = []
        self.sealed: list[SealedSet] = []
        self.truncated = False
        self.error: ConnectorError | None = None

    async def fetch(self, name: str, params: JsonObject) -> Fetched:
        try:
            return await self._fetch(name, params)
        except ConnectorError as error:
            if self.error is None:
                self.error = error
            raise PortRefusedError(error_code(error)) from None

    async def _fetch(self, name: str, params: JsonObject) -> Fetched:
        """An events tick may pass the tick's cursor, nothing else."""
        if self.request.operation is TickOperation.QUERY:
            return await self._query(name, params)
        source = self.compiled.source
        assert source is not None
        events, inventory = source.events, source.inventory
        if self.request.operation is TickOperation.EVENTS and events and name == events.request:
            if params != {"since": self.request.since}:
                raise PortRefusedError("input_refused")
            since = datetime.fromisoformat(str(params["since"]))
            built: Build[object] = self.sealer.events(events.record)
            inputs = Inputs(cursor_since=since)
        elif (
            self.request.operation is TickOperation.INVENTORY
            and inventory
            and name == inventory.request
        ):
            if params:
                raise PortRefusedError("input_refused")
            built = self.sealer.inventory(inventory.record)
            inputs = Inputs()
        else:
            raise PortRefusedError("request_unused")
        return await self._collect(name, inputs, source.base_path, BronzeStep.INTAKE, built)

    async def _query(self, name: str, params: JsonObject) -> Fetched:
        """CG10 before anything is sent, as ``DeclarativeConnector._query_params``; CG8 after
        the seal, as ``DeclarativeConnector._query_result``."""
        query, plan = self.request.query, self.compiled.connector
        assert query is not None
        assert plan is not None
        if params or plan.queries.get(query.kind) != name:
            raise PortRefusedError("request_unused")
        source_id = self.notebooks.source_id
        query_kind = _query_kind(self.compilation, query.kind)
        try:
            query_kind.params_model.model_validate(dict(query.params))
        except ValidationError:
            raise BrokerRefusedError(source_id, name, BrokerRefusal.PARAMS_REFUSED) from None
        inputs = Inputs(params=dict(query.params), query_kind=query.kind)
        fetched = await self._collect(
            name, inputs, plan.base_path, BronzeStep.REQUEST, self.sealer.raw(query.kind)
        )
        model = query_kind.result_model
        for value in self.values:
            try:
                if model is not None:
                    model.model_validate(value)
            except ValidationError as error:
                raise _record_invalid(source_id, name, error) from None
        limit = query_kind.max_items
        self.truncated = self.truncated or len(self.values) > limit
        self.values = self.values[:limit]
        self.sealed[-1] = self.sealed[-1].limited(limit)
        return Fetched(fetched.items[:limit], truncated=self.truncated)

    async def _collect(
        self,
        name: str,
        inputs: Inputs,
        base_path: str,
        step: BronzeStep,
        build: Build[object],
    ) -> Fetched:
        raw: list[dict[str, JsonValue]] = []

        def capture(record: dict[str, JsonValue]) -> tuple[SealCandidate, object | None]:
            candidate, value = build(record)
            if value is not None:
                raw.append(record)
            return candidate, value

        read = await self.sealer.collect(
            self.broker.reader(), name, inputs, base_path=base_path, step=step, build=capture
        )
        self.values += read.value
        self.sealed.append(read.sealed)
        self.truncated = self.truncated or read.truncated
        items: list[JsonObject] = []
        for entry, data, value in zip(read.sealed.delivered(), raw, read.value, strict=True):
            record: JsonValue = (
                json.loads(value.model_dump_json(by_alias=True))
                if isinstance(value, BaseModel)
                else None
            )
            items.append(
                {
                    "id": str(entry.item_id),
                    "sha256": entry.sha256,
                    "request": name,
                    "data": data,
                    "record": record,
                }
            )
        return Fetched(items, truncated=read.truncated)

    def summary(self) -> JsonObject:
        return {"sealed": sum(len(s.entries) for s in self.sealed)}


BrokerFor = Callable[[CompiledDefinition], RequestBroker]


class NotebookConnector:
    """The ``Connector`` protocol over the Bronze kernels of one source (NB-021's and
    NB-022's adapter, in process):

    - ``fetch_events`` and ``fetch_inventory``: one tick of ``intake:<source>``, the
      sealed values delivered (ND3, ND5). Only ``defender-office``'s connector block reads
      (``message_trace``, ``mailboxes``) live in its requests notebook, which takes
      ``query`` ticks only: they are read broker-direct and sealed (a note for NB-021);
    - ``query``: one tick of ``requests:<source>``; the notebook's answer, validated
      against the kind's result model again (CG8, ND8);
    - ``health``: broker-direct, without a kernel (ND7);
    - ``describe`` and ``execute``: the connector definition's, ``connectors/<id>/``
      (the actions move to Act notebooks in NB-050).
    """

    def __init__(
        self,
        runtime: "NotebookRuntime",
        notebooks: SourceNotebooks,
        role: ConnectorRole,
        broker_for: BrokerFor,
        content: Connector,
        *,
        page_size: int | None = None,
    ) -> None:
        self.runtime = runtime
        self.notebooks = notebooks
        self.role = role
        self.broker_for = broker_for
        self.content = content
        self.page_size = page_size
        self.ports: list[BronzePort] = []

    @property
    def source_id(self) -> str:
        return self.notebooks.source_id

    def compiled(self, compilation: NotebookCompilation) -> CompiledDefinition:
        compiled = compilation.compiled
        assert compiled is not None
        if self.page_size is not None and self.page_size != compiled.limits.page_size:
            limits = Limits(page_size=self.page_size, max_pages=compiled.limits.max_pages)
            compiled = compiled.model_copy(update={"limits": limits})
        return compiled

    def _sealer(self) -> Sealer:
        return Sealer(self.runtime.sink, connector_version=1)

    def _not_offered(self) -> BrokerRefusedError:
        return BrokerRefusedError(self.source_id, None, BrokerRefusal.NOT_OFFERED)

    async def describe(self) -> ConnectorDescription:
        return await self.content.describe()

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        return await self.content.execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )

    async def health(self) -> HealthReport:
        """ND7: the declared health request, sent by the broker without a notebook."""
        intake, requests = self.notebooks.intake, self.notebooks.requests
        ordered = (intake, requests) if self.role is ConnectorRole.SOURCE else (requests, intake)
        for compilation in ordered:
            if compilation is None:
                continue
            compiled = self.compiled(compilation)
            block = compiled.source if compilation is intake else compiled.connector
            if block is None or block.health is None:
                continue
            body = (
                await self.broker_for(compiled)
                .reader()
                .send(block.health, Inputs(), base_path=block.base_path)
            )
            return parse_response(HealthReport, body, service=self.source_id)
        raise self._not_offered()

    async def _tick(
        self, compilation: NotebookCompilation, request: TickRequest, kernel_id: str
    ) -> tuple[TickOutcome, BronzePort]:
        port = BronzePort(
            self.notebooks,
            compilation,
            self.broker_for(self.compiled(compilation)),
            self._sealer(),
            request,
        )
        self.ports.append(port)
        outcome = await self.runtime.host.tick(kernel_id, request, timeout=TICK_SECONDS, port=port)
        if outcome.status is not TickStatus.DONE:
            if port.error is not None:
                raise port.error
            code = outcome.error.code if outcome.error else outcome.code or "not_run"
            msg = f"{self.source_id}: notebook {code}"
            raise TickFailedError(msg)
        return outcome, port

    def _intake_reads(self) -> bool:
        """Whether this role's ``fetch_*`` reads are the intake notebook's: a source's, or
        those of a product whose intake reads at its connector base path."""
        intake, requests = self.notebooks.intake, self.notebooks.requests
        if intake is None:
            return False
        if self.role is ConnectorRole.SOURCE or requests is None:
            return True
        source, plan = self.compiled(intake).source, self.compiled(requests).connector
        return source is not None and plan is not None and source.base_path == plan.base_path

    async def _direct(self, operation: str, since: datetime | None) -> list[object]:
        """``defender-office``'s connector block reads: broker-direct, sealed."""
        requests = self.notebooks.requests
        compiled = self.compiled(requests) if requests is not None else None
        plan = compiled.connector if compiled is not None else None
        if compiled is None or plan is None:
            raise self._not_offered()
        sealer = self._sealer()
        build: Build[object]
        if operation == "events" and plan.events is not None:
            name, inputs = plan.events.request, Inputs(cursor_since=since)
            build = sealer.events(plan.events.record)
        elif operation == "inventory" and plan.inventory is not None:
            name, inputs = plan.inventory.request, Inputs()
            build = sealer.inventory(plan.inventory.record)
        else:
            raise self._not_offered()
        read = await sealer.collect(
            self.broker_for(compiled).reader(),
            name,
            inputs,
            base_path=plan.base_path,
            step=BronzeStep.INTAKE,
            build=build,
        )
        return list(read.value)

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        intake = self.notebooks.intake
        if intake is None or not self._intake_reads():
            found = await self._direct("events", since)
        else:
            request = TickRequest(TickOperation.EVENTS, since=since.isoformat())
            _, port = await self._tick(intake, request, f"intake:{self.source_id}")
            found = port.values
        return [v for v in found if isinstance(v, ConnectorEvent)]

    async def fetch_inventory(self) -> list[InventoryItem]:
        intake = self.notebooks.intake
        if intake is None or not self._intake_reads():
            found = await self._direct("inventory", None)
        else:
            request = TickRequest(TickOperation.INVENTORY)
            _, port = await self._tick(intake, request, f"intake:{self.source_id}")
            found = port.values
        return [v for v in found if isinstance(v, InventoryItem)]

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        """CG8 on the notebook's answer (ND8)."""
        requests = self.notebooks.requests
        if requests is None or kind not in requests.meta.query_kinds:
            raise self._not_offered()
        request = TickRequest(TickOperation.QUERY, query=Query(kind, dict(params)))
        outcome, _ = await self._tick(requests, request, f"requests:{self.source_id}")
        answer = outcome.answer
        if answer is None:
            msg = f"{self.source_id}: notebook answer_missing"
            raise TickFailedError(msg)
        compiled = self.compiled(requests)
        plan = compiled.connector
        assert plan is not None
        model = _query_kind(requests, kind).result_model
        for record in answer.records:
            try:
                if model is not None:
                    model.model_validate(record)
            except ValidationError as error:
                raise _record_invalid(self.source_id, plan.queries[kind], error) from None
        return QueryResult(kind=kind, items=list(answer.records), truncated=answer.truncated)


class NotebookRuntime:
    """One kernel host (NB-014) over every Bronze notebook of ``capabilities/``, in this
    process with local leases (no database): the kernels are real (``knots.sandbox``
    mode ``kernel``: Landlock, seccomp, no network, an empty environment)."""

    def __init__(self, only: frozenset[str] | None = None) -> None:
        self.sources = {k: v for k, v in load_capabilities().items() if only is None or k in only}
        self.sink = MemorySink()
        specs = [spec for source in self.sources.values() for spec in source.specs()]
        settings = KernelSettings.model_validate(
            {"enabled": True, "tick_timeout_seconds": TICK_SECONDS, "start_timeout_seconds": 60}
        )
        self.host = KernelHost(
            catalog=StaticCatalog(specs), leases=LocalLeases(), settings=settings
        )

    async def __aenter__(self) -> "NotebookRuntime":
        await self.host.start()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.host.aclose()

    def connector(
        self,
        connector_id: str,
        role: Role,
        inner: httpx.AsyncBaseTransport,
        provider: DevFileSecretsProvider,
        *,
        page_size: int = MAX_PAGE_SIZE,
        retries: int = 0,
    ) -> NotebookConnector:
        """The notebook side of ``test_content_equivalence.build``: the same transport
        settings, instance and proven reads; the content connector for the actions."""
        policy = HttpPolicy(max_retries=retries, timeout_seconds=30)

        def broker_for(compiled: CompiledDefinition) -> RequestBroker:
            http = HttpTransport(
                BASE_URL,
                provider,
                service="mock-world",
                policy=policy,
                transport=inner,
                user_agent=USER_AGENT,
                egress=EGRESS,
                sleep=_no_sleep,
            )
            return RequestBroker(
                instance(connector_id), compiled, provider, http, proven=proven_requests(compiled)
            )

        content = build_content(
            "content", connector_id, role, inner, provider, page_size=page_size, retries=retries
        )
        return NotebookConnector(
            self,
            self.sources[connector_id],
            ConnectorRole(role),
            broker_for,
            content,
            page_size=page_size,
        )

    def lakehouse(self, world: LakehouseWorld, recorder: Recorder) -> Connector:
        def broker_for(compiled: CompiledDefinition) -> RequestBroker:
            return RequestBroker(
                lakehouse_instance(world),
                compiled,
                world.secrets,
                lakehouse_http(world, recorder),
                proven=PROVEN,
                token_transport=recorder,
            )

        content = content_lakehouse(world, recorder)
        return NotebookConnector(
            self, self.sources[LAKEHOUSE], ConnectorRole.CONNECTOR, broker_for, content
        )


SEALED_DIFFERENCES: Final = frozenset({"scripted/answer-invalid-2", "scripted/answer-invalid-3"})
"""ND3's per-item rule, not a notebook's: an events item whose record does not map fails
today's whole read (``record_invalid``); the sealing broker seals it as a metadata-only
``transport_schema`` reject and delivers the rest (NB-012). The same bytes are sent."""


async def run_world_notebooks(runtime: NotebookRuntime, provider: DevFileSecretsProvider) -> Run:
    """``test_content_equivalence.run_world`` through the notebooks."""
    recorder = Recorder(await serve_world(provider))
    outcomes: dict[str, JsonValue] = {}
    for case in world_cases():
        recorder.case = case.name
        connector = runtime.connector(
            case.connector_id, case.role, recorder, provider, page_size=case.page_size
        )
        outcomes[case.name] = await attempt(case.call(connector))
    return Run(outcomes, recorder.requests)


async def run_scripted_notebooks(runtime: NotebookRuntime, provider: DevFileSecretsProvider) -> Run:
    """``test_content_equivalence.run_scripted`` through the notebooks."""
    outcomes: dict[str, JsonValue] = {}
    requests: list[tuple[str, httpx.Request]] = []
    for case in scripted_cases():
        recorder = Recorder(Scripted(*case.answers()), case=f"scripted/{case.name}")
        connector = runtime.connector(
            case.connector_id, case.role, recorder, provider, retries=case.retries
        )
        outcomes[recorder.case] = await attempt(case.call(connector))
        requests += recorder.requests
    return Run(outcomes, requests)


@dataclass
class NotebookRun(Run):
    ticked: set[str] = field(default_factory=set)
    """The kernels that served at least one tick."""
    steps: set[BronzeStep] = field(default_factory=set)
    """The steps the broker sealed with."""


async def record_notebooks(provider: DevFileSecretsProvider) -> NotebookRun:
    async with NotebookRuntime() as runtime:
        world = await run_world_notebooks(runtime, provider)
        scripted = await run_scripted_notebooks(runtime, provider)
        ticked = {s.kernel_id for s in runtime.host.statuses() if s.ticks}
    return NotebookRun(
        {**world.outcomes, **scripted.outcomes},
        world.requests + scripted.requests,
        ticked=ticked,
        steps={context.step for context in runtime.sink.contexts},
    )


def _record_invalid_error(value: JsonValue) -> bool:
    """Today's refusal of an item that does not map: ``<id>: <request>: invalid response:
    record_invalid (<field>)``."""
    message = value.get("message") if isinstance(value, dict) else None
    return (
        isinstance(value, dict)
        and value.get("error") == "BrokerResponseError"
        and isinstance(message, str)
        and f": invalid response: {BrokerRefusal.RECORD_INVALID.value}" in message
    )


def compare_notebooks(content: Run, notebooks: Run) -> list[str]:
    """Case names and codes only, never a value."""
    problems: list[str] = []
    if set(content.outcomes) != set(notebooks.outcomes):
        problems.append("the cases differ")
    for name, found in content.outcomes.items():
        other = notebooks.outcomes.get(name)
        if name in SEALED_DIFFERENCES:
            if not (_record_invalid_error(found) and other == []):
                problems.append(f"{name}: not the sealed reject of ND3")
        elif found != other:
            problems.append(f"{name}: answers differ")
    if len(content.requests) != len(notebooks.requests):
        problems.append(f"request count {len(content.requests)} != {len(notebooks.requests)}")
    for (case, sent), (other_case, other_sent) in zip(
        content.requests, notebooks.requests, strict=False
    ):
        if case != other_case or full_request(sent) != full_request(other_sent):
            problems.append(f"{case}: the request differs")
    return problems


def kernel_ids() -> set[str]:
    found: set[str] = set()
    for source in load_capabilities().values():
        if source.intake is not None:
            found.add(f"intake:{source.source_id}")
        if source.requests is not None:
            found.add(f"requests:{source.source_id}")
    return found


@needs_sandbox
async def test_the_notebooks_send_todays_bytes_answer_alike_and_are_the_golden_log(
    provider: DevFileSecretsProvider,
) -> None:
    """Every case of ``test_content_equivalence.py``, the mock world's and the scripted
    ones, through ``DeclarativeConnector`` on ``connectors/`` and through the Bronze
    kernels on ``capabilities/``: the same requests byte for byte (method, raw path and
    query, every header with its value, the body), the same answers, and the golden
    projection is ``wire-2026-11.jsonl`` byte for byte.

    The lakehouse and Exabeam (FT-021) are not in CN-013's log: each has its own
    (``wire-lakehouse-2026-11.jsonl``, ``wire-exabeam-2026-11.jsonl``). taxii-cti (AN-032)
    has its own wire log in ``packages/connector-sdk/tests/stix/golden/``."""
    content = await record_all("content", provider)
    notebooks = await record_notebooks(provider)
    assert compare_notebooks(content, notebooks) == []
    golden = GOLDEN.read_text(encoding="utf-8")
    log = golden_log(notebooks.requests)
    assert baseline.log_mismatches(golden, log) == []
    assert log == golden
    assert notebooks.ticked == kernel_ids() - {
        f"requests:{LAKEHOUSE}",
        "intake:exabeam",
        "intake:taxii-cti",
        "requests:taxii-cti",
    }
    assert notebooks.steps == {BronzeStep.INTAKE, BronzeStep.REQUEST}


@needs_sandbox
async def test_the_lakehouse_through_its_requests_notebook_is_its_golden_log(
    tmp_path: Path,
) -> None:
    content = await run_lakehouse(tmp_path / "content", content_lakehouse)
    async with NotebookRuntime(only=frozenset({LAKEHOUSE})) as runtime:
        notebooks = await run_lakehouse(tmp_path / "notebooks", runtime.lakehouse)
        ticked = {s.kernel_id for s in runtime.host.statuses() if s.ticks}
    assert compare_notebooks(content, notebooks) == []
    golden = LAKEHOUSE_GOLDEN.read_text(encoding="utf-8")
    assert baseline.log_mismatches(golden, lakehouse_log(notebooks.requests)) == []
    assert lakehouse_log(notebooks.requests) == golden
    assert ticked == {f"requests:{LAKEHOUSE}"}


@needs_sandbox
async def test_an_item_that_does_not_map_is_sealed_as_a_reject_not_a_failed_read(
    provider: DevFileSecretsProvider,
) -> None:
    """The two cases of :data:`SEALED_DIFFERENCES`, one by one: the same bytes, today a
    failed read, on notebooks the item sealed as ``transport_schema`` and not delivered."""
    cases = [c for c in scripted_cases() if f"scripted/{c.name}" in SEALED_DIFFERENCES]
    assert len(cases) == len(SEALED_DIFFERENCES)
    async with NotebookRuntime(only=frozenset({"defender-endpoint"})) as runtime:
        for case in cases:
            today, mine = Recorder(Scripted(*case.answers())), Recorder(Scripted(*case.answers()))
            content = build_content("content", case.connector_id, case.role, today, provider)
            with pytest.raises(BrokerResponseError) as caught:
                await case.call(content)
            assert caught.value.code is BrokerRefusal.RECORD_INVALID
            connector = runtime.connector(case.connector_id, case.role, mine, provider)
            assert await case.call(connector) == []
            [port] = connector.ports
            assert [s.rejects() for s in port.sealed] == [{"transport_schema": 1}]
            assert [s.delivered() for s in port.sealed] == [()]
            assert [full_request(r) for _, r in mine.requests] == [
                full_request(r) for _, r in today.requests
            ]


@needs_sandbox
@pytest.mark.parametrize("difference", KNOWN_DIFFERENCES, ids=lambda d: d.name)
async def test_each_known_difference_is_refused_before_sending_on_notebooks_too(
    provider: DevFileSecretsProvider, difference: Difference
) -> None:
    """CN-013's refusals before sending hold on notebooks: the same code, nothing sent."""
    refused = httpx.Response(400, json={"error": {"code": "BadRequest", "message": "x"}})
    recorder = Recorder(Scripted(refused))
    async with NotebookRuntime(only=frozenset({difference.connector_id})) as runtime:
        connector = runtime.connector(difference.connector_id, "connector", recorder, provider)
        with pytest.raises(BrokerRefusedError) as caught:
            await difference.call(connector)
    assert caught.value.code is difference.code
    assert recorder.requests == []


def _capabilities_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "capabilities_baseline", ROOT / "scripts" / "capabilities_baseline.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["capabilities_baseline"] = module
    spec.loader.exec_module(module)
    return module


capabilities_baseline = _capabilities_script()


def test_the_folders_are_the_baseline_written_from_the_definitions() -> None:
    """``scripts/capabilities_baseline.py check``: every folder compiles with NB-011's
    rules, each notebook's requests, blocks and query kinds are its definition's, and the
    files are the ones the script writes."""
    problems: list[str] = capabilities_baseline.check(CAPABILITIES)
    assert problems == []


def test_the_counts_of_section_1_3() -> None:
    """17 intake and 12 requests notebooks in six folders, Exabeam's intake (FT-021) and
    taxii-cti's intake and requests (AN-032) in detection, Exabeam (FT-021) and
    databricks-lakehouse in UEBA;
    one home per source, the contract's; the 23 Act notebooks of NB-050 (their proof:
    ``test_act_equivalence.py``)."""
    sources = load_capabilities()
    homes = {
        source: contract.capability
        for contract in CAPABILITY_CONTRACTS.values()
        for source in contract.home_sources
    }
    assert {s: n.capability for s, n in sources.items()} == homes
    expected = {
        Capability.DETECTION: (10, 4),
        Capability.IDENTITY: (3, 3),
        Capability.FIREWALL_POLICY: (2, 2),
        Capability.UEBA: (1, 1),
        Capability.SANDBOX: (1, 1),
        Capability.TICKETING: (2, 2),
    }
    for capability, (intake, requests) in expected.items():
        mine = [s for s in sources.values() if s.capability is capability]
        assert sum(s.intake is not None for s in mine) == intake, capability
        assert sum(s.requests is not None for s in mine) == requests, capability
    notebooks = sorted(p.name for p in CAPABILITIES.glob("*/*/*.ipynb"))
    assert len([name for name in notebooks if name.startswith("bronze-")]) == 32
    assert len([name for name in notebooks if name.startswith("act-")]) == 23


async def test_the_requests_notebooks_answer_the_query_kinds_of_today() -> None:
    sources = load_capabilities()
    for source_id in [*BASELINE_IDS, LAKEHOUSE]:
        today = read_directory(CONNECTORS / source_id).compile().compiled
        kinds = sorted(today.connector.queries) if today.connector else []
        requests = sources[source_id].requests
        assert (list(requests.meta.query_kinds) if requests else []) == kinds, source_id


URL_HOST: Final = re.compile(r"https?://([^/\s:\"'<>(){}\[\],]+)")
"""``URL`` for Python and JSON sources too: a host ends at a quote or a bracket (a moved
flow's test writes ``{"Url": "http://phish.example"}``, NB-030); every host still must
be ``.example``."""
ANY_NETWORK: Final = "0.0.0.0/0"
"""The catch-all network of a firewall rule (the any-to-any rules of the moved firewall
decision flows, NB-033): the whole IPv4 space, no one's address. Only with its ``/0``."""


def test_all_data_in_the_capabilities_is_fictional() -> None:
    """``test_fictional_data.py`` style, over every key, value, cell and comment of
    ``capabilities/``: documentation addresses and ``.example`` domains only."""
    texts: list[str] = []
    for path in sorted(CAPABILITIES.rglob("*")):
        if not path.is_file() or ".ruff_cache" in path.parts:
            continue
        raw = path.read_text(encoding="utf-8")
        texts.append(raw)
        if path.suffix == ".yaml":
            texts += list(_strings(load_yaml(raw.encode("utf-8"))))
        elif path.suffix in (".json", ".ipynb"):
            texts += list(_strings(json.loads(raw)))
    assert len(texts) > 29 * 2
    for text in texts:
        for match in IPV4.finditer(text):
            if match.group(0) == ANY_NETWORK:
                continue
            address = ipaddress.ip_address(match.group(1))
            assert any(address in network for network in DOC_NETWORKS), match.group(1)
        for domain in EMAIL.findall(text) + URL_HOST.findall(text):
            assert domain.lower().endswith(".example"), domain
        assert not REAL_TLDS.search(text)


async def _write_lakehouse(directory: Path) -> int:
    run = await run_lakehouse(directory, content_lakehouse)
    LAKEHOUSE_GOLDEN.write_text(lakehouse_log(run.requests), encoding="utf-8")
    return len(run.requests)


def main(argv: list[str]) -> int:
    if argv != ["--write"]:
        sys.stderr.write("usage: test_notebook_equivalence.py --write\n")
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        count = asyncio.run(_write_lakehouse(Path(tmp)))
    sys.stdout.write(f"wrote {LAKEHOUSE_GOLDEN.relative_to(ROOT)} ({count} requests)\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
