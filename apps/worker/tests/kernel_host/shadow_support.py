"""The world of the Bronze shadow tests (NB-023): capability folders written from today's
``connectors/<id>/connector.yaml`` (on the model of NB-011's ``_split``), a broker per
compiled notebook on an in-process mock world whose requests are counted at the product,
and a sealing sink in memory for the tests that need no database.

The mock world's ``defender-xdr`` is native here (CN-031): its annotated alerts are the
Graph records, so version 1 (annotated) and a Graph read with ``$filter`` name the same
alerts with the same ids, and a narrower ``$filter`` shows as ``missing``.
"""

import hashlib
import json
import subprocess
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import httpx

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.broker import EgressPolicy, RequestBroker
from vibesoar_connector_sdk.broker.instance import ConnectorInstance
from vibesoar_connector_sdk.broker.seal import (
    SealCandidate,
    SealContext,
    SealReceipt,
    SealState,
)
from vibesoar_connector_sdk.content.safe_yaml import load_yaml
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connector_sdk.plan import CompiledDefinition
from vibesoar_connectors_mock import build_suite, ensure_dev_secrets
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.base import JsonValue
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker.connectors.replay import proven_names
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.kernels.spec import KernelSpec
from vibesoar_worker.notebooks.folder import NotebookUnderTest, compile_folder, read_directory

ROOT: Final = Path(__file__).resolve().parents[4]
CONNECTORS: Final = ROOT / "connectors"
WORLD_URL: Final = "http://mock-world"
EGRESS: Final = EgressPolicy(["mock-world"])
NOW: Final = datetime(2026, 11, 2, 9, 0, tzinfo=UTC)
SINCE: Final = NOW - timedelta(days=3)
POLICY: Final = HttpPolicy(timeout_seconds=60.0, max_retries=0)
"""The product runs in this process: no retry, so every request it sees was sent once."""

type Json = dict[str, JsonValue]

FILTERED: Final[Json] = {
    "query": {
        "$filter": "createdDateTime ge 2026-11-01T00:00:00Z",
        "$orderby": "createdDateTime asc",
        "$top": "{{ page.size }}",
    },
    "paging": {"strategy": "next_link", "keep": ["$filter", "$orderby", "$top", "$skiptoken"]},
}
"""A candidate's ``alerts_v2`` with an added ``$filter``: Graph's own read, which drops
every alert before the bound (``LOWER_BOUND``)."""
LOWER_BOUND: Final = datetime(2026, 11, 1, tzinfo=UTC)
GRAPH_RECORD: Final[Json] = {
    "id": "/id",
    "kind": {"const": "alert"},
    "occurredAt": "/createdDateTime",
    "entityIds": {"const": []},
    "payload": {"from": ""},
}
"""The record of Graph's own alert (``defender-xdr`` version 2 of the demo)."""

INTAKE_CODE: Final = """import knots

tick = knots.tick()
if tick.operation == "events":
    knots.fetch("{events}", since=knots.cursor())
else:
    knots.fetch("{inventory}")
"""
QUIET_CODE: Final = """import knots

knots.tick()
"""
"""An intake notebook that stopped fetching."""
REQUESTS_CODE: Final = """import knots

q = knots.request()
items = knots.fetch("{request}")
cited = items[: {limit}]
knots.answer([{{"n": len(cited), "kind": q.kind}}], cited, truncated=items.truncated)
"""


@dataclass
class Product(httpx.AsyncBaseTransport):
    """The mock world, with every request it answered (method and path only)."""

    inner: httpx.AsyncBaseTransport
    seen: list[tuple[str, str]] = field(default_factory=list)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.seen.append((request.method, request.url.path))
        return await self.inner.handle_async_request(request)

    def reads(self, suffix: str) -> int:
        return sum(1 for _, path in self.seen if path.endswith(suffix))


def native_world(tmp_path: Path) -> tuple[Product, Path]:
    """A PROD world whose sources publish (fixed clock), ``defender-xdr`` native, and the
    dev secrets file the brokers read their tokens from."""
    secrets_file = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(secrets_file)
    admin_file = tmp_path / "admin-secrets.json"
    ensure_world_secrets(secrets_file, admin_file)
    suite = build_suite(now=lambda: NOW)
    sources = build_sources(generate=True, scheduled_outages=False, now=lambda: NOW)
    world = World("prod", suite, sources, "inventory", "off", native=frozenset({"defender-xdr"}))
    app = create_app(
        MockWorldSettings(),
        secrets_provider=DevFileSecretsProvider(secrets_file),
        admin_secrets=DevFileSecretsProvider(admin_file),
        worlds=Worlds(world),
    )
    return Product(httpx.ASGITransport(app=app)), secrets_file


def broker_for(
    compiled: CompiledDefinition,
    secrets_file: Path,
    product: httpx.AsyncBaseTransport,
    *,
    read_only: bool,
) -> RequestBroker:
    secrets = DevFileSecretsProvider(secrets_file)
    instance = ConnectorInstance(
        connector_id=compiled.id,
        base_url=WORLD_URL,
        attributes={"tenant": "prod"},
        secret_refs={compiled.auth.slot: f"{compiled.id}/api-token"},
    )
    http = HttpTransport(
        WORLD_URL,
        secrets,
        service="mock-world",
        policy=POLICY,
        transport=product,
        egress=EGRESS,
    )
    return RequestBroker(
        instance,
        compiled,
        secrets,
        http,
        proven=proven_names(compiled),
        read_only=read_only,
        token_transport=product,
    )


def definition(connector_id: str) -> Json:
    found = load_yaml((CONNECTORS / connector_id / "connector.yaml").read_bytes())
    assert isinstance(found, dict)
    return found


def _mapping(value: JsonValue) -> Json:
    assert isinstance(value, dict)
    return value


def split(defined: Json) -> tuple[str, Json, Json | None, Json | None]:
    """``(home capability, manifest, intake meta, requests meta)`` of a definition, as
    NB-020 writes them (NB-011's ``_split`` without the Act notebooks). A connector-only
    product's intake reads the connector block's events and inventory, with the source's
    base path the connector's (NB-011)."""
    source_id = str(defined["id"])
    all_requests = _mapping(defined["requests"])
    capabilities = defined["capabilities"]
    assert isinstance(capabilities, list)
    home = str(capabilities[0])
    base_paths: Json = {}
    health: str | None = None

    def request(name: str, record: JsonValue = None) -> Json:
        found = _mapping(all_requests[name])
        return {**found, "record": record} if record is not None else dict(found)

    def reads(block: Json) -> dict[str, JsonValue]:
        found: dict[str, JsonValue] = {}
        for read in ("events", "inventory"):
            plan = block.get(read)
            if isinstance(plan, dict):
                found[str(plan["request"])] = request(str(plan["request"]), plan["record"])
        return found

    intake: Json | None = None
    requests: Json | None = None
    source = defined.get("source")
    if isinstance(source, dict):
        base_paths["source"] = source["basePath"]
        health = str(_mapping(source["health"])["request"])
        intake = {
            "kind": "bronze_intake",
            "capability": home,
            "source": source_id,
            "outputs": [f"bronze.{source_id}"],
            "requests": {health: request(health), **reads(source)},
        }
    connector = defined.get("connector")
    if intake is None and isinstance(connector, dict) and reads(connector):
        base_paths["source"] = connector["basePath"]
        health = str(_mapping(connector["health"])["request"])
        intake = {
            "kind": "bronze_intake",
            "capability": home,
            "source": source_id,
            "outputs": [f"bronze.{source_id}"],
            "requests": {health: request(health), **reads(connector)},
        }
    if isinstance(connector, dict):
        base_paths["connector"] = connector["basePath"]
        declared = reads(connector)
        if isinstance(connector.get("health"), dict):
            health = str(_mapping(connector["health"])["request"])
            declared[health] = request(health)
        queries = _mapping(connector.get("queries") or {})
        for ref in queries.values():
            name = str(_mapping(ref)["request"])
            declared[name] = request(name)
        if queries:
            requests = {
                "kind": "bronze_requests",
                "capability": home,
                "source": source_id,
                "outputs": [f"bronze.{source_id}"],
                "requests": declared,
                "queryKinds": [*sorted(queries)],
            }
    manifest: Json = {
        "product": defined["product"],
        "capabilities": defined["capabilities"],
        "auth": defined["auth"],
        "headers": defined.get("headers", {}),
        "basePaths": base_paths,
        "limits": defined.get("limits", {}),
    }
    if health is not None:
        manifest["health"] = health
    return home, manifest, intake, requests


def notebook_bytes(meta: Json, code: str) -> bytes:
    cell: Json = {
        "cell_type": "code",
        "source": code,
        "metadata": {},
        "outputs": [],
        "execution_count": None,
    }
    return json.dumps(
        {"cells": [cell], "metadata": {"knots": meta}, "nbformat": 4, "nbformat_minor": 5},
        indent=1,
    ).encode()


@dataclass(frozen=True)
class Notebook:
    """One compiled notebook of a written folder."""

    found: NotebookUnderTest

    @property
    def compiled(self) -> CompiledDefinition:
        compiled = self.found.compiled
        assert compiled is not None
        return compiled

    @property
    def compiled_sha256(self) -> str:
        compilation = self.found.compilation.compilation
        assert compilation is not None
        return compilation.sha256

    @property
    def compiled_json(self) -> Json:
        compilation = self.found.compilation.compilation
        assert compilation is not None
        value = json.loads(compilation.canonical_json)
        assert isinstance(value, dict)
        return value

    def spec(self, version: int) -> KernelSpec:
        return KernelSpec(
            notebook_id=self.found.notebook_id, version=version, notebook=self.found.data
        )


def write_folder(
    root: Path,
    connector_id: str,
    *,
    intake_code: str | None = None,
    requests_code: str | None = None,
    edit: Mapping[str, Json] | None = None,
    record: Mapping[str, Json] | None = None,
) -> dict[str, Notebook]:
    """``root/<capability>/`` with ``capability.yaml`` and the source's Bronze notebooks,
    compiled with NB-011's rules. ``edit`` updates declared requests by name (an added
    ``$filter`` with its paging); ``record`` replaces the record mapping of a read."""
    defined = definition(connector_id)
    for name, changes in (edit or {}).items():
        _mapping(_mapping(defined["requests"])[name]).update(changes)
    if record:
        for block_name in ("source", "connector"):
            block = defined.get(block_name)
            if not isinstance(block, dict):
                continue
            for read in ("events", "inventory"):
                plan = block.get(read)
                if isinstance(plan, dict) and str(plan["request"]) in record:
                    plan["record"] = record[str(plan["request"])]
    home, manifest, intake, requests = split(defined)
    folder = root / home
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "capability.yaml").write_text(
        json.dumps({"schemaVersion": 1, "capability": home, "sources": {connector_id: manifest}})
    )
    if intake is not None:
        reads = _mapping(defined.get("source") or defined["connector"])
        events = str(_mapping(reads["events"])["request"])
        inventory = str(_mapping(reads["inventory"])["request"])
        code = intake_code or INTAKE_CODE.format(events=events, inventory=inventory)
        (folder / "bronze" / f"bronze-{connector_id}.ipynb").parent.mkdir(
            parents=True, exist_ok=True
        )
        (folder / "bronze" / f"bronze-{connector_id}.ipynb").write_bytes(
            notebook_bytes(intake, code)
        )
    if requests is not None:
        connector = _mapping(defined["connector"])
        name = str(_mapping(next(iter(_mapping(connector["queries"]).values())))["request"])
        code = requests_code or REQUESTS_CODE.format(request=name, limit=64)
        (folder / "bronze" / f"bronze-{connector_id}-requests.ipynb").parent.mkdir(
            parents=True, exist_ok=True
        )
        (folder / "bronze" / f"bronze-{connector_id}-requests.ipynb").write_bytes(
            notebook_bytes(requests, code)
        )
    notebooks, refused = compile_folder(read_directory(folder))
    assert not refused, [(r.file, r.path, r.reason) for r in refused]
    return {n.stem: Notebook(n) for n in notebooks}


@dataclass
class MemorySink:
    """A ``SealSink`` that keeps ids, hashes and steps only (the item id as the writer's:
    ``UUIDv5`` of the source and the transport id, or of the payload's hash)."""

    sealed: list[tuple[str, str, uuid.UUID, str]] = field(default_factory=list)
    """``(source, step, item id, sha256)`` per item."""

    async def seal(
        self, context: SealContext, candidates: Sequence[SealCandidate]
    ) -> Sequence[SealReceipt]:
        receipts: list[SealReceipt] = []
        now = datetime.now(UTC)
        for candidate in candidates:
            digest = hashlib.sha256(
                json.dumps(dict(candidate.payload), sort_keys=True).encode()
            ).hexdigest()
            key = candidate.transport_id or f"sha256:{digest}"
            item_id = signal_id(context.source_id, key)
            state = SealState.REJECTED if candidate.reject is not None else SealState.STORED
            receipts.append(SealReceipt(item_id, now, digest, candidate.size, state))
            self.sealed.append((context.source_id, context.step.value, item_id, digest))
        return receipts

    def steps(self) -> dict[str, int]:
        found: dict[str, int] = {}
        for _, step, _, _ in self.sealed:
            found[step] = found.get(step, 0) + 1
        return found


def git(path: Path, *args: str) -> str:
    env = {
        "PATH": "/usr/bin:/bin:/usr/local/bin",
        "HOME": str(path),
        "GIT_AUTHOR_NAME": "admin1",
        "GIT_AUTHOR_EMAIL": "admin1@privatbank.example",
        "GIT_COMMITTER_NAME": "admin1",
        "GIT_COMMITTER_EMAIL": "admin1@privatbank.example",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(path), *args],  # noqa: S607 - git from PATH, as the developer runs it
        capture_output=True,
        env=env,
        check=True,
    )
    return done.stdout.decode().strip()


def commit_folder(repo: Path) -> str:
    """Commit ``repo/capabilities`` and return the commit."""
    if not (repo / ".git").exists():
        git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", f"capabilities {uuid.uuid4().hex}")
    return git(repo, "rev-parse", "HEAD")
