"""The world of the Bronze-on-notebooks tests (NB-021): capability folders written from
today's ``connectors/<id>/connector.yaml`` (the model of NB-011's ``_split``, as NB-020
will write them), an in-process mock world whose sources the test feeds, a fresh database
per test, and a loader with its notebook runtime and real sandboxed kernels.

Everything is fictional: the mock world's paths and ids, the demo's people and devices.
"""

import json
import os
import platform
import secrets
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final

import httpx
import psycopg
import pytest
from knots.sandbox import landlock_abi
from psycopg import sql
from pydantic import JsonValue
from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.content.safe_yaml import load_yaml
from vibesoar_connectors_mock import build_suite
from vibesoar_connectors_mock.sources import SourceSuite, build_sources
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import SYSTEM_SCOPE_SQL, system_sessions
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_layers.settings import BronzeSettings
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker import connectors
from vibesoar_worker.connectors.notebooks import NotebookRuntime, start_host
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.kernels.host import KernelHost

from .support import EGRESS, NOW, WORLD_URL

Json = dict[str, JsonValue]
Sessions = async_sessionmaker[AsyncSession]
ROOT: Final = Path(__file__).resolve().parents[4]
CONNECTORS: Final = ROOT / "connectors"


def sandbox_available() -> bool:
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        return False
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


needs_sandbox = pytest.mark.skipif(
    not sandbox_available(), reason="kernels need Linux x86-64 with Landlock ABI 6"
)


def intake_code(events: str | None, inventory: str | None) -> str:
    """The baseline intake tick: what ``fetch_events(since)`` and ``fetch_inventory()``
    send today, and the cursor proposed at the newest sealed item."""
    lines = ["import knots", "", "tick = knots.tick()"]
    if events is not None:
        lines += [
            'if tick.operation == "events":',
            f'    items = knots.fetch("{events}", since=knots.cursor())',
            '    times = [i["record"]["occurredAt"] for i in items if i["record"] is not None]',
            "    if times:",
            "        knots.advance(max(times))",
        ]
    if inventory is not None:
        lines += ['if tick.operation == "inventory":', f'    knots.fetch("{inventory}")']
    return "\n".join(lines) + "\n"


def requests_code(by_kind: Mapping[str, str]) -> str:
    """The baseline requests tick: the query kind's request, its items as the answer."""
    names = sorted(set(by_kind.values()))
    lines = ["import knots", "", "q = knots.request()"]
    if len(names) == 1:
        lines.append(f'items = knots.fetch("{names[0]}")')
    else:
        first = True
        for kind, name in sorted(by_kind.items()):
            lines.append(f'{"if" if first else "elif"} q.kind == "{kind}":')
            lines.append(f'    items = knots.fetch("{name}")')
            first = False
    lines.append(
        'knots.answer([i["data"].thaw() for i in items], [i.id for i in items][:64], '
        "truncated=items.truncated)"
    )
    return "\n".join(lines) + "\n"


def notebook_bytes(meta: Json, code: str) -> bytes:
    document: Json = {
        "nbformat": 4,
        "nbformat_minor": 5,
        "metadata": {
            "kernelspec": {"name": "python3", "display_name": "Python 3"},
            "knots": meta,
        },
        "cells": [
            {
                "cell_type": "code",
                "metadata": {},
                "source": code,
                "outputs": [],
                "execution_count": None,
            }
        ],
    }
    return json.dumps(document, indent=1).encode("utf-8")


def _mapping(value: JsonValue) -> Json:
    assert isinstance(value, dict)
    return value


@dataclass
class Split:
    connector_id: str
    home: str
    source: Json
    notebooks: dict[str, tuple[Json, str]]
    """stem -> (metadata.knots, code)."""


def split(connector_id: str) -> Split:
    """A connector definition as NB-020 writes it: the manifest's source, an intake
    notebook for its reads (the source block, else the connector block's own events and
    inventory), a requests notebook for its queries."""
    definition = _mapping(load_yaml((CONNECTORS / connector_id / "connector.yaml").read_bytes()))
    every = _mapping(definition["requests"])
    capabilities = definition["capabilities"]
    assert isinstance(capabilities, list)
    home = str(capabilities[0])
    source = definition.get("source")
    connector = definition.get("connector")
    reads_block = _mapping(source) if isinstance(source, dict) else _mapping(connector)
    base_paths: Json = {"source": reads_block["basePath"]}
    health = str(_mapping(reads_block["health"])["request"])

    def request(name: str, record: JsonValue = None) -> Json:
        found = dict(_mapping(every[name]))
        if record is not None:
            found["record"] = record
        return found

    notebooks: dict[str, tuple[Json, str]] = {}
    declared: Json = {health: request(health)}
    events = inventory = None
    for read in ("events", "inventory"):
        plan = reads_block.get(read)
        if isinstance(plan, dict):
            name = str(plan["request"])
            declared[name] = request(name, plan["record"])
            if read == "events":
                events = name
            else:
                inventory = name
    if events is not None or inventory is not None:
        notebooks[f"bronze-{connector_id}"] = (
            {
                "kind": "bronze_intake",
                "capability": home,
                "source": connector_id,
                "outputs": [f"bronze.{connector_id}"],
                "requests": declared,
            },
            intake_code(events, inventory),
        )
    if isinstance(connector, dict):
        block = _mapping(connector)
        base_paths["connector"] = block["basePath"]
        queries = _mapping(block.get("queries") or {})
        if queries:
            by_kind = {k: str(_mapping(v)["request"]) for k, v in queries.items()}
            asked: Json = {health: request(health)} if isinstance(block.get("health"), dict) else {}
            for name in sorted(set(by_kind.values())):
                asked[name] = request(name)
            notebooks[f"bronze-{connector_id}-requests"] = (
                {
                    "kind": "bronze_requests",
                    "capability": home,
                    "source": connector_id,
                    "outputs": [f"bronze.{connector_id}"],
                    "requests": asked,
                    "queryKinds": list[JsonValue](sorted(by_kind)),
                },
                requests_code(by_kind),
            )
    manifest: Json = {
        "product": definition["product"],
        "capabilities": definition["capabilities"],
        "auth": definition["auth"],
        "headers": definition.get("headers", {}),
        "basePaths": base_paths,
        "limits": definition.get("limits", {}),
        "health": health,
    }
    return Split(connector_id, home, manifest, notebooks)


def write_capabilities(
    root: Path, connector_ids: list[str], *, code: Mapping[str, str] | None = None
) -> Path:
    """``root/<capability>/`` for ``connector_ids``; ``code`` replaces a notebook's code
    by stem (a test's own notebook)."""
    by_home: dict[str, list[Split]] = {}
    for connector_id in connector_ids:
        found = split(connector_id)
        by_home.setdefault(found.home, []).append(found)
    for home, splits in by_home.items():
        folder = root / home
        (folder / "tests").mkdir(parents=True, exist_ok=True)
        sources: Json = {}
        for one in splits:
            for stem, (meta, default) in one.notebooks.items():
                text_ = (code or {}).get(stem, default)
                (folder / file_of(stem)).parent.mkdir(parents=True, exist_ok=True)
                (folder / file_of(stem)).write_bytes(notebook_bytes(meta, text_))
                test = folder / "tests" / f"test_{stem.replace('-', '_')}.py"
                test.write_text('"""The notebook\'s test (not run here)."""\n')
            sources[one.connector_id] = one.source
        manifest = {"schemaVersion": 1, "capability": home, "sources": sources}
        (folder / "capability.yaml").write_text(json.dumps(manifest, indent=1))
    return root


@dataclass
class FedWorld:
    transport: httpx.ASGITransport
    suite: MockSuite
    sources: SourceSuite


def fed_world(secrets_file: Path, tmp_path: Path) -> FedWorld:
    """A fresh PROD world of the mock world, in process, on the fixed clock ``NOW``,
    without its own traffic: the test publishes what the sources say."""
    admin_file = tmp_path / f"admin-{secrets.token_hex(3)}.json"
    ensure_world_secrets(secrets_file, admin_file)
    suite = build_suite(now=lambda: NOW)
    sources = build_sources(generate=False, scheduled_outages=False, now=lambda: NOW)
    worlds = Worlds(World("prod", suite, sources, "inventory", "off"))
    app = create_app(
        MockWorldSettings(),
        secrets_provider=DevFileSecretsProvider(secrets_file),
        admin_secrets=DevFileSecretsProvider(admin_file),
        worlds=worlds,
    )
    return FedWorld(httpx.ASGITransport(app=app), suite, sources)


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@contextmanager
def fresh_database() -> Iterator[str]:
    """A throwaway database on the test server, migrated to head, smoke seed."""
    server = _server_url()
    name = f"vibesoar_test_nb021_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(_libpq(server), autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        engine = sync_engine(url)
        try:
            with Session(engine) as session, session.begin():
                run_scenario("smoke", session)
        finally:
            engine.dispose()
        yield url
    finally:
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def app_rw(url: str) -> AsyncEngine:
    engine = async_engine(url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    return engine


async def rows(owner: AsyncEngine, query: str) -> list[dict[str, JsonValue]]:
    """Rows as ``app_rw`` in system scope (behind row level security)."""
    async with owner.connect() as connection, connection.begin():
        await connection.execute(text("SET LOCAL ROLE app_rw"))
        await connection.execute(SYSTEM_SCOPE_SQL)
        found = await connection.execute(text(query))
        return [dict(r._mapping) for r in found]


def content_loader(
    secrets_file: Path, world: httpx.AsyncBaseTransport
) -> connectors.ConnectorLoader:
    """Today's declarative connectors on ``connectors/`` (``content-baseline``)."""
    return connectors.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=connectors.ConnectorSource.CONTENT_BASELINE,
        base_url=WORLD_URL,
        baseline_dir=CONNECTORS,
        egress=EGRESS,
        transport=world,
    )


def notebook_loader(
    secrets_file: Path,
    world: httpx.AsyncBaseTransport,
    capabilities: Path,
    engine: AsyncEngine,
    *,
    bronze: BronzeSettings | None = None,
    leases: AsyncEngine | None = None,
    seal_clock: Callable[[], datetime] | None = None,
    controls: bool = False,
) -> tuple[connectors.ConnectorLoader, NotebookRuntime]:
    """``notebooks-baseline`` on ``capabilities``: a runtime of its own (seals on
    ``engine``, kernels in this process; with ``leases`` the database's leases and kernel
    calls, as ``notebooks``), the definitions of ``connectors/`` as base."""
    holder: list[connectors.ConnectorLoader] = []
    sessions = system_sessions(engine)

    async def host(runtime: NotebookRuntime) -> KernelHost:
        return await start_host(runtime, leases)

    runtime = NotebookRuntime(
        mode="baseline",
        brokers=lambda compiled: holder[0].notebook_broker(compiled),
        sink=lambda: BronzeSealWriter(
            sessions,
            item_id=signal_id,
            settings=bronze or BronzeSettings(enabled=True),
            clock=seal_clock,
        ),
        host=host,
        notebooks_dir=capabilities,
        sessions=sessions,
        candidate_brokers=lambda compiled, proven: holder[0].candidate_broker(compiled, proven),
        controls=controls,
    )
    loader = connectors.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=connectors.ConnectorSource.NOTEBOOKS_BASELINE,
        base_url=WORLD_URL,
        baseline_dir=CONNECTORS,
        egress=EGRESS,
        transport=world,
        notebooks_dir=capabilities,
        notebooks=runtime,
    )
    holder.append(loader)
    return loader, runtime


def at(text_: str) -> datetime:
    return datetime.fromisoformat(text_)
