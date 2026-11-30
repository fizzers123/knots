"""NB-016 worker tests: capability folders written into temporary directories (the
``capabilities/`` folder does not exist yet), made from today's ``connectors/<id>/
connector.yaml`` as NB-020 will split them (the source's manifest, an intake notebook for
the source block, a requests notebook for the queries, one Act notebook per action), a
throwaway database and a throwaway content repository. Synthetic data only.

Importing the worker's flow modules registers the flow normalisers for every source; they
are reset right away, as in ``flow_runs``, so later test packages see the built-in ones.
"""

import json
import os
import shutil
import subprocess
from collections.abc import AsyncIterator, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from secrets import token_hex
from typing import Final

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import vibesoar_worker.flows  # noqa: F401 - registers the flow normalisers, reset below
from vibesoar_connector_sdk import ActionParams, ExecutionResult, QueryResult
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.content.safe_yaml import load_yaml
from vibesoar_connectors_mock.defender_endpoint import DefenderEndpointMock
from vibesoar_connectors_mock.remote.wire import Baseline, Signals
from vibesoar_contracts.base import JsonValue
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import system_sessions
from vibesoar_db.settings import DbSettings
from vibesoar_mockworld.world import Builder as WorldBuilder
from vibesoar_mockworld.world import World, build_world
from vibesoar_worker.connectors.scenarios import ConnectorScenarioSettings
from vibesoar_worker.notebooks.folder import NotebookUnderTest, notebook_of, read_directory
from vibesoar_worker.signals import normalisers

normalisers.reset()

ROOT: Final = Path(__file__).resolve().parents[4]
CONNECTORS: Final = ROOT / "connectors"
AUTHOR: Final = "admin1"
FAST: Final = ConnectorScenarioSettings(
    error_timeout_seconds=0.3,
    hang_seconds=1.0,
    timeout_seconds=120,
    in_child=False,
    call_timeout_seconds=30,
)
Json = dict[str, JsonValue]
Sessions = async_sessionmaker[AsyncSession]

INTAKE: Final = "bronze-defender-xdr"
REQUESTS: Final = "bronze-defender-endpoint-requests"
ISOLATE: Final = "act-defender-endpoint-endpoint-isolate"
DECIDE: Final = "decide-sample-score"

INTAKE_CODE: Final = """import knots

tick = knots.tick()
if tick.operation == "inventory":
    knots.fetch("inventory")
else:
    items = knots.fetch("alerts_v2", since=knots.cursor())
    newest = max((i.record["occurredAt"] for i in items if i.record is not None), default=None)
    if newest is not None:
        knots.advance(newest)
"""
INTAKE_TEST: Final = b'''"""The intake notebook of Defender XDR on replayed pages (synthetic)."""

from pathlib import Path

from knots.testing import BronzeReplay

NOTEBOOK = Path(__file__).resolve().parents[1] / "bronze-defender-xdr.ipynb"


def _alert(number: int) -> dict[str, object]:
    return {
        "@knots.event": {
            "id": f"xdr-{number}",
            "kind": "alert",
            "occurredAt": f"2026-10-28T07:4{number}:00+00:00",
            "entityIds": ["device:laptop-zh-0412"],
        },
        "severity": "high",
    }


def test_events_propose_the_newest_alert() -> None:
    replay = BronzeReplay.load(NOTEBOOK).answer("alerts_v2", {"value": [_alert(1), _alert(2)]})
    result = replay.tick(since="2026-10-28T07:00:00+00:00")
    assert result.advanced == "2026-10-28T07:42:00+00:00"


def test_no_alert_proposes_nothing() -> None:
    replay = BronzeReplay.load(NOTEBOOK).answer("alerts_v2", {"value": []})
    assert replay.tick().advanced is None
'''
INVENTORY_TEST: Final = b"""

def test_the_inventory_tick() -> None:
    replay = BronzeReplay.load(NOTEBOOK).answer("inventory", {"value": []})
    assert replay.tick(operation="inventory").items == []
"""
REQUESTS_CODE: Final = """import knots

knots.request()
fetched = knots.fetch("query")
knots.answer(
    [knots.thaw(item["data"]) for item in fetched],
    [item.id for item in fetched],
    truncated=fetched.truncated,
)
"""
REQUESTS_TEST: Final = b'''"""Defender for Endpoint's requests notebook (synthetic)."""

from pathlib import Path

from knots.testing import RequestsReplay

NOTEBOOK = Path(__file__).resolve().parents[1] / "bronze-defender-endpoint-requests.ipynb"


def test_a_device_is_answered_with_its_item() -> None:
    replay = RequestsReplay.load(NOTEBOOK).answer("query", {"value": [{"id": "m-1"}]})
    result = replay.call("device", {"deviceId": "device:laptop-zh-0412"})
    assert result.records == [{"id": "m-1"}]
    assert result.refs == [result.items[0].id]
'''
ACT_CODE: Final = """from knots.act import action

ctx = action()
ctx.result(targets=list(ctx.params["deviceIds"]), message="isolated")
"""


def definition(connector_id: str) -> Json:
    found = load_yaml((CONNECTORS / connector_id / "connector.yaml").read_bytes())
    assert isinstance(found, dict)
    return found


def _mapping(value: JsonValue) -> Json:
    assert isinstance(value, dict)
    return value


def split(connector_id: str) -> tuple[Json, dict[str, Json]]:
    """The source's manifest and its notebooks' ``metadata.knots`` by stem, as NB-020."""
    found = definition(connector_id)
    requests = _mapping(found["requests"])
    capabilities = found["capabilities"]
    assert isinstance(capabilities, list)
    home = str(capabilities[0])
    base_paths: Json = {}
    health: str | None = None
    metas: dict[str, Json] = {}

    def request(name: str, record: JsonValue = None) -> Json:
        spec = dict(_mapping(requests[name]))
        if record is not None:
            spec["record"] = record
        return spec

    def reads(block: Json) -> dict[str, JsonValue]:
        out: dict[str, JsonValue] = {}
        for read in ("events", "inventory"):
            plan = block.get(read)
            if isinstance(plan, dict):
                out[str(plan["request"])] = request(str(plan["request"]), plan["record"])
        return out

    source = found.get("source")
    if isinstance(source, dict):
        base_paths["source"] = source["basePath"]
        health = str(_mapping(source["health"])["request"])
        metas[f"bronze-{connector_id}"] = {
            "kind": "bronze_intake",
            "capability": home,
            "source": connector_id,
            "outputs": [f"bronze.{connector_id}"],
            "requests": {health: request(health), **reads(source)},
        }
    connector = found.get("connector")
    if isinstance(connector, dict):
        base_paths["connector"] = connector["basePath"]
        declared: dict[str, JsonValue] = dict(reads(connector))
        if isinstance(connector.get("health"), dict):
            health = str(_mapping(connector["health"])["request"])
            declared[health] = request(health)
        queries = _mapping(connector.get("queries") or {})
        for ref in queries.values():
            name = str(_mapping(ref)["request"])
            declared[name] = request(name)
        if queries:
            metas[f"bronze-{connector_id}-requests"] = {
                "kind": "bronze_requests",
                "capability": home,
                "source": connector_id,
                "outputs": [f"bronze.{connector_id}"],
                "requests": declared,
                "queryKinds": list[JsonValue](sorted(queries)),
            }
        for action, ref in _mapping(connector.get("actions") or {}).items():
            name = str(_mapping(ref)["request"])
            stem = f"act-{connector_id}-" + action.replace(".", "-").replace("_", "-")
            metas[stem] = {
                "kind": "act",
                "capability": home,
                "source": connector_id,
                "action": action,
                "requests": {name: request(name)},
            }
    manifest: Json = {
        "product": found["product"],
        "capabilities": capabilities,
        "auth": found["auth"],
        "headers": found.get("headers", {}),
        "basePaths": base_paths,
        "limits": found.get("limits", {}),
    }
    if health is not None:
        manifest["health"] = health
    return manifest, metas


def notebook_bytes(meta: Json, *cells: str) -> bytes:
    """An nbformat 4 notebook with ``metadata.knots`` and one code cell per source."""
    code: list[JsonValue] = [
        {
            "cell_type": "code",
            "metadata": {},
            "source": source,
            "outputs": [],
            "execution_count": None,
        }
        for source in cells
    ]
    markdown: JsonValue = {
        "cell_type": "markdown",
        "metadata": {},
        "source": "# A synthetic notebook\n",
    }
    document: Json = {
        "nbformat": 4,
        "nbformat_minor": 5,
        "metadata": {
            "kernelspec": {"name": "python3", "display_name": "Python 3"},
            "knots": meta,
        },
        "cells": [markdown, *code],
    }
    return json.dumps(document, indent=1).encode("utf-8")


@dataclass
class Folder:
    """A capability folder under construction, written to ``root/<capability>/``."""

    root: Path
    capability: str = "detection"

    def __post_init__(self) -> None:
        self.sources: dict[str, Json] = {}
        self.files: dict[str, bytes] = {}

    @property
    def path(self) -> Path:
        return self.root / self.capability

    def source(self, connector_id: str) -> dict[str, Json]:
        manifest, metas = split(connector_id)
        self.sources[connector_id] = manifest
        return metas

    def notebook(self, stem: str, meta: Json, code: str, test: bytes | None = None) -> None:
        self.files[file_of(stem)] = notebook_bytes(meta, code)
        if test is not None:
            self.files[f"tests/test_{stem.replace('-', '_')}.py"] = test

    def add(self, path: str, data: bytes) -> None:
        self.files[path] = data

    def write(self) -> Path:
        if self.path.exists():
            shutil.rmtree(self.path)
        manifest: Json = {
            "schemaVersion": 1,
            "capability": self.capability,
            "sources": dict[str, JsonValue](self.sources),
        }
        files = {"capability.yaml": json.dumps(manifest).encode("utf-8"), **self.files}
        for name, data in files.items():
            target = self.path / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        return self.path

    def under_test(self, stem: str) -> NotebookUnderTest:
        return notebook_of(read_directory(self.write()), stem)


@pytest.fixture
def folder(tmp_path: Path) -> Folder:
    return Folder(tmp_path / "capabilities")


def detection(folder: Folder) -> Folder:
    """Defender XDR's intake and Defender for Endpoint's requests and isolation, each with
    its test (the Act notebook without one)."""
    xdr = folder.source("defender-xdr")
    endpoint = folder.source("defender-endpoint")
    folder.notebook(INTAKE, xdr[INTAKE], INTAKE_CODE, INTAKE_TEST + INVENTORY_TEST)
    folder.notebook(REQUESTS, endpoint[REQUESTS], REQUESTS_CODE, REQUESTS_TEST)
    folder.notebook(ISOLATE, endpoint[ISOLATE], ACT_CODE)
    return folder


def decide_folder(folder: Folder) -> Folder:
    """``ueba/decide-sample-score``: today's sample decision flow as a Decide notebook (NB7),
    its test and its two scenarios moved with it."""
    source = ROOT / "flows" / "simple-sample-score"
    document = json.loads((source / "flow.ipynb").read_text(encoding="utf-8"))
    document["metadata"]["knots"] = {
        "kind": "decide",
        "capability": "ueba",
        "decisionPoint": "sample_score",
    }
    folder.capability = "ueba"
    folder.add(file_of(DECIDE), json.dumps(document, indent=1).encode("utf-8"))
    test = (source / "test_flow.py").read_text(encoding="utf-8")
    test = test.replace(
        'Path(__file__).with_name("flow.ipynb")',
        f'Path(__file__).resolve().parents[1] / "{DECIDE}.ipynb"',
    )
    folder.add(f"tests/test_{DECIDE.replace('-', '_')}.py", test.encode("utf-8"))
    for path in sorted((source / "scenarios").rglob("*")):
        if path.is_file():
            relative = path.relative_to(source / "scenarios").as_posix()
            folder.add(f"scenarios/{DECIDE}/{relative}", path.read_bytes())
    return folder


class WritingQueries(DefenderEndpointMock):
    """A product whose ``POST /query/{kind}`` changes its state (a read that writes)."""

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        device = "device:laptop-zh-0388"
        self.risk[device] = "Low" if self.risk.get(device) == "Medium" else "Medium"
        return await super().query(kind, params)


class BeyondTargets(DefenderEndpointMock):
    """A product whose isolation also isolates the file server, which is no target."""

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        result = await super().execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )
        if action_id == "endpoint.isolate" and not dry_run:
            self.isolated["device:fs-zh01"] = "Full"
        return result


def with_endpoint(kind: type[DefenderEndpointMock]) -> WorldBuilder:
    """Tenants whose Defender for Endpoint is ``kind`` (the demo state kept)."""

    def build(tenant_id: str, baseline: Baseline, signals: Signals, label: str | None) -> World:
        world = build_world(tenant_id, baseline, signals, label=label)
        world.suite.defender_endpoint.__class__ = kind
        return world

    return build


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def server_url() -> str:
    return _server_url()


@pytest.fixture(scope="session")
def database_url(server_url: str) -> Iterator[str]:
    name = f"vibesoar_test_nb016_{token_hex(4)}"
    try:
        admin = psycopg.connect(server_url, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server_url).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        yield url
    finally:
        with psycopg.connect(server_url, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    """Sessions as the database owner, for checks (past row level security)."""
    engine = async_engine(database_url)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.fixture
async def sessions(database_url: str, owner: Sessions) -> AsyncIterator[Sessions]:
    """Sessions as ``app_rw`` in system scope, like the worker."""
    engine = async_engine(database_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    yield system_sessions(engine)
    await engine.dispose()


@dataclass
class Repo:
    path: Path

    def git(self, *args: str) -> str:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.path),
            "GIT_AUTHOR_NAME": AUTHOR,
            "GIT_AUTHOR_EMAIL": f"{AUTHOR}@privatbank.example",
            "GIT_COMMITTER_NAME": AUTHOR,
            "GIT_COMMITTER_EMAIL": f"{AUTHOR}@privatbank.example",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        done = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(self.path), *args],  # noqa: S607 - git from PATH, as the developer runs it
            capture_output=True,
            env=env,
            check=True,
        )
        return done.stdout.decode().strip()

    def commit(self, folder: Folder) -> str:
        target = self.path / "capabilities"
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(folder.write().parent, target)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", f"capabilities {token_hex(4)}")
        return self.git("rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    path = tmp_path / "content"
    path.mkdir()
    found = Repo(path)
    found.git("init", "-q", "-b", "main")
    return found


async def table_counts(owner: Sessions) -> dict[str, int]:
    """Rows of every table of the database (as the owner, past row level security)."""
    async with owner() as session:
        names = list(
            await session.scalars(
                text(
                    "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename"
                )
            )
        )
        counts: dict[str, int] = {}
        for name in names:
            found = await session.scalar(
                text(f'SELECT count(*) FROM "{name}"')  # noqa: S608 - catalog names
            )
            counts[name] = int(found or 0)
    return counts


def files_of(folder: Path) -> Mapping[str, bytes]:
    return {
        p.relative_to(folder).as_posix(): p.read_bytes()
        for p in sorted(folder.rglob("*"))
        if p.is_file()
    }
