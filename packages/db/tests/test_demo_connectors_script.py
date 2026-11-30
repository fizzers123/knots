"""scripts/demo_connectors.py (CN-024): the demo repository gets connectors/ as it ships,
in one commit by admin1, every shipped definition is version 1 in PROD (the baseline
activation, an explicit step of the reset) and the sync as admin1 registers nothing new.

The database part runs on a scratch database of its own (VIBESOAR_TEST_DATABASE_URL, else
``.env``), migrated to head, with the seeded admin1 only; it is dropped afterwards."""

import asyncio
import importlib.util
import os
import secrets
import shutil
import subprocess
import sys
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import func, select
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from vibesoar_api.connector_content import files
from vibesoar_api.connector_content.activation import ensure_baseline
from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_contracts.connector_content import (
    AUDIT_BASELINE_ACTIVATED,
    AUDIT_VERSIONS_SYNCED,
    ConnectorVersionStatus,
)
from vibesoar_contracts.enums import Role
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings

ROOT = Path(__file__).resolve().parents[3]
CONNECTORS = ROOT / "connectors"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "demo_connectors", ROOT / "scripts" / "demo_connectors.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["demo_connectors"] = module
    spec.loader.exec_module(module)
    return module


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo), *args],  # noqa: S607 - git from PATH
        capture_output=True,
        text=True,
        check=True,
        env={"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1", "HOME": str(repo)},
    )
    return done.stdout.strip()


def test_the_repository_gets_connectors_as_it_ships_once(tmp_path: Path) -> None:
    """The commit holds each definition exactly as it ships: the baseline's own content.
    A second commit is idempotent, and the same content gives the same commit."""
    demo = _script()
    wanted = demo.shipped_files(CONNECTORS, CONNECTORS)
    assert "connectors/README.md" in wanted
    assert len([p for p in wanted if p.endswith("/connector.yaml")]) == 17
    assert not any(p.startswith("connectors/databricks-lakehouse/") for p in wanted)
    assert any("/scenarios/" in p for p in wanted)
    assert any("/fixtures/" in p for p in wanted)
    repo = tmp_path / "flows-repo"
    demo.ensure_repository(repo)
    made = demo.commit_content(repo, wanted)
    assert made is not None
    log = _git(repo, "log", "--format=%H %an <%ae> %s").splitlines()
    assert log == [f"{made} Platform Admin <admin1@privatbank.example> {demo.BASELINE_MESSAGE}"]
    assert demo.baseline_commit(repo) == made
    for connector_id in files.baseline_ids(CONNECTORS):
        shipped = files.baseline_files(CONNECTORS, connector_id).content_sha256
        listed = _git(repo, "ls-tree", "-r", "--name-only", made, f"connectors/{connector_id}/")
        committed = files.ConnectorFiles(
            connector_id,
            {
                p.removeprefix(f"connectors/{connector_id}/"): (repo / p).read_bytes()
                for p in listed.splitlines()
            },
        )
        assert committed.content_sha256 == shipped, connector_id
    assert demo.commit_content(repo, wanted) is None
    other = tmp_path / "other"
    demo.ensure_repository(other)
    assert demo.commit_content(other, wanted) == made


def test_only_the_shipped_baseline_is_committed(tmp_path: Path) -> None:
    demo = _script()
    source = tmp_path / "connectors"
    shutil.copytree(CONNECTORS, source)
    scenario = source / "defender-endpoint" / "scenarios" / "contain-second-laptop.yaml"
    assert "count: 1" in scenario.read_text()
    scenario.write_text(scenario.read_text().replace("count: 1", "count: 2", 1))
    with pytest.raises(demo.SetupError, match="not the shipped baseline"):
        demo.shipped_files(source, CONNECTORS)
    shutil.rmtree(source / "tenable")
    with pytest.raises(demo.SetupError, match="does not hold the shipped definitions"):
        demo.shipped_files(source, CONNECTORS)


def test_the_optional_cti_definitions_are_committed_as_they_ship_once(tmp_path: Path) -> None:
    """AN-090: ``--optional`` commits taxii-cti and taxii-cti-publish as they ship, by admin1,
    on top of the repository, once; another folder of the same name is refused (a bank's
    own change is never overwritten)."""
    demo = _script()
    wanted = demo.optional_files(CONNECTORS)
    assert {p.split("/")[1] for p in wanted} == {"taxii-cti", "taxii-cti-publish"}
    assert "connectors/taxii-cti/connector.yaml" in wanted
    assert "connectors/taxii-cti-publish/connector.yaml" in wanted
    for connector_id in ("taxii-cti", "taxii-cti-publish"):
        shipped = files.baseline_files(CONNECTORS, connector_id)
        prefix = f"connectors/{connector_id}/"
        mine = {p.removeprefix(prefix): d for p, d in wanted.items() if p.startswith(prefix)}
        assert files.ConnectorFiles(connector_id, mine).content_sha256 == shipped.content_sha256
    repo = tmp_path / "flows-repo"
    demo.ensure_repository(repo)
    base = demo.commit_content(repo, demo.shipped_files(CONNECTORS, CONNECTORS))
    made = demo.commit_optional(repo, wanted)
    assert made is not None
    log = _git(repo, "log", "--format=%H %an <%ae> %s").splitlines()
    assert log == [
        f"{made} Platform Admin <admin1@privatbank.example> {demo.OPTIONAL_MESSAGE}",
        f"{base} Platform Admin <admin1@privatbank.example> {demo.BASELINE_MESSAGE}",
    ]
    assert demo.commit_optional(repo, wanted) is None
    changed = repo / "connectors" / "taxii-cti" / "connector.yaml"
    changed.write_bytes(changed.read_bytes() + b"# a change of the bank's\n")
    demo._git(repo, "commit", "-qam", "the bank's own change")
    with pytest.raises(demo.SetupError, match="another taxii-cti folder"):
        demo.commit_optional(repo, wanted)


def test_the_push_is_the_resets_command_line_and_nothing_without_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    demo = _script()
    monkeypatch.delenv("DEMO_CONTENT_PUSH", raising=False)
    assert demo.push("fast-forward") == "not pushed (DEMO_CONTENT_PUSH is not set)"
    seen = tmp_path / "seen"
    monkeypatch.setenv("DEMO_CONTENT_PUSH", f"sh -c 'echo $KNOTS_CONTENT_FETCH > {seen}'")
    assert "fast-forward" in demo.push("fast-forward")
    assert seen.read_text().strip() == "fast-forward"
    monkeypatch.setenv("DEMO_CONTENT_PUSH", "false")
    with pytest.raises(demo.SetupError, match="push into the content repository failed"):
        demo.push("fast-forward")


@pytest.mark.parametrize(
    "url",
    [
        "postgresql://vibesoar:secret-value@db.example:5432/vibesoar",
        "postgresql://vibesoar:secret-value@127.0.0.1/vibesoar?hostaddr=192.0.2.10",
    ],
)
def test_refuses_a_database_that_is_not_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    demo = _script()
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", url)
    repo = tmp_path / "flows-repo"
    assert demo.main(["--repository", str(repo)]) == 2
    err = capsys.readouterr().err
    assert "local demo databases only" in err
    assert "secret-value" not in err
    assert not repo.exists()


@pytest.fixture
def scratch_url() -> Iterator[str]:
    server = os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )
    name = f"vibesoar_test_cn024_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__})")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        engine = sync_engine(url)
        try:
            with Session(engine) as session, session.begin():
                session.add(
                    db.User(
                        id="admin1",
                        display_name="Platform Admin",
                        roles=[Role.PLATFORM_ADMIN.value],
                    )
                )
        finally:
            engine.dispose()
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def test_every_definition_is_version_1_in_prod_and_the_sync_adds_nothing(
    tmp_path: Path, scratch_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """A second run is idempotent: nothing is activated or registered again."""
    demo = _script()
    repo = tmp_path / "flows-repo"
    demo.ensure_repository(repo)
    demo.commit_content(repo, demo.shipped_files(CONNECTORS, CONNECTORS))
    settings = ConnectorContentSettings(baseline_dir=CONNECTORS)

    assert asyncio.run(demo.run(scratch_url, repo, settings)) == 0
    out = capsys.readouterr().out
    assert "17 shipped definition(s) activated (KNOTS)" in out
    assert "Synced as admin1: nothing new" in out

    engine = sync_engine(scratch_url)
    try:
        with Session(engine) as session:
            rows = list(session.scalars(select(db.ConnectorVersion)))
            assert len(rows) == 17
            assert {(r.version, r.status, r.author_id) for r in rows} == {
                (1, ConnectorVersionStatus.IN_PROD, "knots")
            }
            for row in rows:
                shipped = files.baseline_files(CONNECTORS, row.connector_id)
                assert row.content_sha256 == shipped.content_sha256
            events = {
                t: session.scalar(
                    select(func.count())
                    .select_from(db.OutboxEvent)
                    .where(db.OutboxEvent.event_type == t)
                )
                for t in (AUDIT_BASELINE_ACTIVATED, AUDIT_VERSIONS_SYNCED)
            }
            assert events == {AUDIT_BASELINE_ACTIVATED: 17, AUDIT_VERSIONS_SYNCED: 1}
        assert asyncio.run(demo.run(scratch_url, repo, settings)) == 0
        assert "Version 1 in PROD: already active" in capsys.readouterr().out
        with Session(engine) as session:
            assert session.scalar(select(func.count()).select_from(db.ConnectorVersion)) == 17
    finally:
        engine.dispose()


def test_the_step_after_the_start_hook_activates_nothing(
    tmp_path: Path, scratch_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """The API's start hook (VIBESOAR_CONNECTOR_CONTENT_BASELINE_ON_START) activated the
    baseline first: the reset's explicit step finds it active and changes nothing but the
    sync's record."""
    demo = _script()
    engine = async_engine(scratch_url)

    async def start_hook() -> list[str]:
        try:
            async with AsyncSession(engine) as session, session.begin():
                return await ensure_baseline(session, datetime.now(UTC), CONNECTORS)
        finally:
            await engine.dispose()

    assert len(asyncio.run(start_hook())) == 17
    repo = tmp_path / "flows-repo"
    demo.ensure_repository(repo)
    demo.commit_content(repo, demo.shipped_files(CONNECTORS, CONNECTORS))
    settings = ConnectorContentSettings(baseline_dir=CONNECTORS)
    assert asyncio.run(demo.run(scratch_url, repo, settings)) == 0
    out = capsys.readouterr().out
    assert "Version 1 in PROD: already active" in out
    assert "Synced as admin1: nothing new" in out
    sync = sync_engine(scratch_url)
    try:
        with Session(sync) as session:
            assert session.scalar(select(func.count()).select_from(db.ConnectorVersion)) == 17
            activated = session.scalar(
                select(func.count())
                .select_from(db.OutboxEvent)
                .where(db.OutboxEvent.event_type == AUDIT_BASELINE_ACTIVATED)
            )
            assert activated == 17
    finally:
        sync.dispose()
