"""scripts/demo_connectors.py --changes (CN-031, K16): on top of version 1, two commits by
admin1 (defender-xdr v2 and endpoint.isolate v2), synced, both in TEST with admin1's
justification; the read shadow of defender-xdr v2 runs against PROD, endpoint.isolate v2
needs the owner team. Nothing is promoted (the demo's admin2 does). Idempotent.

On a scratch database of its own (VIBESOAR_TEST_DATABASE_URL, else ``.env``), migrated to
head, with the seeded admin1 only; dropped afterwards. The mock world is left alone
(``world=False``), its switch has its own tests (apps/mockworld)."""

import asyncio
import importlib.util
import os
import secrets
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from vibesoar_api.connector_content.settings import ConnectorContentSettings
from vibesoar_contracts.connector_content import (
    AUDIT_DEPLOYED_TO_TEST,
    ConnectorShadowKind,
    ConnectorVersionStatus,
)
from vibesoar_contracts.enums import Role
from vibesoar_db import models as db
from vibesoar_db.engine import sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings

ROOT = Path(__file__).resolve().parents[3]
CONNECTORS = ROOT / "connectors"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "demo_connectors_changes", ROOT / "scripts" / "demo_connectors.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["demo_connectors_changes"] = module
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


def _baseline_repo(demo: ModuleType, tmp_path: Path) -> Path:
    repo = tmp_path / "flows-repo"
    demo.ensure_repository(repo)
    demo.commit_content(repo, demo.shipped_files(CONNECTORS, CONNECTORS))
    return repo


def test_each_change_is_one_commit_by_admin1_over_version_1(tmp_path: Path) -> None:
    """Committing a change again is idempotent. A commit holds only the change's folder,
    and version 1's scenarios stay next to the new ones."""
    demo = _script()
    repo = _baseline_repo(demo, tmp_path)
    xdr, endpoint = demo.CHANGES
    made = demo.commit_change(repo, xdr)
    assert made is not None
    assert demo.commit_change(repo, xdr) is None
    assert demo.commit_change(repo, endpoint) is not None
    log = _git(repo, "log", "--format=%an <%ae>|%s").splitlines()
    assert log[:2] == [
        f"Platform Admin <admin1@privatbank.example>|{endpoint.message}",
        f"Platform Admin <admin1@privatbank.example>|{xdr.message}",
    ]
    changed = _git(repo, "show", "--name-only", "--format=", made).splitlines()
    assert all(p.startswith("connectors/defender-xdr/") for p in changed)
    listed = _git(repo, "ls-tree", "-r", "--name-only", "HEAD", "connectors/defender-endpoint/")
    assert {
        "connectors/defender-endpoint/actions/endpoint_isolate.py",
        "connectors/defender-endpoint/actions/test_endpoint_isolate.py",
        "connectors/defender-endpoint/scenarios/contain-second-laptop.yaml",
        "connectors/defender-endpoint/scenarios/reimaged-name-refused.yaml",
    } <= set(listed.splitlines())
    for change in demo.CHANGES:
        assert 20 <= len(change.justification) <= 2000


def test_a_change_needs_the_baseline_first(tmp_path: Path) -> None:
    demo = _script()
    repo = tmp_path / "flows-repo"
    demo.ensure_repository(repo)
    with pytest.raises(demo.SetupError, match="run the baseline first"):
        demo.change_files(repo, demo.CHANGES[0])


@pytest.fixture
def scratch_url() -> Iterator[str]:
    server = os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )
    name = f"vibesoar_test_cn031_{secrets.token_hex(4)}"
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


def test_both_versions_2_are_in_test_with_admin1_s_justification(
    tmp_path: Path, scratch_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """A read change needs the second admin, a script the CISO office's owner approval.
    Version 1 still runs in PROD: nothing was promoted. A second run commits, registers
    and deploys nothing again."""
    demo = _script()
    repo = _baseline_repo(demo, tmp_path)
    settings = ConnectorContentSettings(baseline_dir=CONNECTORS)
    assert asyncio.run(demo.run(scratch_url, repo, settings)) == 0
    capsys.readouterr()

    assert demo.changes(scratch_url, repo, settings, world=False) == 0
    out = capsys.readouterr().out
    assert "Committed defender-xdr v2 as admin1" in out
    assert "In TEST as admin1: defender-xdr v2 in_test" in out
    assert "In TEST as admin1: defender-endpoint v2 in_test" in out

    engine = sync_engine(scratch_url)
    try:
        with Session(engine) as session:
            rows = {
                r.connector_id: r
                for r in session.scalars(
                    select(db.ConnectorVersion).where(db.ConnectorVersion.version == 2)
                )
            }
            assert set(rows) == {"defender-xdr", "defender-endpoint"}
            justifications = {c.connector_id: c.justification for c in demo.CHANGES}
            for connector_id, row in rows.items():
                assert row.status is ConnectorVersionStatus.IN_TEST
                assert (row.author_id, row.deployed_by) == ("admin1", "admin1")
                assert row.justification == justifications[connector_id]
            xdr, endpoint = rows["defender-xdr"], rows["defender-endpoint"]
            assert xdr.reads_changed is True
            assert xdr.owner_approval_required is False
            assert endpoint.actions_changed is True
            assert endpoint.owner_approval_required is True
            assert [s["actionId"] for s in endpoint.script_hashes or []] == ["endpoint.isolate"]
            shadows = {
                (r.version_id, r.kind) for r in session.scalars(select(db.ConnectorShadowRun))
            }
            assert (xdr.id, ConnectorShadowKind.READ) in shadows
            assert not any(v == endpoint.id and k is ConnectorShadowKind.PLAN for v, k in shadows)
            deployed = session.scalar(
                select(func.count())
                .select_from(db.OutboxEvent)
                .where(db.OutboxEvent.event_type == AUDIT_DEPLOYED_TO_TEST)
            )
            assert deployed == 2
            prod = session.scalars(
                select(db.ConnectorVersion).where(
                    db.ConnectorVersion.status == ConnectorVersionStatus.IN_PROD
                )
            ).all()
            assert {r.version for r in prod} == {1}
    finally:
        engine.dispose()

    assert demo.changes(scratch_url, repo, settings, world=False) == 0
    out = capsys.readouterr().out
    assert "defender-xdr v2 is in the repository already" in out
    assert "defender-xdr v2 in_test already" in out
