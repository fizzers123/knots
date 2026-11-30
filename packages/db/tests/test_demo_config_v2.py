"""``scripts/demo_config.py`` on a scratch database seeded with ``vs-db seed demo`` (AN-032,
review point 4; AN-011): the demo reset stages demo version 2 of ``compliance``,
``connectors`` and ``detection`` with the owner's approval, then demo version 3 of
``compliance`` (AN-051) the same way. ``compliance`` and ``connectors`` (no shadow
evaluation) are promoted by ``admin2``;
``detection`` stays approved in TEST until its shadow window has passed. Version 1 of every
other domain stays in PROD. A scratch database only, dropped at the end."""

import importlib.util
import os
import secrets
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from vibesoar_contracts.config import ConfigDomainId, ConfigVersionStatus
from vibesoar_contracts.enums import ApprovalSubjectType
from vibesoar_db import cli
from vibesoar_db import models as db
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings

ROOT = Path(__file__).resolve().parents[3]
CONFIG = ROOT / "config"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "demo_config", ROOT / "scripts" / "demo_config.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["demo_config"] = module
    spec.loader.exec_module(module)
    return module


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="module")
def demo_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_democfg_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        admin.execute(
            sql.SQL("COMMENT ON DATABASE {} IS 'knots-demo'").format(sql.Identifier(name))
        )
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        with pytest.MonkeyPatch.context() as patch:
            patch.setenv("VIBESOAR_DATABASE_URL", url)
            cli.main(["seed", "demo"])
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def _versions(url: str, domain: ConfigDomainId) -> list[tuple[int, ConfigVersionStatus, str]]:
    engine = create_engine(make_url(url).set(drivername="postgresql+psycopg"))
    try:
        with Session(engine) as session:
            rows = session.scalars(
                select(db.ConfigVersion)
                .where(db.ConfigVersion.domain == domain)
                .order_by(db.ConfigVersion.version)
            )
            found = []
            for row in rows:
                approvals = session.scalars(
                    select(db.Approval.approver_id).where(
                        db.Approval.subject_type == ApprovalSubjectType.CONFIG_VERSION,
                        db.Approval.subject_id == str(row.id),
                    )
                )
                names = sorted(a for a in approvals if a is not None)
                found.append((row.version, row.status, ",".join(names)))
            session.execute(text("SELECT 1"))
            return found
    finally:
        engine.dispose()


async def test_the_reset_stages_demo_version_2_with_the_owners_approval(
    demo_url: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AN-051: compliance's demo version 3 comes after demo version 2, each approved by the
    owner and promoted, so version 3 replaces version 2. A second run is idempotent: it
    approves nothing twice and promotes nothing again."""
    demo_config = _script()
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", demo_url)
    repo = tmp_path / "flows-repo"
    demo_config.ensure_repository(repo)
    demo_config.commit_content(repo, CONFIG)
    code = await demo_config.run(demo_url, repo, demo_config.change_commit(repo))
    assert code == 0
    compliance = _versions(demo_url, ConfigDomainId.COMPLIANCE)
    assert [(v, by) for v, _, by in compliance[-2:]] == [(2, "sbrunner"), (3, "sbrunner")]
    assert compliance[-2][1] is ConfigVersionStatus.RETIRED
    assert compliance[-1] == (3, ConfigVersionStatus.IN_PROD, "sbrunner")
    connectors = _versions(demo_url, ConfigDomainId.CONNECTORS)
    assert connectors[-1] == (2, ConfigVersionStatus.IN_PROD, "sbrunner")
    detection = _versions(demo_url, ConfigDomainId.DETECTION)
    assert detection[-1] == (2, ConfigVersionStatus.IN_TEST, "kzimmermann")
    for domain in (ConfigDomainId.SLA, ConfigDomainId.RESPONSE, ConfigDomainId.PRIVACY):
        assert [v for v, _, _ in _versions(demo_url, domain)] == [1], domain
    assert await demo_config.run(demo_url, repo, demo_config.change_commit(repo)) == 0
    assert _versions(demo_url, ConfigDomainId.COMPLIANCE)[-1] == compliance[-1]
    assert _versions(demo_url, ConfigDomainId.CONNECTORS)[-1] == connectors[-1]
    assert _versions(demo_url, ConfigDomainId.DETECTION)[-1] == detection[-1]
