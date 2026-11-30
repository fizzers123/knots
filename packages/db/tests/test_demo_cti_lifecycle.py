"""The homelab's CTI source on a scratch database seeded with ``vs-db seed demo`` (AN-039):
the root-relative ``taxii-cti`` notebooks run their life cycle as the reset's step
``capabilities`` runs it (the worker's test job, deploy to TEST, the generated checks and
author scenarios at the mock world's OpenCTI-like tenant, all in process), and the step
``config`` stages demo version 2 of ``connectors`` with the external instance. Where the
gate needs evidence only a running worker gathers, the test asserts that the reset reports
it and promotes nothing. A scratch database only, dropped at the end; the in-process mock
world, no network. Needs the flow sandbox (Landlock)."""

import importlib.util
import os
import secrets
import subprocess
import sys
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import psycopg
import pytest
from knots.sandbox import landlock_abi
from psycopg import sql
from sqlalchemy import create_engine, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from vibesoar_api.connector_content import activation as connector_activation
from vibesoar_api.notebooks import baseline
from vibesoar_contracts.config import ConfigDomainId, ConfigVersionStatus
from vibesoar_contracts.connector_content import ConnectorRunStatus
from vibesoar_contracts.enums import Role
from vibesoar_db import cli
from vibesoar_db import models as db
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings

ROOT = Path(__file__).resolve().parents[3]
TOKEN = "dummy-" + secrets.token_hex(8)
"""Never read by these scripts: the reset's placement alone handles the token."""
SET = {
    "KNOTS_CTI_TAXII_URL": "https://cti.knots-test.example:9443/taxii2/root/",
    "KNOTS_CTI_READ_COLLECTION": "11111111-2222-4333-8444-555555555555",
    "KNOTS_CTI_INSTANCE_ID": "cti-opencti",
    "KNOTS_CTI_TOKEN_FILE": "cti-opencti.token",
}
STEMS = ("bronze-taxii-cti", "bronze-taxii-cti-requests")


def _sandbox() -> bool:
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


pytestmark = pytest.mark.skipif(not _sandbox(), reason="the notebook checks need the sandbox")


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="module")
def demo_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_democti_{secrets.token_hex(4)}"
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


def _rows(url: str, connector_id: str) -> list[db.ConnectorVersion]:
    engine = create_engine(make_url(url).set(drivername="postgresql+psycopg"))
    try:
        with Session(engine) as session:
            return list(
                session.scalars(
                    select(db.ConnectorVersion)
                    .where(db.ConnectorVersion.connector_id == connector_id)
                    .order_by(db.ConnectorVersion.version)
                )
            )
    finally:
        engine.dispose()


def _runs(url: str, version_id: object) -> list[tuple[str, ConnectorRunStatus]]:
    engine = create_engine(make_url(url).set(drivername="postgresql+psycopg"))
    try:
        with Session(engine) as session:
            tests = session.scalars(
                select(db.ConnectorTestRun.status).where(
                    db.ConnectorTestRun.version_id == version_id
                )
            )
            checks = session.scalars(
                select(db.ConnectorScenarioRun).where(
                    db.ConnectorScenarioRun.version_id == version_id
                )
            )
            return [("test", s) for s in tests] + [
                (f"{c.check.value}:{c.scenario_id or '-'}", c.status) for c in checks
            ]
    finally:
        engine.dispose()


def _all_commits(repo: Path) -> list[str]:
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo), "rev-list", "--all"],  # noqa: S607 - git from PATH
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.split()


def _committed_with(repo: Path, needle: str) -> list[str]:
    """The files of any commit that hold ``needle``."""
    found = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo), "grep", "-F", "-l", needle, *_all_commits(repo)],  # noqa: S607 - git from PATH
        capture_output=True,
        text=True,
        check=False,
    )
    assert found.returncode in (0, 1), found.stderr
    return found.stdout.split()


def _connectors(url: str) -> list[tuple[int, ConfigVersionStatus]]:
    engine = create_engine(make_url(url).set(drivername="postgresql+psycopg"))
    try:
        with Session(engine) as session:
            rows = session.scalars(
                select(db.ConfigVersion)
                .where(db.ConfigVersion.domain == ConfigDomainId.CONNECTORS)
                .order_by(db.ConfigVersion.version)
            )
            return [(r.version, r.status) for r in rows]
    finally:
        engine.dispose()


async def test_the_homelab_reset_runs_the_life_cycle_and_never_skips_a_check(
    demo_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The homelab reset places the token file; these scripts never read it.

    The step capabilities runs as its first form does, without the live flows: version 1
    of every configuration domain activated, the bank's lint rules loaded and bound. Each
    notebook's version 1 is the baseline in PROD, and the worker's test job in process
    (unit tests, replay and the TEST pipeline at the mock world's OpenCTI-like tenant)
    passed. Today the API gives taxii-cti no TEST stage (K13: it is not among the mock
    world's modelled products, contract diff 2): that is reported and nothing is deployed.
    With a TEST stage, the generated checks and author scenarios passed in process, and
    the version is in TEST waiting for the worker's read shadow, or promoted.

    The step config stages the external instance with the owner's approval, and promotes
    it only once the root-relative notebooks run in PROD; otherwise it is reported, never
    hidden. No commit holds the token next to the settings."""
    for key, value in SET.items():
        monkeypatch.setenv(key, value)
    homelab_token_file = tmp_path / SET["KNOTS_CTI_TOKEN_FILE"]
    homelab_token_file.write_text(TOKEN + "\n")
    homelab_token_file.chmod(0o600)
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", demo_url)
    monkeypatch.delenv("DEMO_CONTENT_PUSH", raising=False)
    caps = _load("demo_capabilities")
    config = _load("demo_config")
    repo = tmp_path / "flows-repo"
    monkeypatch.setenv("VIBESOAR_FLOWS_REPOSITORY", str(repo))

    assert caps.cti_source_set() is True
    caps.build_repository(repo)
    caps.commit_content(repo, caps.folder_files(ROOT / "capabilities"))
    assert caps.commit_cti(repo) is not None
    setup, close = await caps._setup(demo_url, repo)
    try:
        async with setup.sessions() as session, session.begin():
            await baseline.ensure_baseline(session, datetime.now(UTC), setup.settings.baseline_dir)
        async with setup.sessions() as session, session.begin():
            await connector_activation.ensure_baseline(
                session, datetime.now(UTC), setup.content.baseline_dir
            )
        await setup.configuration(demo_url)
        owner = await caps.principal_of(setup.sessions, caps.OWNER_ID, Role.APPROVER)
        async with setup.bank_lint(caps.LINT_FROM_THIS_STEP):
            await setup.sync()
            outcomes = {stem: await setup.release_cti(f"detection/{stem}", owner) for stem in STEMS}
        problems = list(setup.problems)
    finally:
        await close()
    print(outcomes, problems)  # noqa: T201 - shown on failure only

    for stem in STEMS:
        notebook_id = f"detection/{stem}"
        rows = _rows(demo_url, f"detection--{stem}")
        assert rows[0].status.value == "in_prod", stem
        candidate = rows[-1]
        assert candidate.version >= 2, stem
        runs = _runs(demo_url, candidate.id)
        assert ("test", ConnectorRunStatus.PASSED) in runs, (stem, runs)
        assert all(status is ConnectorRunStatus.PASSED for _, status in runs), (stem, runs)
        outcome = outcomes[stem]
        if outcome == "deploy refused":
            assert f"{notebook_id} v{candidate.version}: deploy refused (409 not_promotable)" in (
                problems
            ), problems
            assert candidate.status.value == "validated", stem
            continue
        assert any(name.startswith("author_scenario") for name, _ in runs), (stem, runs)
        assert candidate.status.value in ("in_test", "in_prod"), (stem, outcome)
        if candidate.status.value == "in_test":
            assert outcome.startswith(f"v{candidate.version} in TEST, waiting for "), outcome
            assert "shadow:" in outcome, outcome
    notebooks_problems = [p for p in problems if "not_promotable" not in p]
    assert notebooks_problems == [], problems

    config.ensure_repository(repo)
    cti = config.cti_source()
    config.commit_content(repo, ROOT / "config", cti)
    code = await config.run(demo_url, repo, config.change_commit(repo), cti)
    connectors = _connectors(demo_url)
    in_prod = all(_rows(demo_url, f"detection--{s}")[-1].status.value == "in_prod" for s in STEMS)
    if in_prod:
        assert code == 0
        assert connectors[-1] == (2, ConfigVersionStatus.IN_PROD)
    else:
        assert code == 1
        assert connectors[-1] == (2, ConfigVersionStatus.IN_TEST)
        assert [v for v, s in connectors if s is ConfigVersionStatus.IN_PROD] == [1]
    out = capsys.readouterr()
    assert TOKEN not in out.out + out.err
    assert _committed_with(repo, TOKEN) == []
    assert (
        "taxii-cti-publish"
        not in config.v2_documents(ROOT / "config", ConfigDomainId.CONNECTORS, cti)[
            "instances"
        ].decode()
    )
