"""``vs-connectors``: check and break-glass (activate, stop) on a committed scratch
database."""

import asyncio
import json
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.connector_content import cli, store
from vibesoar_api.connector_content.activation import break_glass_pending, ensure_baseline
from vibesoar_contracts.config import RestorePrevious
from vibesoar_contracts.connector_content import (
    ConnectorActivationKind,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_db import models as db
from vibesoar_db.settings import sqlalchemy_url

from .conftest import scratch_database

KEY = "k" * 48
XDR = "defender-xdr"


@pytest.fixture(scope="module")
def cli_database() -> Iterator[str]:
    yield from scratch_database("cn020cli")


async def _engine_session(url: str) -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(sqlalchemy_url(url), poolclass=NullPool)
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            yield session
    finally:
        await engine.dispose()


@pytest.fixture(scope="module")
def blocked_database() -> Iterator[str]:
    yield from scratch_database("cn040blk")


async def _v2_in_prod(
    url: str, baseline_dir: Path, restore: RestorePrevious = RestorePrevious.ALLOWED
) -> None:
    """The baseline, then XDR v2 (the same definition) promoted by admin2. A second
    baseline activation is idempotent."""
    now = datetime.now(UTC)
    async for session in _engine_session(url):
        async with session.begin():
            assert len(await ensure_baseline(session, now - timedelta(days=3), baseline_dir)) == 3
        async with session.begin():
            assert await ensure_baseline(session, now, baseline_dir) == []
        async with session.begin():
            v1 = await store.prod_row(session, XDR)
            assert v1 is not None
            v2 = db.ConnectorVersion(
                id=uuid.uuid4(),
                connector_id=XDR,
                version=2,
                origin=ConnectorVersionOrigin.COMMIT,
                commit_sha="a" * 40,
                content_sha256=v1.content_sha256,
                compiled=v1.compiled,
                compiled_sha256=v1.compiled_sha256,
                script_hashes=[],
                schema_version=1,
                reads_changed=False,
                actions_changed=False,
                owner_approval_required=False,
                status=ConnectorVersionStatus.VALIDATED,
                author_id="admin1",
                contributor_ids=["admin1"],
                committed_at=now - timedelta(days=2),
                synced_at=now - timedelta(days=2),
            )
            session.add(v2)
            await session.flush()
            v2.status = ConnectorVersionStatus.IN_TEST
            v2.deployed_by, v2.deployed_at = "admin1", now - timedelta(days=2)
            v2.justification = "Version 2 of the connector for the break-glass test."
            await session.flush()
            v1.status = ConnectorVersionStatus.RETIRED
            await session.flush()
            v2.status = ConnectorVersionStatus.IN_PROD
            v2.promoted_by, v2.promoted_at = "admin2", now - timedelta(days=1)
            v2.restore_previous = restore
            await session.flush()
            session.add(
                db.ConnectorActivation(
                    connector_id=XDR,
                    version_id=v2.id,
                    from_version_id=v1.id,
                    kind=ConnectorActivationKind.PROMOTE,
                    activated_by="admin2",
                    activated_at=now - timedelta(days=1),
                )
            )


def _lines(captured: str) -> list[dict[str, object]]:
    return [json.loads(line) for line in captured.splitlines() if line.strip()]


async def _state(url: str) -> tuple[dict[int, ConnectorVersionStatus], bool, bool, int]:
    async for session in _engine_session(url):
        rows = {
            r.version: r.status
            for r in await session.scalars(
                select(db.ConnectorVersion).where(db.ConnectorVersion.connector_id == XDR)
            )
        }
        pending = await break_glass_pending(session, XDR)
        stopped = await store.open_stop(session, XDR) is not None
        records = await session.scalar(
            select(func.count())
            .select_from(db.AuditRecord)
            .where(db.AuditRecord.action == "connector.break_glass")
        )
        return rows, pending, stopped, int(records or 0)
    raise AssertionError


def test_check_and_break_glass(
    cli_database: str,
    baseline_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Without the checkpoint key nothing is activated."""
    monkeypatch.setenv("VIBESOAR_CONNECTOR_CONTENT_BASELINE_DIR", str(baseline_dir))
    asyncio.run(_v2_in_prod(cli_database, baseline_dir))
    url = ["--database-url", cli_database]

    assert cli.main([*url, "check", "--no-repository"]) == 0
    checks = {str(line["check"]) for line in _lines(capsys.readouterr().out)}
    assert checks == {
        "defender-xdr:kinds-and-guardrails",
        "defender-endpoint:kinds-and-guardrails",
        "defender-endpoint:recompile",
        "defender-office:kinds-and-guardrails",
        "defender-office:recompile",
    }

    checkpoints = tmp_path / "checkpoints.jsonl"
    monkeypatch.setenv("VIBESOAR_AUDIT_SECRETS_FILE", str(tmp_path / "missing.json"))
    monkeypatch.setenv("VIBESOAR_AUDIT_CHAIN_ID", "cn020-cli-test")
    args = [*url, "activate", "--connector", XDR, "--version", "1", "--reason", "IdP outage"]
    assert cli.main([*args, "--checkpoint-file", str(checkpoints)]) == 2
    capsys.readouterr()
    assert asyncio.run(_state(cli_database))[0][2] is ConnectorVersionStatus.IN_PROD

    secrets = tmp_path / "secrets.json"
    secrets.write_text(json.dumps({"audit/checkpoint-hmac-key": KEY}))
    monkeypatch.setenv("VIBESOAR_AUDIT_SECRETS_FILE", str(secrets))
    unknown = [*url, "activate", "--connector", XDR, "--version", "9", "--reason", "x"]
    assert cli.main([*unknown, "--checkpoint-file", str(checkpoints)]) == 1
    assert _lines(capsys.readouterr().out)[0]["reason"] == "unknown_version"

    assert cli.main([*args, "--checkpoint-file", str(checkpoints)]) == 0
    [report] = _lines(capsys.readouterr().out)
    assert (report["passed"], report["version"], report["fromVersion"]) == (True, 1, 2)
    rows, pending, stopped, records = asyncio.run(_state(cli_database))
    assert rows == {1: ConnectorVersionStatus.IN_PROD, 2: ConnectorVersionStatus.RETIRED}
    assert (pending, stopped, records) == (True, False, 1)
    assert cli.main([*args, "--checkpoint-file", str(checkpoints)]) == 1
    assert _lines(capsys.readouterr().out)[0]["reason"] == "already_in_prod"

    stop = [*url, "stop", "--connector", XDR, "--reason", "suspected tampering"]
    assert cli.main([*stop, "--checkpoint-file", str(checkpoints)]) == 0
    [report] = _lines(capsys.readouterr().out)
    assert (report["kind"], report["version"]) == ("stop", 1)
    assert len(checkpoints.read_text().splitlines()) == 2
    _, _, stopped, records = asyncio.run(_state(cli_database))
    assert (stopped, records) == (True, 2)
    assert cli.main([*stop, "--checkpoint-file", str(checkpoints)]) == 1
    assert _lines(capsys.readouterr().out)[0]["reason"] == "already_stopped"
    with pytest.raises(SystemExit):
        cli.main([*url, "stop", "--connector", "Not An Id", "--reason", "x"])


def test_break_glass_never_passes_restore_previous_blocked(
    blocked_database: str,
    baseline_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CN-040 security review (CN-T5): v2 was promoted as a security fix that blocks the
    restore of v1; break-glass refuses v1 as the rollback does."""
    monkeypatch.setenv("VIBESOAR_CONNECTOR_CONTENT_BASELINE_DIR", str(baseline_dir))
    asyncio.run(_v2_in_prod(blocked_database, baseline_dir, RestorePrevious.BLOCKED))
    secrets = tmp_path / "secrets.json"
    secrets.write_text(json.dumps({"audit/checkpoint-hmac-key": KEY}))
    monkeypatch.setenv("VIBESOAR_AUDIT_SECRETS_FILE", str(secrets))
    monkeypatch.setenv("VIBESOAR_AUDIT_CHAIN_ID", "cn040-cli-test")
    checkpoints = tmp_path / "checkpoints.jsonl"
    args = ["--database-url", blocked_database, "activate", "--connector", XDR]
    args += ["--version", "1", "--reason", "IdP outage", "--checkpoint-file", str(checkpoints)]
    assert cli.main(args) == 1
    assert _lines(capsys.readouterr().out)[0]["reason"] == "restore_blocked"
    rows, pending, _, records = asyncio.run(_state(blocked_database))
    assert rows == {1: ConnectorVersionStatus.RETIRED, 2: ConnectorVersionStatus.IN_PROD}
    assert (pending, records) == (False, 0)
    assert not checkpoints.exists()
