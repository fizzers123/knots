"""``vs-config``: check, verify and break-glass on a committed scratch database."""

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

from vibesoar_api.config import cli
from vibesoar_api.config.activation import break_glass_pending, ensure_baseline
from vibesoar_contracts.config import (
    ConfigActivationKind,
    ConfigDomainId,
    ConfigVersionOrigin,
    ConfigVersionStatus,
    RestorePrevious,
)
from vibesoar_db import models as db
from vibesoar_db.settings import sqlalchemy_url

from .conftest import scratch_database

KEY = "k" * 48


@pytest.fixture(scope="module")
def cli_database() -> Iterator[str]:
    yield from scratch_database("cf020cli")


async def _engine_session(url: str) -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(sqlalchemy_url(url), poolclass=NullPool)
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            yield session
    finally:
        await engine.dispose()


async def _v2_in_prod(url: str) -> None:
    """The baseline, then v2 (the same rules) promoted by admin2: v1 is retired. Real
    times: break-glass stamps the activation with the clock of the host."""
    now = datetime.now(UTC)
    async for session in _engine_session(url):
        async with session.begin():
            await ensure_baseline(session, now - timedelta(days=3))
        async with session.begin():
            v1 = await session.scalar(select(db.ConfigVersion).where(db.ConfigVersion.version == 1))
            assert v1 is not None
            v2 = db.ConfigVersion(
                id=uuid.uuid4(),
                domain=ConfigDomainId.RBAC,
                version=2,
                origin=ConfigVersionOrigin.COMMIT,
                commit_sha="a" * 40,
                content_sha256=v1.content_sha256,
                compiled=v1.compiled,
                compiled_sha256=v1.compiled_sha256,
                schema_version=1,
                status=ConfigVersionStatus.VALIDATED,
                author_id="admin1",
                contributor_ids=["admin1"],
                committed_at=now - timedelta(days=2),
                synced_at=now - timedelta(days=2),
                emergency=False,
            )
            session.add(v2)
            await session.flush()
            v2.status = ConfigVersionStatus.IN_TEST
            v2.deployed_by, v2.deployed_at = "admin1", now - timedelta(days=2)
            v2.justification = "Version 2 of the access rules for the break-glass test."
            await session.flush()
            v1.status = ConfigVersionStatus.RETIRED
            await session.flush()
            v2.status = ConfigVersionStatus.IN_PROD
            v2.promoted_by, v2.promoted_at = "admin2", now - timedelta(days=1)
            v2.restore_previous = RestorePrevious.ALLOWED
            await session.flush()
            session.add(
                db.ConfigActivation(
                    domain=ConfigDomainId.RBAC,
                    version_id=v2.id,
                    from_version_id=v1.id,
                    kind=ConfigActivationKind.PROMOTE,
                    activated_by="admin2",
                    activated_at=now - timedelta(days=1),
                )
            )


def _lines(captured: str) -> list[dict[str, object]]:
    return [json.loads(line) for line in captured.splitlines() if line.strip()]


async def _prod_version(url: str) -> int | None:
    async for session in _engine_session(url):
        return await session.scalar(
            select(db.ConfigVersion.version).where(
                db.ConfigVersion.status == ConfigVersionStatus.IN_PROD,
                db.ConfigVersion.domain == ConfigDomainId.RBAC,
            )
        )
    return None


async def _after_break_glass(url: str) -> tuple[dict[int, ConfigVersionStatus], bool, int]:
    async for session in _engine_session(url):
        rows = {
            r.version: r.status
            for r in await session.scalars(
                select(db.ConfigVersion).where(db.ConfigVersion.domain == ConfigDomainId.RBAC)
            )
        }
        pending = await break_glass_pending(session, ConfigDomainId.RBAC)
        records = await session.scalar(
            select(func.count())
            .select_from(db.AuditRecord)
            .where(db.AuditRecord.action == "config.break_glass")
        )
        return rows, pending, int(records or 0)
    raise AssertionError


def test_check_verify_and_break_glass(
    cli_database: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """``check`` reads every domain's guardrails: next to RBAC's, the compliance baseline
    (FT-050), version 1 of the suppression guardrails (FT-030), of the playbook values
    (FT-031), of the breach method (AN-012), of the insider case guardrails (AN-021) and
    the guardrail suite of the bank's lint rules (AN-074). The set-up's own log lines (the
    SLA baseline held) are read away first. Without the checkpoint key nothing is
    activated, and re-activating the version PROD runs is refused."""
    asyncio.run(_v2_in_prod(cli_database))
    capsys.readouterr()
    url = ["--database-url", cli_database]

    assert cli.main([*url, "check", "--no-repository"]) == 0
    assert {str(line["check"]) for line in _lines(capsys.readouterr().out)} == {
        "rbac:guardrails",
        "compliance:guardrails",
        "detection:guardrails",
        "response:guardrails",
        "privacy:guardrails",
        "insider:guardrails",
        "lint:guardrails",
    }
    assert cli.main([*url, "verify"]) == 0
    assert all(line["passed"] for line in _lines(capsys.readouterr().out))

    checkpoints = tmp_path / "checkpoints.jsonl"
    monkeypatch.setenv("VIBESOAR_AUDIT_SECRETS_FILE", str(tmp_path / "missing.json"))
    monkeypatch.setenv("VIBESOAR_AUDIT_CHAIN_ID", "cf020-cli-test")
    args = [*url, "activate", "--domain", "rbac", "--version", "1", "--reason", "IdP outage"]
    assert cli.main([*args, "--checkpoint-file", str(checkpoints)]) == 2
    capsys.readouterr()
    assert asyncio.run(_prod_version(cli_database)) == 2

    secrets = tmp_path / "secrets.json"
    secrets.write_text(json.dumps({"audit/checkpoint-hmac-key": KEY}))
    monkeypatch.setenv("VIBESOAR_AUDIT_SECRETS_FILE", str(secrets))
    unknown = [*url, "activate", "--version", "9", "--reason", "x"]
    assert cli.main([*unknown, "--checkpoint-file", str(checkpoints)]) == 1
    assert _lines(capsys.readouterr().out)[0]["reason"] == "unknown_version"

    assert cli.main([*args, "--checkpoint-file", str(checkpoints)]) == 0
    [report] = _lines(capsys.readouterr().out)
    assert (report["passed"], report["version"], report["fromVersion"]) == (True, 1, 2)
    [line] = checkpoints.read_text().splitlines()
    assert json.loads(line)["seq"] == report["checkpointSeq"]

    rows, pending, records = asyncio.run(_after_break_glass(cli_database))
    assert rows == {1: ConfigVersionStatus.IN_PROD, 2: ConfigVersionStatus.RETIRED}
    assert pending
    assert records == 1
    assert cli.main([*url, "verify"]) == 0
    capsys.readouterr()

    assert cli.main([*args, "--checkpoint-file", str(checkpoints)]) == 1
    assert _lines(capsys.readouterr().out)[0]["reason"] == "already_in_prod"
