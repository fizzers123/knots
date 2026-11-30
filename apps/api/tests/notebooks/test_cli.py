"""``vs-notebooks``: the release check on a committed scratch database, and break-glass."""

import asyncio
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.notebooks import baseline, cli
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.enums import Capability
from vibesoar_db.settings import sqlalchemy_url

from .conftest import Caller, outbox_count, outbox_since, scratch_database
from .content import INTAKE, detection_files, intake, notebook


@pytest.fixture(scope="module")
def cli_database() -> Iterator[str]:
    yield from scratch_database("nb015cli")


def _ship(root: Path, files: dict[str, bytes]) -> Path:
    shipped = root / "capabilities"
    for path, data in files.items():
        target = shipped / path.removeprefix("capabilities/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return shipped


async def _activate(url: str, shipped: Path) -> list[str]:
    engine = create_async_engine(sqlalchemy_url(url), poolclass=NullPool)
    try:
        async with AsyncSession(engine) as session, session.begin():
            done = await baseline.ensure_baseline(session, datetime.now(UTC), shipped)
    finally:
        await engine.dispose()
    return done.activated


def test_check_passes_then_fails_when_the_release_changed(
    cli_database: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    shipped = _ship(tmp_path / "release", detection_files())
    assert len(asyncio.run(_activate(cli_database, shipped))) == 3
    monkeypatch.setenv("VIBESOAR_NOTEBOOKS_BASELINE_DIR", str(shipped))
    assert cli.main(["--database-url", cli_database, "check", "--no-repository"]) == 0
    out = capsys.readouterr().out
    assert '"check": "detection/bronze-defender-xdr:recompile", "compiledSha256"' in out
    changed = _ship(
        tmp_path / "next",
        {
            **detection_files(),
            f"capabilities/detection/{file_of(INTAKE)}": notebook(
                intake(), "import knots\n\n# new\n"
            ),
        },
    )
    monkeypatch.setenv("VIBESOAR_NOTEBOOKS_BASELINE_DIR", str(changed))
    assert cli.main(["--database-url", cli_database, "check", "--no-repository"]) == 1
    assert '"reason": "hash_mismatch"' in capsys.readouterr().out


def test_break_glass_needs_a_checkpoint_file(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("VIBESOAR_AUDIT_CHECKPOINT_FILE", raising=False)
    code = cli.main(
        [
            "stop",
            "--capability",
            "detection",
            "--source",
            "defender-xdr",
            "--reason",
            "incident",
        ]
    )
    assert code == 2
    assert "checkpoint" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        cli.main(["activate", "--notebook", "not a notebook", "--version", "1", "--reason", "x"])


async def test_break_glass_stop_and_activate_refusals(
    session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    before = await outbox_count(session)
    stopped = await baseline.break_glass_stop(
        session,
        capability=Capability.DETECTION,
        source_id="defender-xdr",
        reason="the product misbehaves",
        operator="os:root",
        now=caller.now,
    )
    assert stopped.connector_id == "defender-xdr"
    [event] = await outbox_since(session, before)
    assert (event.event_type, event.payload["tool"]) == ("connector.break_glass", "vs-notebooks")
    with pytest.raises(baseline.ActivationError) as again:
        await baseline.break_glass_stop(
            session,
            capability=Capability.DETECTION,
            source_id="defender-xdr",
            reason="again",
            operator="os:root",
            now=caller.now,
        )
    assert again.value.reason == "already_stopped"
    for notebook_id, reason in (
        ("detection/silver-defender-xdr", "flow_kind"),
        ("nowhere/bronze-x", "unknown_notebook"),
        ("detection/bronze-defender-xdr", "unknown_version"),
    ):
        with pytest.raises(baseline.ActivationError) as refused:
            await baseline.break_glass(
                session,
                notebook=notebook_id,
                number=1,
                reason="break-glass",
                operator="os:root",
                now=caller.now,
            )
        assert refused.value.reason == reason, notebook_id
