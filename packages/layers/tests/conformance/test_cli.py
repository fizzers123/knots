"""``vs-layers``: ``verify`` catches a tampered row and an altered seal; ``stats`` counts;
``conformance`` signs a report that the API's check verifies; ``decommission`` refuses an
active backend and writes its evidence otherwise. Output is ids, counts and codes only."""

import asyncio
import json
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_audit import checkpoints
from vibesoar_contracts.layers import AUDIT_DECOMMISSIONED, ConformanceReportUpload
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.bronze import BronzeItem, BronzeWriter, canonical, hour_of
from vibesoar_layers.cli import main
from vibesoar_layers.conformance.adapters import BackendAdapter, find_adapter
from vibesoar_layers.conformance.key import REPORT_KEY_REF
from vibesoar_layers.conformance.report import check_upload
from vibesoar_layers.conformance.suite import MARKERS, _items
from vibesoar_layers.seals import seal_hour

from .conftest import KEY
from .fakes import FakeAdapter, Faults


async def _key() -> bytes:
    return KEY


def _lines(out: str) -> list[dict[str, object]]:
    return [json.loads(line) for line in out.splitlines() if line.startswith("{")]


async def _sealed_hour(url: str, source: str) -> tuple[datetime, list[uuid.UUID]]:
    """Two rows in an hour that ended, sealed; as ``app_rw`` in system scope."""
    at = hour_of(datetime.now(UTC)) - timedelta(hours=3) + timedelta(minutes=5)
    items: list[BronzeItem] = _items(source, at, 2)
    engine = async_engine(url)
    try:
        async with engine.connect() as connection, connection.begin():
            await connection.execute(text("SET LOCAL ROLE app_rw"))
            async with AsyncSession(bind=connection) as session:
                await apply_system_scope(session)
                await BronzeWriter().write(session, items)
                await seal_hour(session, source, hour_of(at))
                await session.flush()
    finally:
        await engine.dispose()
    return hour_of(at), [i.id for i in items]


async def _owner(url: str, statement: str, params: dict[str, object]) -> list[tuple[object, ...]]:
    engine = async_engine(url)
    try:
        async with engine.connect() as connection, connection.begin():
            await connection.execute(text("SET LOCAL session_replication_role = replica"))
            result = await connection.execute(text(statement), params)
            return [tuple(r) for r in result] if result.returns_rows else []
    finally:
        await engine.dispose()


def _verify(url: str, source: str, hour: datetime) -> int:
    return main(
        [
            "--database-url",
            url,
            "verify",
            "--from",
            (hour - timedelta(hours=1)).isoformat(),
            "--to",
            (hour + timedelta(hours=1)).isoformat(),
            "--source",
            source,
        ]
    )


def test_verify_passes_and_then_detects_a_tampered_row(
    database_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    source = f"cli-{secrets.token_hex(4)}"
    hour, ids = asyncio.run(_sealed_hour(database_url, source))
    assert _verify(database_url, source, hour) == 0
    summary = _lines(capsys.readouterr().out)[-1]
    assert (summary["passed"], summary["intact"], summary["failed"]) == (True, 1, 0)

    forged = canonical({"title": "something else"}).decode()
    asyncio.run(
        _owner(
            database_url,
            "UPDATE bronze_events SET payload = :p, payload_bytes = :n WHERE id = :i",
            {"p": forged, "n": len(forged.encode()), "i": ids[0]},
        )
    )
    assert _verify(database_url, source, hour) == 1
    out = capsys.readouterr().out
    lines = _lines(out)
    assert lines[0] == {
        "sourceId": source,
        "hour": hour.isoformat(),
        "status": "failed",
        "check": "payload_hash",
    }
    assert lines[-1]["failed"] == 1
    assert not [m for m in MARKERS if m in out]
    events = asyncio.run(
        _owner(
            database_url,
            "SELECT count(*) FROM outbox WHERE event_type = 'bronze.integrity_failed' "
            "AND aggregate_id LIKE :p",
            {"p": f"{source}:%"},
        )
    )
    assert events == [(1,)]


def test_verify_detects_an_altered_seal(
    database_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    source = f"cli-{secrets.token_hex(4)}"
    hour, _ids = asyncio.run(_sealed_hour(database_url, source))
    asyncio.run(
        _owner(
            database_url,
            "UPDATE bronze_seals SET root_sha256 = :r WHERE source_id = :s",
            {"r": "0" * 64, "s": source},
        )
    )
    assert _verify(database_url, source, hour) == 1
    assert _lines(capsys.readouterr().out)[0]["check"] == "seal_root"


def test_stats_counts_per_source_and_day(
    database_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    source = f"cli-{secrets.token_hex(4)}"
    asyncio.run(_sealed_hour(database_url, source))
    assert main(["--database-url", database_url, "stats"]) == 0
    out = capsys.readouterr().out
    mine = [line for line in _lines(out) if line.get("sourceId") == source]
    assert len(mine) == 1
    assert (mine[0]["items"], mine[0]["emitted"]) == (2, 2)
    assert not [m for m in MARKERS if m in out]


def test_conformance_writes_a_report_the_api_check_verifies(
    database_url: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "report.json"
    code = main(
        [
            "--database-url",
            database_url,
            "conformance",
            "--backend",
            "builtin",
            "--output",
            str(report),
        ],
        key_loader=_key,
    )
    out = capsys.readouterr().out
    assert code == 0, out
    upload = ConformanceReportUpload.model_validate_json(report.read_text())
    assert check_upload("builtin", upload, KEY).verified
    assert all(c.passed for c in upload.cases)
    assert report.stat().st_mode & 0o777 == 0o600
    summary = _lines(out)[-1]
    assert (summary["passed"], summary["signed"]) == (True, True)
    assert not [m for m in MARKERS if m in out + report.read_text()]


def test_conformance_signs_with_the_report_key_never_the_checkpoint_key(
    database_url: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """LY-040: the default key is ``VIBESOAR_LAYERS_REPORT_KEY_REF``; the audit checkpoint
    key (ADR 0006) is never loaded, and without the report key nothing is signed."""
    secrets_file = tmp_path / "dev-secrets.json"
    checkpoint = b"audit-checkpoint-test-key-0123456789abcdef"
    secrets_file.write_text(
        json.dumps({REPORT_KEY_REF: KEY.decode(), "audit/checkpoint-hmac-key": checkpoint.decode()})
    )
    monkeypatch.setenv("VIBESOAR_DEV_SECRETS_FILE", str(secrets_file))
    monkeypatch.setenv("VIBESOAR_AUDIT_SECRETS_FILE", str(secrets_file))
    monkeypatch.delenv("VIBESOAR_LAYERS_REPORT_KEY_REF", raising=False)

    async def never(*_: object) -> bytes:
        raise AssertionError("vs-layers never loads the audit checkpoint key")

    monkeypatch.setattr(checkpoints, "load_key", never)
    report = tmp_path / "report.json"
    args = ["--database-url", database_url, "conformance", "--backend", "builtin"]
    assert main([*args, "--output", str(report)]) == 0, capsys.readouterr().out
    upload = ConformanceReportUpload.model_validate_json(report.read_text())
    assert check_upload("builtin", upload, KEY).verified
    assert not check_upload("builtin", upload, checkpoint).signature_ok

    secrets_file.write_text(json.dumps({"audit/checkpoint-hmac-key": checkpoint.decode()}))
    assert main([*args, "--output", str(tmp_path / "unsigned.json")]) == 2
    assert "report key not usable" in capsys.readouterr().err
    assert not (tmp_path / "unsigned.json").exists()


def test_conformance_of_a_failing_backend_exits_1_with_a_signed_failing_report(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, database_url: str
) -> None:
    adapter = FakeAdapter(Faults(keeps_purged=True))
    report = tmp_path / "report.json"

    def adapters(backend_id: str) -> BackendAdapter | None:
        return adapter if backend_id == "fakelake" else None

    code = main(
        [
            "--database-url",
            database_url,
            "conformance",
            "--backend",
            "fakelake",
            "--output",
            str(report),
        ],
        key_loader=_key,
        adapters=adapters,
    )
    assert code == 1
    upload = ConformanceReportUpload.model_validate_json(report.read_text())
    assert [c.case.value for c in upload.cases if not c.passed] == ["purge_effective"]
    assert check_upload("fakelake", upload, KEY).verified
    assert _lines(capsys.readouterr().out)[-1]["failed"] == ["purge_effective"]


def test_conformance_of_some_cases_writes_no_report(
    database_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    async def no_key() -> bytes:
        raise AssertionError("a partial run is never signed")

    code = main(
        [
            "--database-url",
            database_url,
            "conformance",
            "--backend",
            "builtin",
            "--case",
            "purge_effective",
        ],
        key_loader=no_key,
    )
    assert code == 0
    lines = _lines(capsys.readouterr().out)
    assert [line.get("case") for line in lines[:-1]] == ["purge_effective"]
    assert lines[-1]["signed"] is False


def test_an_unknown_backend_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    """The optional package is not installed here."""
    assert find_adapter("databricks") is None
    assert main(["conformance", "--backend", "databricks"], key_loader=_key) == 2
    assert "not installed" in capsys.readouterr().err


def test_decommission_refuses_builtin_and_an_active_backend_then_writes_evidence(
    database_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    adapter = FakeAdapter()
    shipped = asyncio.run(
        adapter.harness_.record(_items("fake-decommission", datetime.now(UTC), 3))
    )
    asyncio.run(adapter.harness_.backend.ship(shipped))

    def adapters(backend_id: str) -> BackendAdapter | None:
        return adapter if backend_id == "fakelake" else None

    assert main(["--database-url", database_url, "decommission", "--backend", "builtin"]) == 2
    capsys.readouterr()

    activation = uuid.uuid4()
    asyncio.run(
        _owner(
            database_url,
            "INSERT INTO layer_backends (id, backend_id, kind, adapter_version, instance_id, "
            "configuration_sha256, conformance_report_id, actor_id, requested_by, "
            "owner_approved_by, owner_approval_id, justification, reason) VALUES "
            "(:id, 'fakelake', 'activate', '1.0.0', 'lakehouse-test', :sha, :report, "
            "'admin2', 'admin1', 'sbrunner', :approval, :why, 'test')",
            {
                "id": activation,
                "sha": "a" * 64,
                "report": uuid.uuid4(),
                "approval": uuid.uuid4(),
                "why": "Outsourcing assessment OA-2026-17 approved in change management",
            },
        )
    )
    assert (
        main(
            ["--database-url", database_url, "decommission", "--backend", "fakelake"],
            adapters=adapters,
        )
        == 1
    )
    assert _lines(capsys.readouterr().out)[-1]["reason"] == "still_active"

    asyncio.run(
        _owner(
            database_url,
            "INSERT INTO layer_backends (backend_id, kind, actor_id, reason) VALUES "
            "('fakelake', 'deactivate', 'admin1', 'end of contract')",
            {},
        )
    )
    assert (
        main(
            ["--database-url", database_url, "decommission", "--backend", "fakelake"],
            adapters=adapters,
        )
        == 0
    )
    evidence = _lines(capsys.readouterr().out)[-1]
    assert (evidence["passed"], evidence["remaining"], evidence["purged"]) == (True, 0, 0)
    assert evidence["statements"] == list(adapter.purge_statements())
    events = asyncio.run(
        _owner(
            database_url,
            "SELECT payload FROM outbox WHERE event_type = :t AND aggregate_id = 'fakelake'",
            {"t": AUDIT_DECOMMISSIONED},
        )
    )
    assert len(events) == 1
