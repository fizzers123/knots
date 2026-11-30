"""``vs-audit`` end to end against a database of its own (records are committed)."""

import dataclasses
import json
import os
import subprocess
import sys
from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Protocol

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from vibesoar_audit.chain import ChainedRecord, ChainFields, Outcome, genesis_hash
from vibesoar_audit.cli import main
from vibesoar_audit.writer import iter_records
from vibesoar_db.engine import sync_engine
from vibesoar_db.models import AuditRecord, OutboxEvent

CHAIN = "cli-test"
KEY = "cli-test-checkpoint-key-0123456789abcdef"


class MakeEvent(Protocol):
    def __call__(
        self,
        *,
        event_type: str = ...,
        aggregate_type: str = ...,
        aggregate_id: str = ...,
        actor_id: str | None = ...,
        payload: dict[str, object] | None = ...,
    ) -> OutboxEvent: ...


type Tamper = Callable[[Session, str], None]


@pytest.fixture(autouse=True)
def audit_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A chain id, a dev secrets file with the checkpoint key, no checkpoint file yet."""
    secrets_file = tmp_path / "dev-secrets.json"
    secrets_file.write_text(json.dumps({"audit/checkpoint-hmac-key": KEY}))
    monkeypatch.setenv("VIBESOAR_AUDIT_CHAIN_ID", CHAIN)
    monkeypatch.setenv("VIBESOAR_AUDIT_SECRETS_FILE", str(secrets_file))
    monkeypatch.delenv("VIBESOAR_AUDIT_CHECKPOINT_FILE", raising=False)
    return tmp_path


@pytest.fixture
def db(fresh_database_url: str) -> Iterator[Engine]:
    engine = sync_engine(fresh_database_url)
    yield engine
    engine.dispose()


@pytest.fixture
def chained(db: Engine, fresh_database_url: str, make_event: MakeEvent) -> str:
    """Five chained records; returns the database URL."""
    seed(db, make_event, 5)
    assert run(fresh_database_url, "append") == 0
    return fresh_database_url


def run(url: str, *args: str) -> int:
    try:
        main(["--database-url", url, *args])
    except SystemExit as exit_:
        return int(exit_.code or 0)
    return 0


def seed(engine: Engine, make_event: MakeEvent, count: int) -> None:
    with Session(engine) as s, s.begin():
        s.add_all(make_event(aggregate_id=f"SEC-INC-{48213 + i}") for i in range(count))


def actions(engine: Engine) -> list[str]:
    with Session(engine) as s:
        return list(s.scalars(select(AuditRecord.action).order_by(AuditRecord.seq)))


def test_append_then_verify(db: Engine, chained: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(chained, "verify") == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("OK: 5 records, head seq 5")
    assert "no checkpoints or anchors" in captured.err


def test_genesis_is_bound_to_the_configured_chain(db: Engine, chained: str) -> None:
    with Session(db) as s:
        first = s.scalars(select(AuditRecord).where(AuditRecord.seq == 1)).one()
    assert first.prev_hash == genesis_hash(CHAIN)


def test_verify_under_another_chain_id_fails(
    chained: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("VIBESOAR_AUDIT_CHAIN_ID", "other-bank")
    capsys.readouterr()
    assert run(chained, "verify") == 1
    assert "seq 1: prev_hash_mismatch" in capsys.readouterr().out


def test_tampering_with_one_row_is_detected_by_verify(
    db: Engine, chained: str, tamper: Tamper, capsys: pytest.CaptureFixture[str]
) -> None:
    """Acceptance criterion: one modified row, verify reports the first broken link."""
    with Session(db) as s, s.begin():
        tamper(s, "UPDATE audit_log SET resource = 'ticket:SEC-INC-1' WHERE seq = 3")
    capsys.readouterr()

    assert run(chained, "verify") == 1

    out = capsys.readouterr().out
    assert out.startswith("BROKEN: first broken link at seq 3: hash_mismatch")
    assert "2 records intact up to seq 2" in out


def test_malformed_row_is_reported_not_raised(
    db: Engine, chained: str, tamper: Tamper, capsys: pytest.CaptureFixture[str]
) -> None:
    with Session(db) as s, s.begin():
        tamper(s, "UPDATE audit_log SET details = '\"text\"'::jsonb WHERE seq = 4")
    capsys.readouterr()

    assert run(chained, "verify") == 1

    captured = capsys.readouterr()
    assert captured.out.startswith("BROKEN: first broken link at seq 4: malformed")
    assert "Traceback" not in captured.err


@pytest.fixture
def checkpointed(chained: str, audit_env: Path, capsys: pytest.CaptureFixture[str]) -> Path:
    """One signed checkpoint over the five records plus the checkpoint run's own record
    (checkpoints: security review HIGH 1)."""
    path = audit_env / "checkpoints.jsonl"
    assert run(chained, "checkpoint", "--file", str(path)) == 0
    assert capsys.readouterr().out.startswith("checkpoint seq 6 ")
    return path


def test_checkpoint_matches_an_intact_chain(
    chained: str, checkpointed: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert checkpointed.stat().st_mode & 0o777 == 0o600
    assert run(chained, "verify", "--checkpoints", str(checkpointed)) == 0
    assert "1 checkpoints and anchors match" in capsys.readouterr().out


def test_configured_checkpoint_file_is_used_by_default(
    chained: str,
    checkpointed: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("VIBESOAR_AUDIT_CHECKPOINT_FILE", str(checkpointed))
    assert run(chained, "verify") == 0
    assert "1 checkpoints" in capsys.readouterr().out


def test_truncated_tail_is_detected(
    db: Engine,
    chained: str,
    checkpointed: Path,
    tamper: Tamper,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with Session(db) as s, s.begin():
        tamper(s, "DELETE FROM audit_log WHERE seq >= 4")

    assert run(chained, "verify", "--checkpoints", str(checkpointed)) == 1
    assert "head seq 3 is behind seq 6; records were removed" in capsys.readouterr().out


def test_emptied_log_is_detected(
    db: Engine,
    chained: str,
    checkpointed: Path,
    tamper: Tamper,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with Session(db) as s, s.begin():
        tamper(s, "DELETE FROM audit_log")

    assert run(chained, "verify", "--checkpoints", str(checkpointed)) == 1
    assert "head seq 0 is behind seq 6" in capsys.readouterr().out


def test_full_rewrite_with_recomputed_hashes_is_detected(
    db: Engine,
    chained: str,
    checkpointed: Path,
    tamper: Tamper,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An owner rewrites every record and recomputes the whole chain from genesis."""
    with Session(db) as s, s.begin():
        records = list(iter_records(s))
        prev = genesis_hash(CHAIN)
        for record in records:
            forged = dataclasses.replace(record.fields, actor_id="mallory", prev_hash=prev)
            new_hash = forged.compute_hash()
            tamper(
                s,
                f"UPDATE audit_log SET actor_id = 'mallory', prev_hash = '{prev}', "  # noqa: S608 values from the test's own chain
                f"hash = '{new_hash}' WHERE seq = {record.fields.seq}",
            )
            prev = new_hash
    capsys.readouterr()

    assert run(chained, "verify") == 0, "without a checkpoint the forgery is consistent"
    assert run(chained, "verify", "--checkpoints", str(checkpointed)) == 1
    assert "record seq 6 differs from the trusted hash" in capsys.readouterr().out


def test_forged_checkpoint_fails_verify(
    chained: str, checkpointed: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    line = json.loads(checkpointed.read_text())
    line["seq"] = 2
    checkpointed.write_text(json.dumps(line) + "\n")

    assert run(chained, "verify", "--checkpoints", str(checkpointed)) == 1
    assert "checkpoint line 1: signature invalid" in capsys.readouterr().out


def test_checkpoints_signed_with_another_key_fail_verify(
    chained: str, checkpointed: Path, audit_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (audit_env / "dev-secrets.json").write_text(
        json.dumps({"audit/checkpoint-hmac-key": "another-key-" + "x" * 32})
    )
    assert run(chained, "verify", "--checkpoints", str(checkpointed)) == 1
    assert "signature invalid" in capsys.readouterr().out


def test_anchor_detects_truncation(
    db: Engine, chained: str, tamper: Tamper, capsys: pytest.CaptureFixture[str]
) -> None:
    with Session(db) as s:
        head = s.scalars(select(AuditRecord).where(AuditRecord.seq == 5)).one()
    with Session(db) as s, s.begin():
        tamper(s, "DELETE FROM audit_log WHERE seq = 5")

    assert run(chained, "verify", "--anchor", f"5:{head.hash}") == 1
    assert "head seq 4 is behind seq 5" in capsys.readouterr().out


def test_invalid_anchor_is_a_usage_error(chained: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(chained, "verify", "--anchor", "5:nothex") == 2
    assert "anchor" in capsys.readouterr().err


def test_missing_configured_checkpoint_file_fails(
    chained: str, audit_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VIBESOAR_AUDIT_CHECKPOINT_FILE", str(audit_env / "gone.jsonl"))
    assert run(chained, "verify") == 2


def test_checkpoint_needs_a_file(chained: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(chained, "checkpoint") == 2
    assert "no checkpoint file" in capsys.readouterr().err


def test_checkpoint_needs_the_key(
    chained: str, audit_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (audit_env / "dev-secrets.json").write_text("{}")
    assert run(chained, "checkpoint", "--file", str(audit_env / "cp.jsonl")) == 2
    err = capsys.readouterr().err
    assert "not found in the secrets provider" in err


def test_short_key_is_refused(
    chained: str, audit_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (audit_env / "dev-secrets.json").write_text(json.dumps({"audit/checkpoint-hmac-key": "x"}))
    assert run(chained, "checkpoint", "--file", str(audit_env / "cp.jsonl")) == 2
    assert "at least 32 bytes" in capsys.readouterr().err


def test_connection_error_is_exit_2(capsys: pytest.CaptureFixture[str]) -> None:
    """Errors (security review M5)."""
    code = run("postgresql://nobody@127.0.0.1:1/none", "verify")
    captured = capsys.readouterr()
    assert code == 2
    assert captured.err.startswith("vs-audit: database error:")
    assert "Traceback" not in captured.err


def test_tool_runs_are_audited(db: Engine, chained: str, audit_env: Path) -> None:
    run(chained, "verify")
    run(chained, "export", "--target", str(audit_env / "out.jsonl"), "--no-checkpoint")
    run(chained, "checkpoint", "--file", str(audit_env / "cp.jsonl"))
    assert actions(db)[-3:] == [
        "audit_log.verified",
        "audit_log.exported",
        "audit_log.checkpointed",
    ]
    with Session(db) as s:
        actor = s.scalar(select(AuditRecord.actor_id).order_by(AuditRecord.seq.desc()))
    assert actor is not None
    assert actor.startswith("os:")


def test_console_script_verify(db: Engine, chained: str, tamper: Tamper) -> None:
    """``uv run vs-audit verify`` as an operator runs it, exit code included."""
    script = Path(sys.executable).parent / "vs-audit"
    env = {**os.environ, "VIBESOAR_DATABASE_URL": chained}

    ok = subprocess.run([script, "verify"], env=env, capture_output=True, text=True)  # noqa: S603 the venv's own script
    assert ok.returncode == 0, ok.stderr

    with Session(db) as s, s.begin():
        tamper(s, "UPDATE audit_log SET actor_id = 'mallory' WHERE seq = 1")
    broken = subprocess.run([script, "verify"], env=env, capture_output=True, text=True)  # noqa: S603 the venv's own script
    assert broken.returncode == 1
    assert "seq 1: hash_mismatch" in broken.stdout


def test_export_jsonl_can_be_reverified_and_ends_with_a_checkpoint(
    chained: str, audit_env: Path
) -> None:
    target = audit_env / "audit.jsonl"

    assert run(chained, "export", "--target", str(target), "--from-seq", "2", "--to-seq", "4") == 0

    assert target.stat().st_mode & 0o777 == 0o600
    *lines, checkpoint = [json.loads(line) for line in target.read_text().splitlines()]
    assert [line["seq"] for line in lines] == [2, 3, 4]
    for line in lines:
        fields = ChainFields(
            seq=line["seq"],
            at=datetime.fromisoformat(line["at"]),
            actor_id=line["actorId"],
            action=line["action"],
            resource=line["resource"],
            outcome=Outcome(line["outcome"]),
            source_ip=line["sourceIp"],
            details=line["details"],
            prev_hash=line["prevHash"],
        )
        assert ChainedRecord(fields, line["hash"]).fields.compute_hash() == line["hash"]
    assert lines[1]["prevHash"] == lines[0]["hash"]
    assert checkpoint["kind"] == "checkpoint"
    assert (checkpoint["chainId"], checkpoint["seq"]) == (CHAIN, 4)
    assert checkpoint["hash"] == lines[-1]["hash"]


def test_export_syslog_to_file(chained: str, audit_env: Path) -> None:
    target = audit_env / "audit.log"

    code = run(chained, "export", "--format", "syslog", "--target", str(target), "--hostname", "h")

    assert code == 0
    lines = target.read_text().splitlines()
    five_records_the_exports_own_and_one_checkpoint = 7
    assert len(lines) == five_records_the_exports_own_and_one_checkpoint
    assert all(line.startswith("<110>1 ") for line in lines[:-1])
    assert " audit.checkpoint [vibesoar@32473 chainId=" in lines[-1]


def test_export_without_key_fails_unless_no_checkpoint(
    chained: str, audit_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (audit_env / "dev-secrets.json").write_text("{}")
    target = audit_env / "audit.jsonl"
    assert run(chained, "export", "--target", str(target)) == 2
    assert not target.exists()
    assert run(chained, "export", "--target", str(target), "--no-checkpoint") == 0


def test_export_to_an_invalid_target_fails(
    chained: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(chained, "export", "--target", "ftp://siem.example:21") == 2
    assert "unsupported export target" in capsys.readouterr().err


def test_plaintext_export_to_a_remote_host_is_refused(
    db: Engine, chained: str, capsys: pytest.CaptureFixture[str]
) -> None:
    before = actions(db)
    assert run(chained, "export", "--target", "tcp://siem.example:514") == 2
    assert "plaintext tcp to siem.example refused" in capsys.readouterr().err
    assert actions(db) == before


def test_unknown_format_is_a_usage_error(chained: str) -> None:
    assert run(chained, "export", "--format", "csv") == 2


def test_unreadable_export_file_is_exit_2(chained: str, audit_env: Path) -> None:
    assert run(chained, "export", "--target", str(audit_env / "missing" / "x.jsonl")) == 2
