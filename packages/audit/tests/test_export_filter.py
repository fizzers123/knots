"""The filtered export and its check (AN-068): a reviewer finds every sensitive read.

The records use the generic ``_read`` convention (``signal.read``, ``insider.file_read``,
``ticket.breach_assessment_read``) as plain action names, so nothing here depends on the
module that writes them.
"""

import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Protocol

import pytest
from pydantic import JsonValue
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from vibesoar_audit import checkpoints
from vibesoar_audit.chain import ChainedRecord, ChainFields, Outcome, canonical_json
from vibesoar_audit.cli import main
from vibesoar_audit.filters import ExportFilter, FilterError, is_read_action
from vibesoar_audit.manifest import Digest, check_file, sign_manifest
from vibesoar_audit.writer import iter_records
from vibesoar_contracts.audit import AuditActionKind
from vibesoar_db.engine import sync_engine
from vibesoar_db.models import AuditRecord, OutboxEvent

CHAIN = "filter-test"
KEY = "filter-test-checkpoint-key-0123456789abcdef"

READS = [
    ("signal.read", "signal", "SIG-1"),
    ("insider.file_read", "insider_case", "SEC-ITP-1001"),
    ("ticket.breach_assessment_read", "ticket", "SEC-PDB-1001"),
    ("ticket.read", "ticket", "SEC-INC-48213"),
]
WRITES = [
    ("ticket.transitioned", "ticket", "SEC-INC-48213"),
    ("insider.file_hash_mismatch", "insider_case", "SEC-ITP-1001"),
    ("ticket.reread", "ticket", "SEC-INC-48214"),
    ("comment.created", "ticket", "SEC-INC-48213"),
]


type Tamper = Callable[[Session, str], None]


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


@pytest.fixture(autouse=True)
def audit_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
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


def run(url: str | None, *args: str) -> int:
    argv = [*(["--database-url", url] if url else []), *args]
    try:
        main(argv)
    except SystemExit as exit_:
        return int(exit_.code or 0)
    return 0


def emit(
    url: str, engine: Engine, make_event: MakeEvent, kinds: list[tuple[str, str, str]]
) -> None:
    """Commit the events and chain them in one batch (one ``at`` for the batch)."""
    with Session(engine) as s, s.begin():
        s.add_all(
            make_event(event_type=action, aggregate_type=kind, aggregate_id=key, payload={})
            for action, kind, key in kinds
        )
    assert run(url, "append") == 0


@pytest.fixture
def mixed(db: Engine, fresh_database_url: str, make_event: MakeEvent) -> str:
    """Two batches of reads and writes; returns the database URL."""
    emit(fresh_database_url, db, make_event, [*READS[:2], *WRITES[:2]])
    emit(fresh_database_url, db, make_event, [*READS[2:], *WRITES[2:]])
    return fresh_database_url


def all_records(engine: Engine) -> list[ChainedRecord]:
    with Session(engine) as s:
        return list(iter_records(s))


def lines_of(path: Path) -> list[dict[str, JsonValue]]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def record_lines(path: Path) -> list[dict[str, JsonValue]]:
    return [line for line in lines_of(path) if "kind" not in line]


def write_lines(path: Path, lines: list[dict[str, JsonValue]]) -> None:
    path.write_text("".join(canonical_json(line) + "\n" for line in lines))


def last_record(engine: Engine) -> AuditRecord:
    with Session(engine) as s:
        row = s.scalars(select(AuditRecord).order_by(AuditRecord.seq.desc()).limit(1)).one()
        s.expunge(row)
        return row


@pytest.mark.parametrize(
    "action",
    [
        "ticket.read",
        "signal.read",
        "insider.file_read",
        "ticket.breach_assessment_read",
        "audit_log.searched",
        "audit_log.exported",
        "audit_log.verified",
        "audit_log.export_verified",
        "breach_register.exported",
    ],
)
def test_the_read_kind_holds_every_sensitive_read(action: str) -> None:
    assert is_read_action(action)


@pytest.mark.parametrize(
    "action",
    [
        "ticket.transitioned",
        "ticket.reread",
        "ticket.thread",
        "insider.file_hash_mismatch",
        "audit_log.checkpointed",
        "read",
    ],
)
def test_the_read_kind_leaves_out_everything_else(action: str) -> None:
    assert is_read_action(action) == (action == "read")


def test_a_filter_refuses_an_empty_or_inverted_period_and_naive_times() -> None:
    now = datetime.now(UTC)
    with pytest.raises(FilterError):
        ExportFilter(since=now, until=now)
    with pytest.raises(FilterError):
        ExportFilter(since=now.replace(tzinfo=None))
    with pytest.raises(FilterError):
        ExportFilter(action="")


def test_a_filter_survives_its_json_unchanged() -> None:
    filter_ = ExportFilter(
        kind=AuditActionKind.READ,
        resource_prefix="insider_case:",
        since=datetime(2026, 11, 1, tzinfo=UTC),
        until=datetime(2026, 12, 1, tzinfo=UTC),
    )
    assert ExportFilter.from_json(filter_.to_json()) == filter_
    with pytest.raises(FilterError):
        ExportFilter.from_json({"kind": "write"})


def test_sql_and_python_agree_on_every_filter(db: Engine, mixed: str) -> None:
    records = all_records(db)
    second_batch = records[-1].fields.at
    filters = [
        ExportFilter(kind=AuditActionKind.READ),
        ExportFilter(action="insider.file_read"),
        ExportFilter(resource="ticket:SEC-INC-48213"),
        ExportFilter(resource_prefix="insider_case:"),
        ExportFilter(since=second_batch),
        ExportFilter(until=second_batch),
        ExportFilter(kind=AuditActionKind.READ, resource_prefix="ticket:", since=second_batch),
    ]
    with Session(db) as s:
        for filter_ in filters:
            from_sql = [r.fields.seq for r in iter_records(s, filter_=filter_)]
            in_python = [r.fields.seq for r in records if filter_.matches(r.fields)]
            assert from_sql == in_python, filter_
            assert from_sql, filter_


def test_a_read_export_holds_exactly_the_reads_and_verifies(
    db: Engine, mixed: str, audit_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = audit_env / "reads.jsonl"

    assert run(mixed, "export", "--target", str(target), "--kind", "read") == 0

    exported = record_lines(target)
    everything = all_records(db)
    expected = [r.fields.seq for r in everything if is_read_action(r.fields.action)]
    assert [line["seq"] for line in exported] == expected
    actions = {str(line["action"]) for line in exported}
    assert actions == {a for a, _, _ in READS} | {"audit_log.exported"}
    assert all(
        line["hash"] == next(r.hash for r in everything if r.fields.seq == line["seq"])
        for line in exported
    )
    *_, checkpoint, manifest = lines_of(target)
    assert checkpoint["kind"] == "checkpoint"
    assert manifest["kind"] == "export_manifest"
    assert manifest["filter"] == {"kind": "read"}
    assert manifest["count"] == len(expected)
    assert (manifest["fromSeq"], manifest["throughSeq"]) == (1, everything[-1].fields.seq)
    assert manifest["throughHash"] == everything[-1].hash == checkpoint["hash"]
    capsys.readouterr()

    assert run(None, "verify-export", str(target)) == 0
    offline = capsys.readouterr()
    assert offline.out.startswith(f"OK: {len(expected)} records of seq 1..")
    assert "writes no audit record" in offline.err

    assert run(mixed, "verify-export", str(target), "--database") == 0
    assert capsys.readouterr().out.startswith("OK: ")


def test_action_resource_and_period_narrow_the_export(
    db: Engine, mixed: str, audit_env: Path
) -> None:
    second_batch = all_records(db)[-1].fields.at
    cases: list[tuple[list[str], ExportFilter]] = [
        (["--action", "insider.file_read"], ExportFilter(action="insider.file_read")),
        (["--resource", "ticket:SEC-INC-48213"], ExportFilter(resource="ticket:SEC-INC-48213")),
        (
            ["--kind", "read", "--resource-prefix", "ticket:", "--since", second_batch.isoformat()],
            ExportFilter(kind=AuditActionKind.READ, resource_prefix="ticket:", since=second_batch),
        ),
        (
            ["--until", second_batch.isoformat(), "--to-seq", "3"],
            ExportFilter(until=second_batch),
        ),
    ]
    for number, (args, filter_) in enumerate(cases):
        target = audit_env / f"case{number}.jsonl"
        before = all_records(db)
        assert run(mixed, "export", "--target", str(target), *args) == 0
        limit = 3 if "--to-seq" in args else before[-1].fields.seq + 1
        expected = [
            r.fields.seq for r in before if filter_.matches(r.fields) and r.fields.seq <= limit
        ]
        assert [line["seq"] for line in record_lines(target)] == expected, args
        assert expected, args
        assert lines_of(target)[-1]["filter"] == filter_.to_json()
        assert run(None, "verify-export", str(target)) == 0, args
        assert run(mixed, "verify-export", str(target), "--database") == 0, args


def test_the_exports_own_record_names_the_filter(db: Engine, mixed: str, audit_env: Path) -> None:
    target = audit_env / "reads.jsonl"
    since = "2026-11-01T00:00:00+00:00"

    run(mixed, "export", "--target", str(target), "--kind", "read", "--since", since)

    record = last_record(db)
    assert record.action == "audit_log.exported"
    assert record.details["filter"] == {"kind": "read", "since": "2026-11-01T00:00:00.000000Z"}
    assert record.details["target"] == str(target)


def test_a_filter_that_matches_nothing_still_verifies_and_is_named(
    db: Engine, mixed: str, audit_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = audit_env / "none.jsonl"

    assert run(mixed, "export", "--target", str(target), "--action", "nothing.matches") == 0

    assert last_record(db).details["filter"] == {"action": "nothing.matches"}
    assert record_lines(target) == []
    manifest = lines_of(target)[-1]
    assert (manifest["kind"], manifest["count"]) == ("export_manifest", 0)
    capsys.readouterr()
    assert run(None, "verify-export", str(target)) == 0
    assert capsys.readouterr().out.startswith("OK: 0 records")
    assert run(mixed, "verify-export", str(target), "--database") == 0


def test_a_filtered_syslog_export_verifies(mixed: str, audit_env: Path) -> None:
    target = audit_env / "reads.log"

    code = run(mixed, "export", "--format", "syslog", "--target", str(target), "--kind", "read")

    assert code == 0
    last = target.read_text().splitlines()[-1]
    assert " audit.export_manifest [vibesoar@32473 chainId=" in last
    assert run(None, "verify-export", str(target)) == 0
    assert run(mixed, "verify-export", str(target), "--database") == 0


def test_a_filtered_export_without_its_manifest_is_refused(
    db: Engine, mixed: str, audit_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = len(all_records(db))
    target = audit_env / "reads.jsonl"
    code = run(mixed, "export", "--target", str(target), "--kind", "read", "--no-checkpoint")
    assert code == 2
    assert "--no-checkpoint is refused" in capsys.readouterr().err
    assert not target.exists()
    assert len(all_records(db)) == before


def test_a_naive_or_inverted_period_is_a_usage_error(mixed: str, audit_env: Path) -> None:
    target = str(audit_env / "x.jsonl")
    assert run(mixed, "export", "--target", target, "--since", "2026-11-01T00:00:00") == 2
    code = run(
        mixed,
        "export",
        "--target",
        target,
        "--since",
        "2026-11-02T00:00:00Z",
        "--until",
        "2026-11-01T00:00:00Z",
    )
    assert code == 2


@pytest.fixture
def reads_file(mixed: str, audit_env: Path) -> Path:
    target = audit_env / "reads.jsonl"
    assert run(mixed, "export", "--target", str(target), "--kind", "read") == 0
    return target


def test_a_dropped_record_breaks_the_signed_digest(
    reads_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = lines_of(reads_file)
    write_lines(reads_file, lines[1:])
    capsys.readouterr()

    assert run(None, "verify-export", str(reads_file)) == 1
    out = capsys.readouterr().out
    assert "records signed" in out
    assert "differ from the signed digest" in out


def test_an_edited_record_is_a_hash_mismatch(
    reads_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = lines_of(reads_file)
    lines[0] = {**lines[0], "actorId": "mallory"}
    write_lines(reads_file, lines)
    capsys.readouterr()

    assert run(None, "verify-export", str(reads_file)) == 1
    assert f"seq {lines[0]['seq']}: hash_mismatch" in capsys.readouterr().out


def test_a_forged_record_with_a_recomputed_hash_breaks_the_digest(
    reads_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = lines_of(reads_file)
    first = lines[0]
    forged_fields = ChainFields(
        seq=int(str(first["seq"])),
        at=datetime.fromisoformat(str(first["at"])),
        actor_id="mallory",
        action=str(first["action"]),
        resource=str(first["resource"]),
        outcome=Outcome.SUCCESS,
        source_ip=None,
        details={},
        prev_hash=str(first["prevHash"]),
    )
    forged = ChainedRecord(forged_fields, forged_fields.compute_hash())
    lines[0] = json.loads(forged.to_json_line())
    write_lines(reads_file, lines)
    capsys.readouterr()

    assert run(None, "verify-export", str(reads_file)) == 1
    assert "differ from the signed digest" in capsys.readouterr().out


def test_a_manifest_with_a_changed_filter_has_an_invalid_signature(
    reads_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = lines_of(reads_file)
    lines[-1] = {**lines[-1], "filter": {"action": "signal.read"}}
    write_lines(reads_file, lines)
    capsys.readouterr()

    assert run(None, "verify-export", str(reads_file)) == 1
    assert "manifest signature invalid" in capsys.readouterr().out


def test_a_file_signed_with_another_key_fails(
    reads_file: Path, audit_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    other = "another-checkpoint-key-0123456789abcdef0123"
    (audit_env / "dev-secrets.json").write_text(json.dumps({"audit/checkpoint-hmac-key": other}))
    capsys.readouterr()

    assert run(None, "verify-export", str(reads_file)) == 1
    out = capsys.readouterr().out
    assert "manifest signature invalid" in out
    assert KEY not in out
    assert other not in out


def test_a_record_outside_the_manifests_filter_is_refused(
    db: Engine, reads_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Even a key holder cannot sign a write into a read export unnoticed."""
    write = next(r for r in all_records(db) if r.fields.action == "ticket.transitioned")
    records = [*record_lines(reads_file), json.loads(write.to_json_line())]
    records.sort(key=lambda line: int(str(line["seq"])))
    _resign(reads_file, records, ExportFilter(kind=AuditActionKind.READ))
    capsys.readouterr()

    assert run(None, "verify-export", str(reads_file)) == 1
    assert f"seq {write.fields.seq}: does not match the manifest's filter" in (
        capsys.readouterr().out
    )


def test_a_signed_but_incomplete_file_is_caught_against_the_database(
    mixed: str, reads_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A key holder who leaves a read out passes offline, never with --database."""
    records = record_lines(reads_file)
    left_out = records.pop(1)
    _resign(reads_file, records, ExportFilter(kind=AuditActionKind.READ))
    assert run(None, "verify-export", str(reads_file)) == 0
    capsys.readouterr()

    assert run(mixed, "verify-export", str(reads_file), "--database") == 1
    assert f"seq {left_out['seq']}: matches the filter but is not in the file" in (
        capsys.readouterr().out
    )


def test_the_database_check_finds_a_rewritten_chain(
    db: Engine, mixed: str, reads_file: Path, tamper: Tamper, capsys: pytest.CaptureFixture[str]
) -> None:
    seq = int(str(record_lines(reads_file)[0]["seq"]))
    statement = f"UPDATE audit_log SET actor_id = 'mallory' WHERE seq = {seq}"  # noqa: S608 - an int
    with Session(db) as s, s.begin():
        tamper(s, statement)
    capsys.readouterr()

    assert run(mixed, "verify-export", str(reads_file), "--database") == 1
    assert f"the chain is broken at seq {seq}: hash_mismatch" in capsys.readouterr().out


def test_only_the_database_check_is_audited(db: Engine, mixed: str, reads_file: Path) -> None:
    before = len(all_records(db))
    assert run(None, "verify-export", str(reads_file)) == 0
    assert len(all_records(db)) == before

    assert run(mixed, "verify-export", str(reads_file), "--database") == 0
    record = last_record(db)
    assert record.action == "audit_log.export_verified"
    assert record.actor_id is not None
    assert record.actor_id.startswith("os:")
    assert record.details["ok"] is True
    assert record.details["filter"] == {"kind": "read"}
    assert record.details["records"] == len(record_lines(reads_file))
    assert KEY not in json.dumps(record.details)


def test_the_offline_check_needs_no_database(
    reads_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", "postgresql://nobody@127.0.0.1:1/none")
    assert run(None, "verify-export", str(reads_file)) == 0


def test_an_unfiltered_export_verifies_as_a_contiguous_run(
    mixed: str, audit_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = audit_env / "all.jsonl"
    assert run(mixed, "export", "--target", str(target), "--from-seq", "2", "--to-seq", "5") == 0
    assert run(None, "verify-export", str(target)) == 0

    lines = lines_of(target)
    write_lines(target, [lines[0], *lines[2:]])
    capsys.readouterr()
    assert run(None, "verify-export", str(target)) == 1
    assert "not contiguous" in capsys.readouterr().out


def test_a_file_without_a_signed_trailer_is_unverified_offline(
    mixed: str, audit_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = audit_env / "plain.jsonl"
    assert run(mixed, "export", "--target", str(target), "--no-checkpoint") == 0
    capsys.readouterr()

    assert run(None, "verify-export", str(target)) == 1
    assert capsys.readouterr().out.startswith("UNVERIFIED: ")
    assert run(mixed, "verify-export", str(target), "--database") == 0


def test_a_malformed_line_or_a_missing_file_is_reported(
    reads_file: Path, audit_env: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reads_file.write_text(reads_file.read_text() + "not json\n")
    capsys.readouterr()
    assert run(None, "verify-export", str(reads_file)) == 1
    assert "malformed" in capsys.readouterr().out
    assert run(None, "verify-export", str(audit_env / "missing.jsonl")) == 2


def test_records_appended_after_the_export_do_not_make_it_incomplete(
    db: Engine, mixed: str, audit_env: Path
) -> None:
    """Records appended after the export do not make its file incomplete."""
    target = audit_env / "reads.jsonl"
    assert run(mixed, "export", "--target", str(target), "--kind", "read") == 0
    verifying_appends_a_read_record = run(mixed, "verify")
    assert verifying_appends_a_read_record == 0
    check = check_file(target, KEY.encode(), CHAIN)
    assert check.manifest is not None
    assert check.manifest.through_seq < last_record(db).seq
    assert run(mixed, "verify-export", str(target), "--database") == 0


def _resign(path: Path, records: list[dict[str, JsonValue]], filter_: ExportFilter) -> None:
    """Write ``records`` with a correctly signed checkpoint and manifest (a key holder)."""
    old = lines_of(path)[-1]
    digest = Digest()
    for line in records:
        digest.add(int(str(line["seq"])), str(line["hash"]))
    at = datetime.now(UTC) + timedelta(seconds=1)
    through_seq, through_hash = int(str(old["throughSeq"])), str(old["throughHash"])
    key = KEY.encode()
    checkpoint = checkpoints.sign(key, chain_id=CHAIN, seq=through_seq, hash_=through_hash, at=at)
    manifest = sign_manifest(
        key,
        chain_id=CHAIN,
        filter_=filter_,
        from_seq=int(str(old["fromSeq"])),
        through_seq=through_seq,
        through_hash=through_hash,
        digest=digest,
        at=at,
    )
    write_lines(
        path,
        [*records, json.loads(checkpoint.to_json_line()), json.loads(manifest.to_json_line())],
    )
