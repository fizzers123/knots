"""``vs-audit``: append pending events, sign checkpoints, verify the chain, export records.

Exit codes: 0 success, 1 the chain is broken or disagrees with a checkpoint (or an export
file is not proven), 2 usage, configuration, connection or file error. ``verify``,
``export``, ``checkpoint`` and ``verify-export --database`` are themselves audited, as
``audit_log.<verb>`` by ``os:<login>``. ``verify-export`` without ``--database`` runs
without any database and is therefore not audited; it says so.
"""

import argparse
import asyncio
import getpass
import hashlib
import socket
import sys
from datetime import UTC, datetime
from pathlib import Path

from pydantic import JsonValue
from sqlalchemy import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from vibesoar_audit import checkpoints
from vibesoar_audit.chain import Outcome, format_timestamp
from vibesoar_audit.checkpoints import (
    Anchor,
    CheckpointError,
    CheckpointTamperedError,
    check_anchors,
)
from vibesoar_audit.export import Exporter, ExportFormat, TargetError, open_sink
from vibesoar_audit.filters import ExportFilter, FilterError
from vibesoar_audit.follow import append_once, follow
from vibesoar_audit.manifest import (
    Digest,
    ExportCheck,
    ExportFileError,
    check_file,
    database_problems,
    range_end,
    sign_manifest,
)
from vibesoar_audit.settings import AuditSettings
from vibesoar_audit.writer import (
    Draft,
    append_all,
    append_direct,
    head,
    iter_records,
    verify_database,
)
from vibesoar_connector_sdk.errors import SecretNotFoundError
from vibesoar_connector_sdk.secrets import DevFileSecretsProvider
from vibesoar_contracts.audit import AuditActionKind
from vibesoar_db.dbrole import Service, UnsafeDatabaseRoleError, database_probe
from vibesoar_db.engine import sync_engine
from vibesoar_db.rolecheck import enforce_startup


class CliError(Exception):
    """Ends the run with exit code 2 and a one-line message."""


def _aware(value: str) -> datetime:
    """An RFC 3339 time with its offset, for example ``2026-11-01T00:00:00Z``."""
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        msg = f"not an ISO 8601 time: {value!r}"
        raise argparse.ArgumentTypeError(msg) from None
    if parsed.tzinfo is None:
        msg = f"{value!r} has no time zone; add Z or an offset"
        raise argparse.ArgumentTypeError(msg)
    return parsed


def _add_filter(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group(
        "filter", "narrow the export; records keep their stored hashes (AN-068)"
    )
    group.add_argument(
        "--kind",
        type=AuditActionKind,
        choices=list(AuditActionKind),
        help="read: every sensitive read (actions ending in read, the audit log's own reads)",
    )
    group.add_argument("--action", help="exact action, for example insider.file_read")
    group.add_argument("--resource", help="exact resource, for example ticket:SEC-INC-48213")
    group.add_argument("--resource-prefix", help="resource prefix, for example insider_case:")
    group.add_argument("--since", type=_aware, help="records at or after this time")
    group.add_argument("--until", type=_aware, help="records before this time")


def _filter(args: argparse.Namespace) -> ExportFilter:
    try:
        return ExportFilter(
            kind=args.kind,
            action=args.action,
            resource=args.resource,
            resource_prefix=args.resource_prefix,
            since=args.since,
            until=args.until,
        )
    except FilterError as error:
        raise CliError(str(error)) from None


def _parser(settings: AuditSettings) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vs-audit")
    parser.add_argument(
        "--database-url",
        help="defaults to VIBESOAR_DATABASE_URL; prefer the environment, URLs may hold passwords",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    append = sub.add_parser("append", help="chain every pending outbox event")
    append.add_argument("--role", default=settings.db_role, help="database role to switch to")
    append.add_argument("--no-role", action="store_true", help="keep the login role")
    append.add_argument("--batch-size", type=int, default=settings.batch_size)
    append.add_argument("--follow", action="store_true", help="keep running, poll the outbox")
    append.add_argument("--interval", type=float, default=2.0, help="seconds between polls")

    checkpoint = sub.add_parser("checkpoint", help="sign the current head and store it")
    checkpoint.add_argument("--file", type=Path, default=settings.checkpoint_file)
    checkpoint.add_argument("--target", help="also send the checkpoint to this export target")
    checkpoint.add_argument("--format", type=ExportFormat, default=ExportFormat.SYSLOG)
    checkpoint.add_argument("--insecure", action="store_true", help="allow plaintext targets")
    checkpoint.add_argument("--hostname", default=settings.syslog_hostname or socket.gethostname())

    verify = sub.add_parser("verify", help="walk the chain and report the first broken link")
    verify.add_argument(
        "--checkpoints",
        type=Path,
        default=settings.checkpoint_file,
        help="signed checkpoint file (default VIBESOAR_AUDIT_CHECKPOINT_FILE)",
    )
    verify.add_argument("--anchor", action="append", default=[], help="trusted <seq>:<hash>")

    export = sub.add_parser("export", help="write records as JSON lines or RFC 5424 syslog")
    export.add_argument(
        "--format",
        type=ExportFormat,
        choices=list(ExportFormat),
        default=settings.export_format,
    )
    export.add_argument("--target", default=settings.export_target)
    export.add_argument("--from-seq", type=int)
    export.add_argument("--to-seq", type=int)
    export.add_argument("--hostname", default=settings.syslog_hostname or socket.gethostname())
    export.add_argument("--insecure", action="store_true", help="allow plaintext targets")
    export.add_argument(
        "--no-checkpoint",
        action="store_true",
        help="do not end the export with a checkpoint (refused with a filter)",
    )
    _add_filter(export)

    check = sub.add_parser(
        "verify-export", help="check an export file: hashes, links, signed manifest or checkpoint"
    )
    check.add_argument("file", type=Path, help="a JSON-lines or syslog file written by export")
    check.add_argument(
        "--database",
        action="store_true",
        help="also verify the chain and compare every record and the filter with the database",
    )
    check.add_argument(
        "--checkpoints",
        type=Path,
        default=settings.checkpoint_file,
        help="with --database: signed checkpoint file (default VIBESOAR_AUDIT_CHECKPOINT_FILE)",
    )
    check.add_argument(
        "--anchor", action="append", default=[], help="with --database: trusted <seq>:<hash>"
    )
    return parser


def _key(settings: AuditSettings) -> bytes:
    provider = DevFileSecretsProvider(settings.secrets_file)
    try:
        return asyncio.run(checkpoints.load_key(provider, settings.checkpoint_key_ref))
    except SecretNotFoundError:
        msg = f"checkpoint key {settings.checkpoint_key_ref!r} not found in the secrets provider"
        raise CliError(msg) from None


def _self_audit(
    engine: Engine, settings: AuditSettings, verb: str, details: dict[str, JsonValue]
) -> None:
    """Record the tool run in its own committed transaction (fail closed)."""
    draft = Draft(
        actor_id=f"os:{getpass.getuser()}"[:64],
        action=f"audit_log.{verb}",
        resource="audit_log:audit_log",
        outcome=Outcome.SUCCESS,
        source_ip=None,
        details={"tool": "vs-audit", **details},
    )
    with Session(engine) as session, session.begin():
        append_direct(session, draft, role=settings.db_role, chain_id=settings.chain_id)


def _check_writer_role(args: argparse.Namespace) -> None:
    """Refuse to append in production with an unsafe login role (VS-040 review M4)."""
    url = str(args.database_url) if args.database_url else None
    probe = database_probe(url, service=Service.AUDIT)
    try:
        asyncio.run(enforce_startup(Service.AUDIT, probe=probe))
    except UnsafeDatabaseRoleError as error:
        raise CliError(str(error)) from None


def _append(engine: Engine, settings: AuditSettings, args: argparse.Namespace) -> int:
    """Append the pending events once, or with ``--follow`` for ever: a follower never exits on
    a database error (deadlock, lost connection...); it logs and retries."""
    _check_writer_role(args)
    role = None if args.no_role or not args.role else str(args.role)
    batch = int(args.batch_size)
    if args.follow:
        follow(
            engine,
            role=role,
            batch=batch,
            chain_id=settings.chain_id,
            interval=float(args.interval),
            append=append_all,
        )
        return 0
    count = append_once(
        engine, role=role, batch=batch, chain_id=settings.chain_id, attempts=3, append=append_all
    )
    sys.stdout.write(f"appended {count} records\n")
    return 0


def _checkpoint(engine: Engine, settings: AuditSettings, args: argparse.Namespace) -> int:
    if args.file is None:
        msg = "no checkpoint file: pass --file or set VIBESOAR_AUDIT_CHECKPOINT_FILE"
        raise CliError(msg)
    key = _key(settings)
    sink = (
        open_sink(args.target, tls_ca_file=settings.tls_ca_file, insecure=args.insecure)
        if args.target
        else None
    )
    _self_audit(engine, settings, "checkpointed", {"file": str(args.file)})
    with Session(engine) as session, session.begin():
        seq, hash_ = head(session, settings.chain_id)
    signed = checkpoints.sign(
        key, chain_id=settings.chain_id, seq=seq, hash_=hash_, at=datetime.now(UTC)
    )
    checkpoints.append(Path(args.file), signed)
    if sink is not None:
        with Exporter(sink, ExportFormat(args.format), hostname=args.hostname) as out:
            out.write_checkpoint(signed)
    sys.stdout.write(f"checkpoint seq {seq} hash {hash_}\n")
    return 0


def _anchors(settings: AuditSettings, args: argparse.Namespace) -> list[Anchor] | None:
    """Trusted heads to compare with. ``None`` when there are none at all."""
    anchors = [checkpoints.parse_anchor(value) for value in args.anchor]
    if args.checkpoints is not None:
        loaded = checkpoints.load(Path(args.checkpoints), _key(settings), settings.chain_id)
        anchors.extend(checkpoints.anchors_from(loaded))
    elif not anchors:
        return None
    return anchors


def _verify(engine: Engine, settings: AuditSettings, args: argparse.Namespace) -> int:
    anchors = _anchors(settings, args)
    with Session(engine) as session, session.begin():
        result = verify_database(session, settings.chain_id, watch=[a.seq for a in anchors or []])
    problems = check_anchors(result, anchors or [], settings.chain_id)
    ok = result.broken is None and not problems
    if result.broken is not None:
        sys.stdout.write(
            f"BROKEN: first broken link at {result.broken.describe()}; "
            f"{result.checked} records intact up to seq {result.head_seq}\n"
        )
    for problem in problems:
        sys.stdout.write(f"BROKEN: {problem}\n")
    if ok:
        sys.stdout.write(
            f"OK: {result.checked} records, head seq {result.head_seq} hash {result.head_hash}"
            f", {len(anchors or [])} checkpoints and anchors match\n"
        )
    if anchors is None:
        sys.stderr.write(
            "WARNING: no checkpoints or anchors; removed tail records cannot be detected\n"
        )
    sys.stdout.flush()
    details: dict[str, JsonValue] = {
        "ok": ok,
        "checked": result.checked,
        "anchors": len(anchors or []),
    }
    _self_audit(engine, settings, "verified", details)
    return 0 if ok else 1


def _export(engine: Engine, settings: AuditSettings, args: argparse.Namespace) -> int:
    """Export the chain, or the records of a filter with its signed manifest. A filtered
    export without the key is refused first; the second check is kept for the type checker."""
    filter_ = _filter(args)
    if not filter_.empty and args.no_checkpoint:
        msg = "a filtered export ends with its signed manifest; --no-checkpoint is refused"
        raise CliError(msg)
    key = None if args.no_checkpoint else _key(settings)
    sink = open_sink(args.target, tls_ca_file=settings.tls_ca_file, insecure=args.insecure)
    fmt = ExportFormat(args.format)
    _self_audit(
        engine,
        settings,
        "exported",
        {
            "format": fmt.value,
            "target": args.target,
            "fromSeq": args.from_seq,
            "toSeq": args.to_seq,
            "filter": filter_.to_json(),
        },
    )
    with (
        Session(engine) as session,
        session.begin(),
        Exporter(sink, fmt, hostname=args.hostname) as out,
    ):
        if filter_.empty:
            out.write(iter_records(session, from_seq=args.from_seq, to_seq=args.to_seq))
            if key is not None and out.last is not None:
                out.write_checkpoint(
                    checkpoints.sign(
                        key,
                        chain_id=settings.chain_id,
                        seq=out.last.fields.seq,
                        hash_=out.last.hash,
                        at=datetime.now(UTC),
                    )
                )
        else:
            if key is None:
                msg = "a filtered export needs the checkpoint key"
                raise CliError(msg)
            _write_filtered(session, settings, args, filter_, key, out)
    sys.stderr.write(f"exported {out.count} records\n")
    return 0


def _write_filtered(
    session: Session,
    settings: AuditSettings,
    args: argparse.Namespace,
    filter_: ExportFilter,
    key: bytes,
    out: Exporter,
) -> None:
    """The matching records of a fixed range, its end's checkpoint and the signed manifest.

    The range ends at the last record at or before ``--to-seq`` when the export starts, so
    the manifest names exactly what was scanned and a later check can run the filter again.
    """
    from_seq = int(args.from_seq) if args.from_seq is not None else 1
    through_seq, through_hash = range_end(session, args.to_seq, settings.chain_id)
    digest = Digest()
    records = iter_records(session, from_seq=from_seq, to_seq=through_seq, filter_=filter_)
    out.write(digest.tap(records))
    now = datetime.now(UTC)
    if through_seq > 0:
        out.write_checkpoint(
            checkpoints.sign(
                key, chain_id=settings.chain_id, seq=through_seq, hash_=through_hash, at=now
            )
        )
    out.write_manifest(
        sign_manifest(
            key,
            chain_id=settings.chain_id,
            filter_=filter_,
            from_seq=from_seq,
            through_seq=through_seq,
            through_hash=through_hash,
            digest=digest,
            at=now,
        )
    )


def _file_sha256(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            sha.update(block)
    return sha.hexdigest()


def _describe(check: ExportCheck) -> str:
    manifest = check.manifest
    if manifest is None:
        return f"{len(check.records)} records, {len(check.checkpoints)} checkpoints"
    return (
        f"{len(check.records)} records of seq {manifest.from_seq}..{manifest.through_seq}, "
        f"filter {manifest.filter.to_json()}, signed {format_timestamp(manifest.at)}"
    )


def _report(check: ExportCheck, problems: list[str], *, proven: bool) -> bool:
    for problem in problems:
        sys.stdout.write(f"BROKEN: {problem}\n")
    ok = proven and not problems
    if ok:
        sys.stdout.write(f"OK: {_describe(check)}\n")
    elif not problems:
        sys.stdout.write(
            f"UNVERIFIED: {_describe(check)}; no signed manifest or checkpoint covers them, "
            "check the file with --database\n"
        )
    sys.stdout.flush()
    return ok


def _verify_export_offline(settings: AuditSettings, args: argparse.Namespace) -> int:
    """Without the database: records, links and the signed trailer. Never audited."""
    check = check_file(Path(args.file), _key(settings), settings.chain_id)
    ok = _report(check, check.problems, proven=check.authenticated)
    sys.stderr.write(
        "NOTE: checked without the database; this check writes no audit record. "
        "Run with --database to compare with the chain and prove nothing was left out\n"
    )
    return 0 if ok else 1


def _verify_export(engine: Engine, settings: AuditSettings, args: argparse.Namespace) -> int:
    """With the database: the offline check, the full chain verify and the comparison."""
    path = Path(args.file)
    check = check_file(path, _key(settings), settings.chain_id)
    anchors = _anchors(settings, args)
    with Session(engine) as session, session.begin():
        result = verify_database(session, settings.chain_id, watch=[a.seq for a in anchors or []])
        problems = list(check.problems)
        if result.broken is not None:
            problems.append(f"the chain is broken at {result.broken.describe()}")
        problems.extend(check_anchors(result, anchors or [], settings.chain_id))
        problems.extend(database_problems(session, check, head_seq=result.head_seq))
    ok = _report(check, problems, proven=True)
    manifest = check.manifest
    details: dict[str, JsonValue] = {
        "ok": ok,
        "records": len(check.records),
        "fileSha256": _file_sha256(path),
        "manifest": manifest is not None,
        "filter": manifest.filter.to_json() if manifest is not None else None,
        "anchors": len(anchors or []),
    }
    _self_audit(engine, settings, "export_verified", details)
    return 0 if ok else 1


COMMANDS = {
    "append": _append,
    "checkpoint": _checkpoint,
    "verify": _verify,
    "export": _export,
    "verify-export": _verify_export,
}


def _offline(settings: AuditSettings, args: argparse.Namespace) -> int:
    try:
        return _verify_export_offline(settings, args)
    except CheckpointTamperedError as error:
        sys.stdout.write(f"BROKEN: {error}\n")
        return 1
    except (CliError, CheckpointError, ExportFileError) as error:
        sys.stderr.write(f"vs-audit: {error}\n")
    except OSError as error:
        sys.stderr.write(f"vs-audit: {error.strerror or type(error).__name__}\n")
    return 2


def _driver_message(error: SQLAlchemyError) -> str:
    """The first line of the driver's message: it names host and user, never the password."""
    return str(getattr(error, "orig", None) or error).splitlines()[0]


def main(argv: list[str] | None = None) -> None:
    try:
        settings = AuditSettings()
    except ValueError as error:
        sys.stderr.write(f"vs-audit: invalid configuration: {type(error).__name__}\n")
        sys.exit(2)
    args = _parser(settings).parse_args(argv)
    if args.command == "verify-export" and not args.database:
        sys.exit(_offline(settings, args))
    code = 2
    try:
        engine = sync_engine(args.database_url)
    except ValueError as error:
        sys.stderr.write(f"vs-audit: {error}\n")
        sys.exit(2)
    try:
        code = COMMANDS[str(args.command)](engine, settings, args)
    except CheckpointTamperedError as error:
        sys.stdout.write(f"BROKEN: {error}\n")
        code = 1
    except (CliError, CheckpointError, TargetError, ExportFileError) as error:
        sys.stderr.write(f"vs-audit: {error}\n")
    except SQLAlchemyError as error:
        sys.stderr.write(f"vs-audit: database error: {_driver_message(error)}\n")
    except OSError as error:
        sys.stderr.write(f"vs-audit: {error.strerror or type(error).__name__}\n")
    finally:
        engine.dispose()
    sys.exit(code)


if __name__ == "__main__":
    main()
