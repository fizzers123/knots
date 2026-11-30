"""``vs-config``: the configuration checks and break-glass (ADR 0017 section 5, runbook 9).

- ``vs-config check``: before a release is deployed, the version PROD runs against this
  code (``activation.check_prod``). A version that would no longer load blocks the
  upgrade instead of failing at start.
- ``vs-config verify``: the configuration tables are consistent (``activation.verify``).
- ``vs-config activate --domain rbac --version <n> --reason <text>``: break-glass, on the
  host with the database owner role, when no platform admin can sign in. It re-activates a
  version that was in PROD before, writes ``config.break_glass``, chains it into the audit
  trail at once and signs an audit checkpoint (``VIBESOAR_AUDIT_CHECKPOINT_FILE``). The
  checkpoint key is loaded **before** anything changes: without it nothing is activated.
- ``vs-config sla-export --out <dir>`` (FT-040): an installation whose ``sla_policies``
  rows differ from the shipped SLA baseline keeps them until it adopts them; this writes
  them as the three ``config/sla`` documents, for the bank to review and commit.
- ``vs-config compliance-export --out <dir>`` (FT-093): an installation whose
  ``VIBESOAR_COMPLIANCE_DATA_DIR`` decides anything else than the shipped data keeps it
  until it adopts it; this writes the directory's files as ``config/compliance``
  documents (``regime-<id>.yaml``, ``framework-<id>.yaml``), byte for byte.
- ``vs-config adopt --domain sla|compliance --commit <sha> --reason <text>``: on the
  host, version 1 of the held domain from that commit, which must decide exactly what the
  rows (``sla``) or the data directory (``compliance``) decide (``activation.adopt``);
  audited as ``config.baseline_activated`` with ``adoptedFrom``.

Every report line is JSON with ids, versions, hashes and reason codes, never a value, on
stdout; log lines (for example ``config baseline held``) go to stderr while the CLI runs.
Exit codes: 0 success, 1 a check failed or the activation was refused, 2 usage,
configuration or connection error.
"""

import argparse
import asyncio
import json
import os
import pwd
import re
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import structlog
from knots.repository import RepositoryError
from pydantic import JsonValue
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from vibesoar_api.compliance.catalog import ComplianceSettings
from vibesoar_api.config import activation, content, holds
from vibesoar_api.config.settings import open_content
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_audit import checkpoints
from vibesoar_audit.checkpoints import CheckpointError
from vibesoar_audit.settings import AuditSettings
from vibesoar_audit.writer import append_all, head
from vibesoar_compliance.catalog import DEFAULT_DATA_DIR
from vibesoar_compliance.config.compiler import directory_documents
from vibesoar_compliance.config.compiler import matches_baseline as compliance_matches_baseline
from vibesoar_connector_sdk.errors import SecretNotFoundError
from vibesoar_connector_sdk.secrets import DevFileSecretsProvider
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_db.engine import async_engine
from vibesoar_policy.config.sla.legacy import TableRow, matches_baseline, table_documents

_LOGIN = re.compile(r"[^a-z0-9_.-]")


class CliError(Exception):
    """Ends the run with exit code 2 and a one-line message."""


def _emit(line: dict[str, JsonValue]) -> None:
    sys.stdout.write(json.dumps(line, sort_keys=True) + "\n")


def operator() -> str:
    """``os:<login>`` of whoever runs the tool, as ``vs-audit`` records it: the account of
    the process's user id, never ``LOGNAME`` or ``USER`` (the caller sets those)."""
    try:
        name = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        name = f"uid-{os.getuid()}"
    login = _LOGIN.sub("-", name.lower())[:60] or "unknown"
    return f"os:{login}"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vs-config")
    parser.add_argument(
        "--database-url",
        help="defaults to VIBESOAR_DATABASE_URL; prefer the environment, URLs may hold passwords",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="the version PROD runs against this code")
    check.add_argument(
        "--repository",
        type=Path,
        help="the content repository (default VIBESOAR_FLOWS_REPOSITORY); also recompile",
    )
    check.add_argument("--no-repository", action="store_true", help="skip the recompile")
    sub.add_parser("verify", help="the configuration tables are consistent")
    activate = sub.add_parser("activate", help="break-glass: re-activate an earlier version")
    activate.add_argument("--domain", type=ConfigDomainId, choices=list(ConfigDomainId))
    activate.add_argument("--version", type=int, required=True)
    activate.add_argument("--reason", required=True)
    activate.add_argument(
        "--checkpoint-file", type=Path, help="default VIBESOAR_AUDIT_CHECKPOINT_FILE"
    )
    export = sub.add_parser("sla-export", help="the sla_policies rows as config/sla documents")
    export.add_argument("--out", type=Path, required=True)
    compliance = sub.add_parser(
        "compliance-export", help="the compliance data directory as config/compliance documents"
    )
    compliance.add_argument("--out", type=Path, required=True)
    adopt = sub.add_parser("adopt", help="version 1 of a held domain from a reviewed commit")
    adopt.add_argument(
        "--domain",
        type=ConfigDomainId,
        choices=sorted(activation.ADOPTED_FROM),
        help="sla (default) or compliance",
    )
    adopt.add_argument("--commit", required=True)
    adopt.add_argument("--reason", required=True)
    adopt.add_argument(
        "--repository", type=Path, help="the content repository (default VIBESOAR_FLOWS_REPOSITORY)"
    )
    return parser


async def _sla_rows(url: str | None) -> list[TableRow]:
    engine = async_engine(url)
    try:
        async with AsyncSession(engine) as session, session.begin():
            return await holds.table_rows(session)
    finally:
        await engine.dispose()


def _sla_export(url: str | None, out: Path) -> int:
    rows = asyncio.run(_sla_rows(url))
    out.mkdir(parents=True, exist_ok=True)
    for name, data in sorted(table_documents(rows).items()):
        (out / f"{name}.yaml").write_bytes(data)
        _emit({"check": "sla-export", "passed": True, "document": name, "bytes": len(data)})
    _emit(
        {"check": "sla-export:baseline", "passed": True, "matchesBaseline": matches_baseline(rows)}
    )
    return 0


def _compliance_export(out: Path) -> int:
    configured = ComplianceSettings().data_dir
    directory = DEFAULT_DATA_DIR if configured is None else configured
    documents = directory_documents(directory)
    if not documents:
        msg = "the compliance data directory has no regimes or frameworks"
        raise CliError(msg)
    out.mkdir(parents=True, exist_ok=True)
    for name, data in sorted(documents.items()):
        (out / f"{name}.yaml").write_bytes(data)
        _emit({"check": "compliance-export", "passed": True, "document": name, "bytes": len(data)})
    _emit(
        {
            "check": "compliance-export:baseline",
            "passed": True,
            "matchesBaseline": compliance_matches_baseline(configured),
        }
    )
    return 0


async def _adopt(url: str | None, args: argparse.Namespace) -> int:
    domain: ConfigDomainId = args.domain or ConfigDomainId.SLA
    flows = FlowApiSettings()
    if args.repository is not None:
        flows = flows.model_copy(update={"repository": args.repository})
    repository = open_content(flows)
    try:
        files = await content.files_at(repository, domain, str(args.commit))
    except RepositoryError as error:
        msg = f"content repository: {type(error).__name__}"
        raise CliError(msg) from None
    engine = async_engine(url)
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session, session.begin():
            try:
                result = await activation.adopt(
                    session,
                    domain=domain,
                    files=files,
                    commit_sha=str(args.commit),
                    reason=str(args.reason),
                    operator=operator(),
                    now=datetime.now(UTC),
                )
            except activation.ActivationError as error:
                _emit({"check": "adopt", "passed": False, "reason": error.reason})
                return 1
    finally:
        await engine.dispose()
    _emit(
        {
            "check": "adopt",
            "passed": True,
            "domain": result.domain.value,
            "version": result.version,
            "activationId": result.activation_id,
            "compiledSha256": result.compiled_sha256,
        }
    )
    return 0


async def _check(url: str | None, repository: Path | None, skip: bool) -> int:
    engine = async_engine(url)
    try:
        flows = FlowApiSettings()
        content = (
            None
            if skip
            else open_content(
                flows if repository is None else flows.model_copy(update={"repository": repository})
            )
        )
        async with AsyncSession(engine) as session, session.begin():
            report = await activation.check_prod(session, content)
    finally:
        await engine.dispose()
    for line in report.lines:
        _emit(line)
    return 0 if report.passed else 1


async def _verify(url: str | None) -> int:
    engine = async_engine(url)
    try:
        async with AsyncSession(engine) as session, session.begin():
            report = await activation.verify(session)
    finally:
        await engine.dispose()
    for line in report.lines:
        _emit(line)
    return 0 if report.passed else 1


def _key(settings: AuditSettings) -> bytes:
    provider = DevFileSecretsProvider(settings.secrets_file)
    try:
        return asyncio.run(checkpoints.load_key(provider, settings.checkpoint_key_ref))
    except (SecretNotFoundError, CheckpointError) as error:
        msg = f"checkpoint key not usable: {type(error).__name__}"
        raise CliError(msg) from None


async def _activate(
    url: str | None,
    args: argparse.Namespace,
    settings: AuditSettings,
    checkpoint_file: Path,
    key: bytes,
) -> int:
    domain: ConfigDomainId = args.domain or ConfigDomainId.RBAC
    engine = async_engine(url)
    now = datetime.now(UTC)
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session, session.begin():
            try:
                result = await activation.break_glass(
                    session,
                    domain=domain,
                    number=int(args.version),
                    reason=str(args.reason),
                    operator=operator(),
                    now=now,
                )
            except activation.ActivationError as error:
                _emit({"check": "break-glass", "passed": False, "reason": error.reason})
                return 1
            await session.run_sync(
                lambda s: _chain(s, settings),
            )
        async with AsyncSession(engine) as session, session.begin():
            seq, hash_ = await session.run_sync(lambda s: head(s, settings.chain_id))
    finally:
        await engine.dispose()
    signed = checkpoints.sign(key, chain_id=settings.chain_id, seq=seq, hash_=hash_, at=now)
    checkpoints.append(checkpoint_file, signed)
    _emit(
        {
            "check": "break-glass",
            "passed": True,
            "domain": result.domain.value,
            "version": result.version,
            "fromVersion": result.from_version,
            "activationId": result.activation_id,
            "compiledSha256": result.compiled_sha256,
            "checkpointSeq": seq,
            "checkpointHash": hash_,
        }
    )
    return 0


def _chain(session: Session, settings: AuditSettings) -> None:
    """Chain the break-glass record now, in the same transaction (not by the next
    writer run), so the checkpoint signed next covers it."""
    append_all(session, role=settings.db_role, chain_id=settings.chain_id)


def _stderr_logger(*_args: object) -> structlog.PrintLogger:
    """A log line never lands on stdout, where every line is a JSON report line."""
    return structlog.PrintLogger(file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    previous = structlog.get_config()
    structlog.configure(logger_factory=_stderr_logger)
    try:
        return _main(argv)
    finally:
        structlog.configure(**previous)


def _main(argv: Sequence[str] | None) -> int:
    args = _parser().parse_args(argv)
    url = str(args.database_url) if args.database_url else None
    try:
        if args.command == "check":
            return asyncio.run(_check(url, args.repository, bool(args.no_repository)))
        if args.command == "verify":
            return asyncio.run(_verify(url))
        if args.command == "sla-export":
            return _sla_export(url, Path(args.out))
        if args.command == "compliance-export":
            return _compliance_export(Path(args.out))
        if args.command == "adopt":
            return asyncio.run(_adopt(url, args))
        settings = AuditSettings()
        checkpoint_file = args.checkpoint_file or settings.checkpoint_file
        if checkpoint_file is None:
            msg = "no checkpoint file: pass --checkpoint-file or set VIBESOAR_AUDIT_CHECKPOINT_FILE"
            raise CliError(msg)
        key = _key(settings)
        return asyncio.run(_activate(url, args, settings, Path(checkpoint_file), key))
    except CliError as error:
        sys.stderr.write(f"vs-config: {error}\n")
        return 2
    except (SQLAlchemyError, OSError) as error:
        sys.stderr.write(f"vs-config: {type(error).__name__}\n")
        return 2


def entry() -> None:
    """Console script ``vs-config``."""
    sys.exit(main())


if __name__ == "__main__":
    entry()
