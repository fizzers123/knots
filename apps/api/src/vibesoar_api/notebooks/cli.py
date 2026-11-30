"""``vs-notebooks``: the release check and break-glass of notebooks (ADR 0021, runbook).

- ``vs-notebooks check``: before a release is deployed, every PROD request notebook against
  this code (``baseline.check_prod``): a notebook that would no longer compile blocks the
  upgrade instead of failing at start.
- ``vs-notebooks activate --notebook <capability>/<stem> --version <n> --reason <text>``:
  break-glass on the host with the database owner role, when nobody can sign in. It
  re-activates a version of a request notebook that was in PROD before.
- ``vs-notebooks move-tiers [--repository <path>]``: FT-012's move of an existing content
  repository, every notebook into its kind's folder (``tiers``): one commit of renames by
  the KNOTS release identity, one ``notebook.layout_moved`` record; refused while the sync
  has not read the branch's head (``unsynced_commits``); a second run moves nothing.
- ``vs-notebooks stop --capability <c> --source <id> --reason <text>``: break-glass stop of
  every request of a source (K18). A person resumes it through the API (another person by
  construction: the break-glass actor is nobody's login).

Both break-glass commands write ``connector.break_glass``, chain it into the audit trail at
once and sign an audit checkpoint (``VIBESOAR_AUDIT_CHECKPOINT_FILE``). The checkpoint key
is loaded **before** anything changes: without it nothing is activated or stopped.

Every report line is JSON with ids, versions, hashes and reason codes, never a value.
Exit codes: 0 success, 1 a check failed or the step was refused, 2 usage, configuration
or connection error.
"""

import argparse
import asyncio
import json
import re
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from pydantic import JsonValue
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from vibesoar_api.config.cli import operator
from vibesoar_api.connector_content.settings import open_content
from vibesoar_api.flows.settings import FlowApiSettings
from vibesoar_api.notebook_drafts.git import ContentGit
from vibesoar_api.notebooks import baseline, tiers
from vibesoar_api.notebooks.settings import NotebookSettings
from vibesoar_audit import checkpoints
from vibesoar_audit.checkpoints import CheckpointError
from vibesoar_audit.settings import AuditSettings
from vibesoar_audit.writer import append_all, head
from vibesoar_connector_sdk.errors import SecretNotFoundError
from vibesoar_connector_sdk.secrets import DevFileSecretsProvider
from vibesoar_contracts.enums import Capability
from vibesoar_db.engine import async_engine

_NOTEBOOK = re.compile(r"^[a-z_]{3,20}/[a-z][a-z0-9]*(-[a-z0-9]+)*$")
_SOURCE = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")


class CliError(Exception):
    """Ends the run with exit code 2 and a one-line message."""


def _emit(line: dict[str, JsonValue]) -> None:
    sys.stdout.write(json.dumps(line, sort_keys=True) + "\n")


def _notebook(value: str) -> str:
    if not _NOTEBOOK.match(value):
        msg = "a notebook is <capability>/<stem>"
        raise argparse.ArgumentTypeError(msg)
    return value


def _source(value: str) -> str:
    if not _SOURCE.match(value):
        msg = "a source id is lower case letters, digits, '-' and '_'"
        raise argparse.ArgumentTypeError(msg)
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vs-notebooks")
    parser.add_argument(
        "--database-url",
        help="defaults to VIBESOAR_DATABASE_URL; prefer the environment, URLs may hold passwords",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="every PROD request notebook against this code")
    check.add_argument(
        "--repository",
        type=Path,
        help="the content repository (default VIBESOAR_FLOWS_REPOSITORY); also recompile",
    )
    check.add_argument(
        "--no-repository", action="store_true", help="skip the recompile of committed versions"
    )
    activate = sub.add_parser("activate", help="break-glass: re-activate an earlier version")
    activate.add_argument("--notebook", type=_notebook, required=True)
    activate.add_argument("--version", type=int, required=True)
    activate.add_argument("--reason", required=True)
    activate.add_argument(
        "--checkpoint-file", type=Path, help="default VIBESOAR_AUDIT_CHECKPOINT_FILE"
    )
    move = sub.add_parser("move-tiers", help="FT-012: every notebook into its kind's folder")
    move.add_argument(
        "--repository", type=Path, help="the content repository (default VIBESOAR_FLOWS_REPOSITORY)"
    )
    stop = sub.add_parser("stop", help="break-glass: stop every request of a source")
    stop.add_argument("--capability", type=Capability, required=True)
    stop.add_argument("--source", type=_source, required=True)
    stop.add_argument("--reason", required=True)
    stop.add_argument("--checkpoint-file", type=Path, help="default VIBESOAR_AUDIT_CHECKPOINT_FILE")
    return parser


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
            report = await baseline.check_prod(session, content, NotebookSettings().baseline_dir)
    finally:
        await engine.dispose()
    for line in report.lines:
        _emit(line)
    return 0 if report.passed else 1


async def _move_tiers(url: str | None, repository: Path | None) -> int:
    flows = FlowApiSettings()
    if repository is not None:
        flows = flows.model_copy(update={"repository": repository})
    git = ContentGit(flows.repository, flows.branch)
    engine = async_engine(url)
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session, session.begin():
            try:
                result = await tiers.move_tiers(session, git, flows.author_domains)
            except tiers.MoveRefusedError as error:
                _emit({"check": "move-tiers", "passed": False, "reason": error.reason})
                return 1
    finally:
        await engine.dispose()
    _emit(
        {
            "check": "move-tiers",
            "passed": True,
            "moved": len(result.moves),
            "headCommitSha": result.head,
            "commitSha": result.commit_sha,
        }
    )
    return 0


def _key(settings: AuditSettings) -> bytes:
    provider = DevFileSecretsProvider(settings.secrets_file)
    try:
        return asyncio.run(checkpoints.load_key(provider, settings.checkpoint_key_ref))
    except (SecretNotFoundError, CheckpointError) as error:
        msg = f"checkpoint key not usable: {type(error).__name__}"
        raise CliError(msg) from None


def _chain(session: Session, settings: AuditSettings) -> None:
    """Chain the break-glass record now, in the same transaction, so the checkpoint signed
    next covers it."""
    append_all(session, role=settings.db_role, chain_id=settings.chain_id)


async def _break_glass(
    url: str | None,
    args: argparse.Namespace,
    settings: AuditSettings,
    checkpoint_file: Path,
    key: bytes,
) -> int:
    engine = async_engine(url)
    now = datetime.now(UTC)
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session, session.begin():
            try:
                if args.command == "activate":
                    result = await baseline.break_glass(
                        session,
                        notebook=str(args.notebook),
                        number=int(args.version),
                        reason=str(args.reason),
                        operator=operator(),
                        now=now,
                    )
                else:
                    result = await baseline.break_glass_stop(
                        session,
                        capability=Capability(args.capability),
                        source_id=str(args.source),
                        reason=str(args.reason),
                        operator=operator(),
                        now=now,
                    )
            except baseline.ActivationError as error:
                _emit({"check": "break-glass", "passed": False, "reason": error.reason})
                return 1
            await session.run_sync(lambda s: _chain(s, settings))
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
            "kind": result.kind.value,
            "connectorId": result.connector_id,
            "version": result.version,
            "fromVersion": result.from_version,
            "activationId": result.activation_id,
            "compiledSha256": result.compiled_sha256,
            "checkpointSeq": seq,
            "checkpointHash": hash_,
        }
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    url = str(args.database_url) if args.database_url else None
    try:
        if args.command == "check":
            return asyncio.run(_check(url, args.repository, bool(args.no_repository)))
        if args.command == "move-tiers":
            return asyncio.run(_move_tiers(url, args.repository))
        settings = AuditSettings()
        checkpoint_file = args.checkpoint_file or settings.checkpoint_file
        if checkpoint_file is None:
            msg = "no checkpoint file: pass --checkpoint-file or set VIBESOAR_AUDIT_CHECKPOINT_FILE"
            raise CliError(msg)
        key = _key(settings)
        return asyncio.run(_break_glass(url, args, settings, Path(checkpoint_file), key))
    except CliError as error:
        sys.stderr.write(f"vs-notebooks: {error}\n")
        return 2
    except (SQLAlchemyError, OSError) as error:
        sys.stderr.write(f"vs-notebooks: {type(error).__name__}\n")
        return 2


def entry() -> None:
    """Console script ``vs-notebooks``."""
    sys.exit(main())


if __name__ == "__main__":
    entry()
