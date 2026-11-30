"""``vs-layers``: seals, statistics, conformance and decommissioning (ADR 0019, LY-022).

- ``vs-layers verify --from <iso> --to <iso> [--source <id>]...``: every seal of the
  window, each row re-hashed and each hour's count and root compared with its seal. Each
  failed hour writes one ``bronze.integrity_failed`` audit record. Exit 1 if any failed.
- ``vs-layers stats [--from <iso>] [--to <iso>]``: Bronze counts per source and UTC day
  (``bronze_stats()``; default the last 7 days).
- ``vs-layers conformance --backend <id> [--case <case>]... [--environment ci|deployment]
  [--output <file>]``: runs the suite against the backend's harness. With every case, it
  writes the report, signed with the deployment's report key (LY-040,
  ``VIBESOAR_LAYERS_REPORT_KEY_REF``, never the audit checkpoint key), as the JSON body of
  ``uploadConformanceReport``. The local part of the run is one transaction that is
  rolled back: the deployment keeps nothing of it. Exit 1 if a case failed.
- ``vs-layers decommission --backend <id>``: for a deactivated external backend, the
  final purge (``purge`` up to now), the statements that purge it, and the count of rows
  it still holds, as evidence: one ``layers.decommissioned`` audit record. Exit 1 unless
  the count is 0.

Output is JSON lines with ids, counts, hashes and codes only, never a value. Exit codes:
0 success, 1 a check failed, 2 usage, configuration or connection error.
"""

import argparse
import asyncio
import getpass
import json
import re
import sys
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from pydantic import JsonValue
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from vibesoar_connector_sdk.errors import SecretNotFoundError
from vibesoar_contracts.layers import (
    AUDIT_DECOMMISSIONED,
    BUILTIN_BACKEND,
    MAX_STATS_DAYS,
    BronzeStatsDay,
    ConformanceCase,
    ConformanceEnvironment,
    LayerBackendActivationKind,
)
from vibesoar_db.engine import async_engine
from vibesoar_db.models import LayerBackendActivation, OutboxEvent
from vibesoar_db.rls import APP_ROLE, apply_system_scope
from vibesoar_layers.conformance.adapters import AdapterFinder, adapter_sha256, find_adapter
from vibesoar_layers.conformance.builtin import rolled_back
from vibesoar_layers.conformance.key import report_key
from vibesoar_layers.conformance.report import signed_upload
from vibesoar_layers.conformance.suite import run_suite
from vibesoar_layers.seals import verify
from vibesoar_layers.settings import BronzeSettingsError, load_settings

_BACKEND = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
_LOGIN = re.compile(r"[^a-z0-9._-]")
STATS_DAYS: Final = 7
AGGREGATE: Final = "layer_backend"

KeyLoader = Callable[[], Awaitable[bytes]]
EngineFactory = Callable[[str | None], AsyncEngine]


class CliError(Exception):
    """Ends the run with exit code 2 and a one-line message (never a value)."""


def _emit(line: dict[str, JsonValue]) -> None:
    sys.stdout.write(json.dumps(line, sort_keys=True) + "\n")


def operator() -> str:
    """``os:<login>`` of whoever runs the tool, as ``vs-audit`` records it."""
    login = _LOGIN.sub("-", getpass.getuser().lower())[:60] or "unknown"
    return f"os:{login}"


def _backend(value: str) -> str:
    if not _BACKEND.match(value):
        msg = "a backend id is lower case letters, digits, '-' and '_'"
        raise argparse.ArgumentTypeError(msg)
    return value


def _moment(value: str) -> datetime:
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        msg = "an ISO 8601 date or time, for example 2026-11-01T00:00:00Z"
        raise argparse.ArgumentTypeError(msg) from None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vs-layers")
    parser.add_argument(
        "--database-url",
        help="defaults to VIBESOAR_DATABASE_URL; prefer the environment, URLs may hold passwords",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("verify", help="verify the seals of a window")
    check.add_argument("--from", dest="start", type=_moment, required=True)
    check.add_argument("--to", dest="end", type=_moment, required=True)
    check.add_argument("--source", action="append", default=None, help="repeatable")
    stats = sub.add_parser("stats", help="Bronze counts per source and UTC day")
    stats.add_argument("--from", dest="start", type=_moment)
    stats.add_argument("--to", dest="end", type=_moment)
    conformance = sub.add_parser("conformance", help="run the conformance suite, sign a report")
    conformance.add_argument("--backend", type=_backend, required=True)
    conformance.add_argument(
        "--case",
        action="append",
        choices=[c.value for c in ConformanceCase],
        help="run only these cases (repeatable); no report is written then",
    )
    conformance.add_argument(
        "--environment",
        choices=[e.value for e in ConformanceEnvironment],
        default=ConformanceEnvironment.DEPLOYMENT.value,
    )
    conformance.add_argument("--output", type=Path, help="the report file (default stdout)")
    decommission = sub.add_parser("decommission", help="purge a deactivated backend, as evidence")
    decommission.add_argument("--backend", type=_backend, required=True)
    return parser


async def signing_key() -> bytes:
    """The deployment's report key, from the secrets provider (LY-040,
    ``VIBESOAR_LAYERS_REPORT_KEY_REF``); never the audit checkpoint key."""
    try:
        return await report_key()
    except (SecretNotFoundError, ValueError, OSError) as error:
        msg = f"report key not usable: {type(error).__name__}"
        raise CliError(msg) from None


def _write_private(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o600)


async def _verify(engine: AsyncEngine, args: argparse.Namespace) -> int:
    start: datetime = args.start
    end: datetime = args.end
    if end <= start:
        msg = "--to must be after --from"
        raise CliError(msg)
    sources = list(args.source) if args.source else None
    async with engine.connect() as connection, connection.begin():
        await connection.execute(text(f"SET LOCAL ROLE {APP_ROLE}"))
        async with AsyncSession(bind=connection, expire_on_commit=False) as session:
            await apply_system_scope(session)
            report = await verify(session, start, end, sources=sources, settings=load_settings())
            await session.flush()
    for hour in report.hours:
        if hour.check is not None:
            _emit(
                {
                    "sourceId": hour.source_id,
                    "hour": hour.hour.isoformat(),
                    "status": hour.status.value,
                    "check": hour.check.value,
                }
            )
    _emit(
        {
            "check": "verify",
            "passed": report.ok,
            "intact": report.intact,
            "failed": report.failed,
            "purged": report.purged,
        }
    )
    return 0 if report.ok else 1


async def _stats(engine: AsyncEngine, args: argparse.Namespace) -> int:
    end: datetime = args.end or datetime.now(UTC)
    start: datetime = args.start or end - timedelta(days=STATS_DAYS)
    if end <= start or end - start > timedelta(days=MAX_STATS_DAYS):
        msg = f"the window is positive and at most {MAX_STATS_DAYS} days"
        raise CliError(msg)
    async with engine.connect() as connection, connection.begin():
        await connection.execute(text(f"SET LOCAL ROLE {APP_ROLE}"))
        rows = (
            await connection.execute(
                text(
                    "SELECT source_id, day, items, emitted, ignored, rejected, duplicate, "
                    "bytes, dropped_budget FROM bronze_stats(:start, :end)"
                ),
                {"start": start, "end": end},
            )
        ).all()
    total = 0
    for source_id, day, items, emitted, ignored, rejected, duplicate, size, dropped in rows:
        row = BronzeStatsDay(
            source_id=source_id,
            day=day,
            items=items,
            emitted=emitted,
            ignored=ignored,
            rejected=rejected,
            duplicate=duplicate,
            bytes=size,
            dropped_budget=dropped,
        )
        total += row.items
        _emit(row.model_dump(mode="json", by_alias=True))
    _emit({"check": "stats", "from": start.isoformat(), "to": end.isoformat(), "items": total})
    return 0


async def _conformance(
    engine: AsyncEngine,
    args: argparse.Namespace,
    key_loader: KeyLoader,
    adapters: AdapterFinder,
) -> int:
    backend_id = str(args.backend)
    adapter = adapters(backend_id)
    if adapter is None:
        msg = f"backend {backend_id} is not installed"
        raise CliError(msg)
    cases = {ConformanceCase(c) for c in args.case} if args.case else None
    key = None if cases is not None else await key_loader()
    ran_at = datetime.now(UTC)
    async with rolled_back(engine) as sessions:
        run = await run_suite(adapter.harness(sessions), cases=cases, now=ran_at)
    for result in run.results:
        _emit(result.model_dump(mode="json", by_alias=True))
    if key is not None:
        upload = signed_upload(
            key,
            backend_id=backend_id,
            adapter_version=adapter.version,
            configuration_sha256=adapter_sha256(adapter),
            environment=ConformanceEnvironment(args.environment),
            cases=run.results,
            ran_at=ran_at,
        )
        body = upload.model_dump_json(by_alias=True) + "\n"
        if args.output is not None:
            await asyncio.to_thread(_write_private, Path(args.output), body)
        else:
            sys.stdout.write(body)
    _emit(
        {
            "check": "conformance",
            "backendId": backend_id,
            "adapterVersion": adapter.version,
            "configurationSha256": adapter_sha256(adapter),
            "passed": run.passed,
            "failed": [c.value for c in run.failed()],
            "signed": key is not None,
        }
    )
    return 0 if run.passed else 1


async def _active(engine: AsyncEngine, backend_id: str) -> bool:
    async with engine.connect() as connection, connection.begin():
        await connection.execute(text(f"SET LOCAL ROLE {APP_ROLE}"))
        kind = await connection.scalar(
            select(LayerBackendActivation.kind)
            .where(LayerBackendActivation.backend_id == backend_id)
            .order_by(LayerBackendActivation.at.desc(), LayerBackendActivation.id.desc())
            .limit(1)
        )
    return kind is LayerBackendActivationKind.ACTIVATE


async def _decommission(
    engine: AsyncEngine, args: argparse.Namespace, adapters: AdapterFinder
) -> int:
    backend_id = str(args.backend)
    if backend_id == BUILTIN_BACKEND:
        msg = "the built-in backend is never decommissioned"
        raise CliError(msg)
    if await _active(engine, backend_id):
        _emit({"check": "decommission", "passed": False, "reason": "still_active"})
        return 1
    adapter = adapters(backend_id)
    if adapter is None:
        msg = f"backend {backend_id} is not installed"
        raise CliError(msg)
    now = datetime.now(UTC)
    backend = adapter.backend(async_sessionmaker(engine, expire_on_commit=False))
    purged = await backend.purge(now)
    remaining = await adapter.remaining(backend)
    statements = list(adapter.purge_statements())
    evidence: dict[str, JsonValue] = {
        "backendId": backend_id,
        "adapterVersion": adapter.version,
        "configurationSha256": adapter_sha256(adapter),
        "statements": list(statements),
        "purged": purged.purged,
        "remaining": remaining,
        "operator": operator(),
        "at": now.isoformat(),
    }
    async with engine.connect() as connection, connection.begin():
        await connection.execute(text(f"SET LOCAL ROLE {APP_ROLE}"))
        async with AsyncSession(bind=connection) as session:
            session.add(
                OutboxEvent(
                    event_type=AUDIT_DECOMMISSIONED,
                    aggregate_type=AGGREGATE,
                    aggregate_id=backend_id,
                    actor_id=None,
                    payload=evidence,
                )
            )
            await session.flush()
    _emit({"check": "decommission", "passed": remaining == 0, **evidence})
    return 0 if remaining == 0 else 1


async def _run(
    args: argparse.Namespace,
    url: str | None,
    key_loader: KeyLoader,
    adapters: AdapterFinder,
    engines: EngineFactory,
) -> int:
    engine = engines(url)
    try:
        if args.command == "verify":
            return await _verify(engine, args)
        if args.command == "stats":
            return await _stats(engine, args)
        if args.command == "conformance":
            return await _conformance(engine, args, key_loader, adapters)
        return await _decommission(engine, args, adapters)
    finally:
        await engine.dispose()


def main(
    argv: Sequence[str] | None = None,
    *,
    key_loader: KeyLoader = signing_key,
    adapters: AdapterFinder = find_adapter,
    engines: EngineFactory = async_engine,
) -> int:
    args = _parser().parse_args(argv)
    url = str(args.database_url) if args.database_url else None
    try:
        return asyncio.run(_run(args, url, key_loader, adapters, engines))
    except (CliError, BronzeSettingsError) as error:
        sys.stderr.write(f"vs-layers: {error}\n")
        return 2
    except (SQLAlchemyError, OSError) as error:
        sys.stderr.write(f"vs-layers: {type(error).__name__}\n")
        return 2


def entry() -> None:
    """Console script ``vs-layers``."""
    sys.exit(main())


if __name__ == "__main__":
    entry()
