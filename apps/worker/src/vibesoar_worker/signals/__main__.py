"""``vs-signals`` (or ``python -m vibesoar_worker.signals``): the dashboard's history.

    uv run vs-signals backfill [--days 30]

Writes the history of the simulated sources into the database of ``VIBESOAR_DATABASE_URL``
as a system writer. Idempotent: running it again adds nothing that is already there.
Prints counts per source to stdout, never signal content.

The logs (AN-084) are AN-080's value-free JSON lines (``vibesoar_db.logs``) on stderr, so
stdout stays the command's output. They are set up before the worker's modules are
imported, because importing them reads the settings: a mistyped database URL is named by
its part, a database that refuses by its reason code, never by the URL's user, password,
host or database name. Called with ``argv`` (from code), the caller's log setup is kept.
"""

import argparse
import asyncio
import sys
from collections.abc import Callable, Sequence

from pydantic import SecretStr

from vibesoar_db.engine import async_engine
from vibesoar_db.logs import configure_process_logging, install_loop_handler
from vibesoar_db.rls import system_sessions
from vibesoar_db.settings import DbSettings


def _days_within(max_days: int) -> Callable[[str], int]:
    def days(value: str) -> int:
        try:
            parsed = int(value)
        except ValueError:
            msg = "days must be a whole number"
            raise argparse.ArgumentTypeError(msg) from None
        if not 1 <= parsed <= max_days:
            msg = f"days must be between 1 and {max_days}"
            raise argparse.ArgumentTypeError(msg)
        return parsed

    return days


def _parser(max_days: int) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vs-signals")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("backfill", help="write the signal history of the simulated sources")
    run.add_argument(
        "--days", type=_days_within(max_days), default=30, help=f"1 to {max_days} (default 30)"
    )
    return parser


async def _backfill(days: int, database_url: SecretStr) -> int:
    from vibesoar_worker.signals.backfill import backfill

    install_loop_handler(asyncio.get_running_loop())
    engine = async_engine(database_url.get_secret_value())
    try:
        report = await backfill(system_sessions(engine), days=days)
    finally:
        await engine.dispose()
    for source_id, source in report.sources.items():
        sys.stdout.write(
            f"{source_id}\tstored {source.stored}\talready there {source.refetched}\t"
            f"duplicates {source.duplicates}\trejected {source.rejected}\n"
        )
    sys.stdout.write(f"{report.start.isoformat()} to {report.end.isoformat()}: {report.stored}\n")
    return 0


def _command(argv: Sequence[str] | None) -> int:
    from vibesoar_worker.signals.backfill import MAX_DAYS

    args = _parser(MAX_DAYS).parse_args(argv)
    days: int = args.days
    return asyncio.run(_backfill(days, DbSettings().database_url))


def main(argv: Sequence[str] | None = None) -> int:
    if argv is None:
        configure_process_logging(stream=sys.stderr)
    return _command(argv)


if __name__ == "__main__":
    sys.exit(main())
