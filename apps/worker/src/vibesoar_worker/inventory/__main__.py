"""``vs-inventory sync``: one inventory sync now, in this process.

    uv run vs-inventory sync

Reads the CMDB through the connectors the worker would register (with
``VIBESOAR_DEMO_CONNECTORS=mock`` the ``servicenow-cmdb`` mock of the demo) and writes the
database of ``VIBESOAR_DATABASE_URL`` as a system writer, like the task
``vibesoar.inventory.sync``. ``make demo-reset`` runs it after the seed. Prints counts
only, to stdout. Exit code 0 when the sync wrote (or found nothing to change), 1 otherwise.

The logs (AN-084) are AN-080's value-free JSON lines (``vibesoar_db.logs``) on stderr, so
stdout stays the command's output. They are set up before the worker's modules are
imported, because importing them reads the settings: a mistyped database URL is named by
its part, never by the URL's user, password, host or database name. Called with ``argv``
(from code), the caller's log setup is kept.
"""

import argparse
import asyncio
import sys
from collections.abc import Sequence

from pydantic import SecretStr

from vibesoar_contracts.enums import ContextStatus
from vibesoar_db.engine import async_engine
from vibesoar_db.logs import configure_process_logging, install_loop_handler
from vibesoar_db.rls import system_sessions
from vibesoar_db.settings import DbSettings


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vs-inventory")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("sync", help="copy the CMDB into KNOTS once, now")
    return parser


async def _sync(database_url: SecretStr) -> int:
    from vibesoar_worker import demo
    from vibesoar_worker.actions import runtime as actions_runtime
    from vibesoar_worker.inventory.service import InventorySync

    install_loop_handler(asyncio.get_running_loop())
    demo.install()
    registry = await actions_runtime.build_registry()
    engine = async_engine(database_url.get_secret_value())
    try:
        report = await InventorySync(system_sessions(engine), registry).run()
    finally:
        await engine.dispose()
    sys.stdout.write(
        f"inventory sync: {report.status.value}\tservices {report.services}\t"
        f"instances {report.instances}\thosts {report.hosts}\trejected {report.rejected}\n"
    )
    if report.message is not None:
        sys.stdout.write(f"{report.message}\n")
    return 0 if report.status is ContextStatus.OK else 1


def main(argv: Sequence[str] | None = None) -> int:
    if argv is None:
        configure_process_logging(stream=sys.stderr)
    _parser().parse_args(argv)
    return asyncio.run(_sync(DbSettings().database_url))


if __name__ == "__main__":
    sys.exit(main())
