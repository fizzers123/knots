"""``vs-mockworld``: run the mock world, or prepare its own credentials.

uv run vs-mockworld serve                 # 127.0.0.1:8010 (VIBESOAR_MOCK_WORLD_HOST/PORT)
uv run vs-mockworld dev-secrets [--file secrets/dev-secrets.json]
                                [--admin-file secrets/mock-world-admin.json]

``dev-secrets`` adds the scenario token to the connectors' file and the admin token to
its own file, and moves a misplaced admin token out of the connectors' file (LR-6). It also
adds the lakehouse principals' client secrets to the connectors' file (LY-030), and the TAXII
reader's and writer's secrets (AN-031, ``taxii-cti/api-token``, ``taxii-cti-publish/api-token``).
"""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

import uvicorn

from vibesoar_connectors_mock import taxii
from vibesoar_mockworld.devsecrets import (
    ensure_lakehouse_secrets,
    ensure_report_key,
    ensure_world_secrets,
)
from vibesoar_mockworld.logs import configure_logging
from vibesoar_mockworld.settings import MockWorldSettings

UVICORN_ACCESS_LOG = False
"""Off: the app logs requests itself, without paths or query strings."""


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vs-mockworld", description="KNOTS mock world")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("serve", help="serve the mock world over HTTP")
    tokens = commands.add_parser(
        "dev-secrets", help="add the local-dev-only scenario and admin tokens, each in its file"
    )
    tokens.add_argument(
        "--file", type=Path, default=None, help="the connectors' file (default: configured)"
    )
    tokens.add_argument(
        "--admin-file", type=Path, default=None, help="the admin token's file (default: configured)"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    settings = MockWorldSettings()
    if args.command == "dev-secrets":
        path: Path = args.file if args.file is not None else settings.dev_secrets_file
        admin: Path = (
            args.admin_file if args.admin_file is not None else settings.admin_secrets_file
        )
        try:
            done = ensure_world_secrets(path, admin)
            lakehouse = ensure_lakehouse_secrets(path)
            report_key = ensure_report_key(path)
            cti = taxii.ensure_secrets(path)
        except ValueError as error:
            parser.error(str(error))
        scenario = "added" if done.scenario_added else "present"
        state = "added" if done.admin_added else "present"
        sys.stdout.write(f"{path}: scenario token {scenario}, values not shown\n")
        if done.admin_removed_from_connectors:
            sys.stdout.write(f"{path}: the misplaced admin token was removed\n")
        sys.stdout.write(f"{admin}: admin token {state}\n")
        sys.stdout.write(
            f"{path}: lakehouse client secrets {'added' if lakehouse else 'present'}\n"
        )
        sys.stdout.write(f"{path}: report key {'added' if report_key else 'present'}\n")
        sys.stdout.write(f"{path}: TAXII secrets {'added' if cti else 'present'}\n")
        return 0
    configure_logging()
    from vibesoar_mockworld.app import create_app

    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        access_log=UVICORN_ACCESS_LOG,
        server_header=False,
        log_config=None,
    )
    return 0


def run() -> None:
    sys.exit(main())
