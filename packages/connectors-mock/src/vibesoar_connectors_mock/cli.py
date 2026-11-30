"""``vs-sim``: replay a demo scenario into the mock connectors.

    uv run vs-sim list
    uv run vs-sim dev-secrets [--file secrets/dev-secrets.json]
    uv run vs-sim scenario sec-inc-48213 [--speed 60] [--start ISO] [--out FILE]
                                         [--fail tenable=server_error] [--quiet]

The result (alert, events per connector, entities, edges, connector status) is printed
as JSON on stdout and optionally written to ``--out``. Progress goes to stderr.
"""

import argparse
import asyncio
import math
import os
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE
from vibesoar_connectors_mock.base import FailureMode
from vibesoar_connectors_mock.devsecrets import ensure_dev_secrets, ensure_local_keys
from vibesoar_connectors_mock.scenario import SCENARIOS, ScenarioResult, StepRecord, run_scenario
from vibesoar_connectors_mock.suite import build_suite


def _speed(value: str) -> float:
    try:
        speed = float(value)
    except ValueError:
        msg = "speed must be a number"
        raise argparse.ArgumentTypeError(msg) from None
    if speed < 0 or math.isnan(speed) or math.isinf(speed):
        msg = "speed must be 0 (instant) or a positive multiplier"
        raise argparse.ArgumentTypeError(msg)
    return speed


def _start(value: str) -> datetime:
    try:
        start = datetime.fromisoformat(value)
    except ValueError:
        msg = "start must be an ISO 8601 timestamp"
        raise argparse.ArgumentTypeError(msg) from None
    if start.tzinfo is None:
        msg = "start must carry a time zone, for example 2026-10-27T07:31:00+00:00"
        raise argparse.ArgumentTypeError(msg)
    return start


def _failure(value: str) -> tuple[str, FailureMode]:
    connector, _, mode = value.partition("=")
    try:
        return connector, FailureMode(mode)
    except ValueError:
        modes = ", ".join(m.value for m in FailureMode)
        msg = f"expected CONNECTOR=MODE with MODE one of {modes}"
        raise argparse.ArgumentTypeError(msg) from None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vs-sim", description="KNOTS scenario simulator")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="list the scenarios")
    tokens = commands.add_parser(
        "dev-secrets", help="add local-dev-only tokens for the mocks to the dev secrets file"
    )
    tokens.add_argument(
        "--file",
        type=Path,
        default=Path(os.environ.get("VIBESOAR_DEV_SECRETS_FILE", str(DEV_SECRETS_FILE))),
        help="the DevFileSecretsProvider file (default: $VIBESOAR_DEV_SECRETS_FILE or "
        "secrets/dev-secrets.json)",
    )
    run = commands.add_parser("scenario", help="replay a scenario into the mocks")
    run.add_argument("name", help="scenario id, for example sec-inc-48213")
    run.add_argument(
        "--speed",
        type=_speed,
        default=0.0,
        help="time multiplier: 0 instant (default), 1 real time, 60 one minute/s",
    )
    run.add_argument(
        "--start",
        type=_start,
        default=None,
        help="scenario start time (default: so that the replay ends now)",
    )
    run.add_argument("--out", type=Path, default=None, help="also write the result JSON here")
    run.add_argument(
        "--fail",
        type=_failure,
        action="append",
        default=[],
        metavar="CONNECTOR=MODE",
        help="inject a failure into one mock",
    )
    run.add_argument("--quiet", action="store_true", help="no progress on stderr")
    return parser


def _progress(record: StepRecord) -> None:
    minutes, seconds = divmod(int(record.offset_seconds), 60)
    sys.stderr.write(f"+{minutes:02d}:{seconds:02d} [{record.connector_id}] {record.title}\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "list":
        for scenario in SCENARIOS.values():
            sys.stdout.write(f"{scenario.id}\t{scenario.ticket_id}\t{scenario.title}\n")
        return 0
    if args.command == "dev-secrets":
        path: Path = args.file
        try:
            added = ensure_dev_secrets(path)
            keys = ensure_local_keys(path)
        except ValueError as error:
            parser.error(str(error))
        sys.stdout.write(f"{path}: {len(added)} mock token(s) added, values not shown\n")
        sys.stdout.write(f"{path}: {len(keys)} local key(s) added, values not shown\n")
        return 0

    name: str = args.name
    if name not in SCENARIOS:
        parser.error(f"unknown scenario {name!r}; known: {', '.join(sorted(SCENARIOS))}")
    suite = build_suite()
    failures: list[tuple[str, FailureMode]] = args.fail
    for connector_id, mode in failures:
        if connector_id not in suite.ids():
            parser.error(f"unknown connector {connector_id!r}; known: {', '.join(suite.ids())}")
        suite.get(connector_id).inject_failure(mode, hang_seconds=0.01)

    quiet: bool = args.quiet
    result: ScenarioResult = asyncio.run(
        run_scenario(
            name,
            speed=args.speed,
            start=args.start,
            suite=suite,
            on_step=None if quiet else _progress,
        )
    )
    text = result.model_dump_json(indent=2)
    out: Path | None = args.out
    if out is not None:
        out.write_text(text + "\n", encoding="utf-8")
    sys.stdout.write(text + "\n")
    if not quiet:
        sys.stderr.write(
            f"alert {result.alert.id if result.alert else 'missing'}, "
            f"{sum(len(o.events) for o in result.outputs)} events, "
            f"{len(result.entities)} entities, {len(result.edges)} edges, "
            f"degraded: {', '.join(result.degraded) or 'none'}\n"
        )
    return 0 if result.alert is not None else 1


def run() -> None:
    sys.exit(main())
