"""A kernel host on its own, for the isolated stack and operators (NB-014).

    python -m vibesoar_worker.kernels serve --catalog DIR [--report SECONDS]
    python -m vibesoar_worker.kernels tick KERNEL_ID [--operation events] [--since T]

``serve`` runs a host over a directory catalog (``capabilities/<capability>/<stem>.ipynb``)
until SIGTERM or SIGINT, against ``VIBESOAR_DATABASE_URL``, and prints one JSON line per
report: its holder, the kernels it holds and their process ids. ``tick`` sends one tick
through ``kernel_calls`` and prints the outcome without the answer's records. Both refuse
to run unless ``VIBESOAR_KERNELS_ENABLED=true`` (exit 78).
"""

import argparse
import asyncio
import json
import signal
import sys
from pathlib import Path

from knots.protocol import TickOperation

from vibesoar_db.engine import async_engine
from vibesoar_worker.kernels.runtime import build_host, call_tick
from vibesoar_worker.kernels.settings import KernelSettings
from vibesoar_worker.kernels.spec import DirectoryCatalog
from vibesoar_worker.kernels.tick import TickRequest

EXIT_DISABLED = 78


async def serve(catalog: Path, report_seconds: float) -> int:
    engine = async_engine()
    runtime = await build_host(engine, DirectoryCatalog(catalog))
    if runtime is None:
        return EXIT_DISABLED
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)
    host = runtime.host
    try:
        while not stop.is_set():
            running = {k: host.pid(k) for k in host.held()}
            line = {"holder": host.holder, "held": host.held(), "pids": running}
            sys.stdout.write(json.dumps(line, sort_keys=True) + "\n")
            sys.stdout.flush()
            try:
                await asyncio.wait_for(stop.wait(), report_seconds)
            except TimeoutError:
                continue
    finally:
        await runtime.aclose()
        await engine.dispose()
    return 0


async def tick(kernel_id: str, operation: str, since: str | None, timeout: float) -> int:  # noqa: ASYNC109 - the tick's own deadline
    engine = async_engine()
    try:
        outcome = await call_tick(
            engine,
            kernel_id,
            TickRequest(TickOperation(operation), since=since),
            timeout=timeout,
            process="cli:kernels-tick",
        )
    finally:
        await engine.dispose()
    shown = outcome.to_json()
    shown.pop("answer", None)
    sys.stdout.write(json.dumps(shown, sort_keys=True) + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m vibesoar_worker.kernels")
    commands = parser.add_subparsers(dest="command", required=True)
    serving = commands.add_parser("serve")
    serving.add_argument("--catalog", type=Path, required=True)
    serving.add_argument("--report", type=float, default=1.0)
    ticking = commands.add_parser("tick")
    ticking.add_argument("kernel_id")
    ticking.add_argument("--operation", default=TickOperation.EVENTS.value)
    ticking.add_argument("--since", default=None)
    ticking.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args(argv)
    if not KernelSettings().enabled:
        sys.stderr.write("VIBESOAR_KERNELS_ENABLED is not true: no kernel host\n")
        return EXIT_DISABLED
    if args.command == "serve":
        return asyncio.run(serve(args.catalog, args.report))
    return asyncio.run(tick(args.kernel_id, args.operation, args.since, args.timeout))


if __name__ == "__main__":
    raise SystemExit(main())
