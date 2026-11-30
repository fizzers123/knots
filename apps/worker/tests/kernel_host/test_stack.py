"""The lease on the isolated stack (NB-014, slot 2): two worker processes, each a worker
container of the stack running ``python -m vibesoar_worker.kernels serve`` over the same
catalog, run exactly one kernel per source; killing the holder's container moves its
kernels to the other within the lease's 15 s.

Opt in: it needs a running stack (``apps/worker/src/vibesoar_worker/kernels/README.md``,
"On the isolated stack"). Set ``KNOTS_KERNEL_STACK=knots-nb-2`` (the compose project),
``KNOTS_KERNEL_STACK_ENV`` (its env file) and ``KNOTS_KERNEL_STACK_DB`` (the stack's
database URL as seen from here). Without them the test skips."""

import asyncio
import json
import os
import shutil
import subprocess
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Final

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from vibesoar_db.engine import async_engine

from .conftest import intake

PROJECT: Final = os.environ.get("KNOTS_KERNEL_STACK", "")
ENV_FILE: Final = os.environ.get("KNOTS_KERNEL_STACK_ENV", "")
DATABASE: Final = os.environ.get("KNOTS_KERNEL_STACK_DB", "")
ROOT: Final = Path(__file__).resolve().parents[4]
SOURCES: Final = ("defender-xdr", "sentinel", "fortianalyzer", "dlp-gateway")
KERNELS: Final = sorted(f"intake:{s}" for s in SOURCES)
TTL: Final = 15.0
COUNT_KERNELS: Final = (
    "import os\n"
    "n = 0\n"
    "for pid in filter(str.isdigit, os.listdir('/proc')):\n"
    "    try:\n"
    "        cmd = open(f'/proc/{pid}/cmdline', 'rb').read().split(b'\\0')\n"
    "    except OSError:\n"
    "        continue\n"
    "    n += b'knots.sandbox' in cmd and b'kernel' in cmd\n"
    "print(n)\n"
)

pytestmark = pytest.mark.skipif(
    not (PROJECT and ENV_FILE and DATABASE and shutil.which("docker")),
    reason="the isolated stack of slot 2 is not running (KNOTS_KERNEL_STACK)",
)


def compose(*args: str, check: bool = True) -> str:
    command = [
        "docker",
        "compose",
        "-p",
        PROJECT,
        "-f",
        str(ROOT / "infra/docker-compose.yml"),
        "-f",
        str(ROOT / "e2e/stack/docker-compose.isolated.yml"),
        "--env-file",
        ENV_FILE,
        "--profile",
        "full",
        *args,
    ]
    done = subprocess.run(command, capture_output=True, text=True, check=False, timeout=180)  # noqa: S603 - a fixed compose command
    if check and done.returncode != 0:
        raise AssertionError(f"compose {args[0]} failed: {done.returncode}")
    return done.stdout


def docker(*args: str, check: bool = True) -> str:
    done = subprocess.run(  # noqa: S603 - fixed arguments of this test
        ["docker", *args],  # noqa: S607 - docker from PATH, as compose itself
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if check and done.returncode != 0:
        raise AssertionError(f"docker {args[0]} failed: {done.returncode}")
    return done.stdout


def kernels_in(container: str) -> int:
    return int(docker("exec", container, "python", "-I", "-c", COUNT_KERNELS).strip())


@pytest.fixture
def catalog(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("catalog")
    for source in SOURCES:
        spec = intake(source)
        folder = root / spec.notebook_id.partition("/")[0]
        folder.mkdir(exist_ok=True)
        (folder / spec.file_name).write_bytes(spec.notebook)
    root.chmod(0o755)
    for path in root.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    return root


@pytest.fixture
def workers(catalog: Path) -> Iterator[list[str]]:
    """Two workers; the first one takes every lease before the second starts (the
    defaults: a poll every 5 s)."""
    names = [f"{PROJECT}-kernels-{side}" for side in ("a", "b")]
    try:
        for name in names:
            compose(
                "run",
                "-d",
                "--no-deps",
                "--name",
                name,
                "-e",
                "VIBESOAR_KERNELS_ENABLED=true",
                "-v",
                f"{catalog}:/catalog:ro",
                "worker",
                "python",
                "-m",
                "vibesoar_worker.kernels",
                "serve",
                "--catalog",
                "/catalog",
            )
            time.sleep(2.0)
        yield names
    finally:
        for name in names:
            docker("rm", "-f", name, check=False)


@pytest.fixture
async def engine() -> AsyncIterator[AsyncEngine]:
    built = async_engine(DATABASE)
    yield built
    await built.dispose()


async def live(engine: AsyncEngine) -> dict[str, str]:
    """Kernel id to holder, for every lease with a heartbeat younger than the TTL."""
    async with engine.connect() as connection:
        rows = await connection.execute(
            text(
                "SELECT kernel_id, holder FROM kernel_leases WHERE kernel_id LIKE 'intake:%' "
                "AND heartbeat_at > now() - make_interval(secs => :ttl)"
            ),
            {"ttl": TTL},
        )
        return {str(k): str(h) for k, h in rows}


@pytest.mark.serial
async def test_two_workers_run_one_kernel_per_source_and_the_kernels_move(
    workers: list[str], engine: AsyncEngine
) -> None:
    """The first worker takes every lease: exactly one kernel per source, still so when
    steady."""
    first, second = workers
    began = time.monotonic()
    while True:
        owners = await live(engine)
        counts = {name: kernels_in(name) for name in workers}
        if sorted(owners) == KERNELS and sum(counts.values()) == len(KERNELS):
            break
        assert time.monotonic() - began < 60, "the kernels did not start"
        await asyncio.sleep(0.5)
    assert len(set(owners.values())) == 1
    assert sorted(counts.values()) == [0, len(KERNELS)]
    holder = first if counts[first] else second
    other = second if holder == first else first
    old = next(iter(owners.values()))
    await asyncio.sleep(3.0)
    assert {name: kernels_in(name) for name in workers} == counts

    docker("kill", holder)
    killed = time.monotonic()
    while True:
        owners = await live(engine)
        if (
            sorted(owners) == KERNELS
            and set(owners.values()) != {old}
            and len(set(owners.values())) == 1
            and kernels_in(other) == len(KERNELS)
        ):
            break
        assert time.monotonic() - killed < TTL, "the kernels did not move within 15 s"
        await asyncio.sleep(0.2)
    took = time.monotonic() - killed
    assert took < TTL, took
    out = ROOT / "var" / "nb014-stack.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps({"moved_seconds": round(took, 2), "kernels": len(KERNELS)}))
