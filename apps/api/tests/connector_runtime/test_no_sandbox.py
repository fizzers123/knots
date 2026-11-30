"""ADR 0018 K4, ND6, NB-022: the API never runs a kernel. No module of ``vibesoar_api``
imports the sandbox, the kernel loop, the test harness or the worker, and none starts a
process; importing every module of the API loads none of them either.

The content repository reader the sync uses (``knots.repository``, a ``git`` with a
fixed argv) is a library outside ``vibesoar_api`` and runs no content."""

import json
import subprocess
import sys
from typing import Final

LOADED_NEVER: Final = ("knots.sandbox", "knots.kernel", "knots.harness", "vibesoar_worker")


def test_importing_the_whole_api_loads_no_sandbox_kernel_or_worker() -> None:
    """In a fresh interpreter: every module of ``vibesoar_api`` and the app factory."""
    script = (
        "import importlib, json, pkgutil, sys\n"
        "import vibesoar_api\n"
        "for info in pkgutil.walk_packages(vibesoar_api.__path__, 'vibesoar_api.'):\n"
        "    importlib.import_module(info.name)\n"
        "from vibesoar_api.main import create_app\n"
        "create_app()\n"
        "print(json.dumps(sorted(sys.modules)))\n"
    )
    done = subprocess.run(  # noqa: S603 - the test's own interpreter, a fixed script
        [sys.executable, "-c", script], capture_output=True, check=True, timeout=120
    )
    loaded = json.loads(done.stdout.decode().strip().splitlines()[-1])
    assert "vibesoar_api.connector_runtime.kernel_bridge" in loaded
    leaked = [m for m in loaded if any(m == n or m.startswith(f"{n}.") for n in LOADED_NEVER)]
    assert leaked == []
