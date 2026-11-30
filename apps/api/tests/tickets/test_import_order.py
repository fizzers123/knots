"""No import cycle hides behind an import order (AN-023 follow-up).

``tickets.stubs`` once imported ``vibesoar_api.insider_cases`` at module level. The package's
``__init__`` loads its routes, which reach ``config``, ``activity``, ``portal`` and back into
``identity.service`` while that module is still half initialised: the identity reconciler
(``python -m vibesoar_api.identity``) crashed at start, while the API, the worker and the
test suite, which import in another order, passed.

So each process entry point of the compose files, and each ``vibesoar_api`` subpackage, is
imported **first**, in a fresh interpreter of its own (``python -I``: no ``PYTHON*``
variables, no user site, no working directory on the path). A cycle then fails here,
whatever order the other processes happen to import in.
"""

import pkgutil
import subprocess
import sys
from pathlib import Path

import pytest

import vibesoar_api

PROCESS_OF_ENTRY_POINT = {
    "vibesoar_api.__main__": "api",
    "vibesoar_api.activity.__main__": "activity-consumer",
    "vibesoar_api.identity.__main__": "identity-reconciler",
    "vibesoar_db.cli": "migrate",
    "vibesoar_worker.__main__": "worker",
    "vibesoar_worker.flows.scenarios": "the scenario database secrets step",
}
"""The module behind each ``python -m`` of infra/docker-compose.yml and the images, with the
process it starts. ``migrate`` runs ``vibesoar_db.__main__``, which only calls
``cli.main()``."""

ENTRY_POINTS = tuple(PROCESS_OF_ENTRY_POINT)
"""Each ``__main__`` here starts its process only under ``if __name__ == "__main__"``."""

SUBPACKAGES = tuple(
    sorted(
        f"vibesoar_api.{info.name}"
        for info in pkgutil.iter_modules(vibesoar_api.__path__)
        if info.ispkg
    )
)


def _import_first(module: str, tmp_path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv: this interpreter and a module name
        [sys.executable, "-I", "-c", f"import {module}"],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        timeout=120,
        check=False,
    )


def test_every_subpackage_is_swept() -> None:
    assert len(SUBPACKAGES) > 40
    assert {"vibesoar_api.identity", "vibesoar_api.tickets", "vibesoar_api.insider_cases"} <= set(
        SUBPACKAGES
    )


@pytest.mark.parametrize("module", ENTRY_POINTS + SUBPACKAGES)
def test_imported_first_in_a_fresh_interpreter(module: str, tmp_path: Path) -> None:
    done = _import_first(module, tmp_path)
    assert done.returncode == 0, done.stderr[-2000:]
