"""AN-070: the engine is pure (no I/O, standard library and the SDK only), so it runs in
the sandbox and the editor alike; only ``cli.py`` reads and writes files."""

import subprocess
import sys

from knots.lint import MAX_SCRIPT_BYTES

from vibesoar_contracts.connector_content import MAX_SCRIPT_BYTES as CONTRACT_MAX_SCRIPT_BYTES


def test_importing_the_engine_or_the_notebook_never_loads_yaml() -> None:
    """AN-073: only the YAML front end imports a parser, and nothing imports it at import
    time, so the sandbox, which imports knots.lint and knots.notebook, never loads one."""
    probe = "import sys, knots.lint, knots.notebook; sys.exit('yaml' in sys.modules)"
    done = subprocess.run([sys.executable, "-c", probe], check=False)  # noqa: S603 - fixed argv
    assert done.returncode == 0


def test_the_script_limit_is_the_contracts() -> None:
    assert MAX_SCRIPT_BYTES == CONTRACT_MAX_SCRIPT_BYTES
