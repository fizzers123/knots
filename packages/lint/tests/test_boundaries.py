import ast
import re
from typing import Final

from lint_repository import ROOT
from rule_probes import lines, python_findings

from vibesoar_lint import boundaries
from vibesoar_lint.catalog_rules import VL_5
from vibesoar_lint.repository import python_paths

API_MODULE: Final = "apps/api/src/vibesoar_api/connector_runtime/sample.py"
WORKER_MODULE: Final = "apps/worker/src/vibesoar_worker/flows/sample.py"
API_TEST: Final = "apps/api/tests/access/test_sample.py"
MOCK_MODULE: Final = "packages/connectors-mock/src/vibesoar_connectors_mock/sample.py"
ENGINE_MODULE: Final = "packages/knots-sdk/src/knots/lint/_sample.py"
MAKEFILE_TABLES: Final = re.compile(r"^POLICY_TABLE_NAMES := ((?:.*\\\n)*.*)$", re.MULTILINE)


def found(path: str, text: str) -> list[int]:
    return lines(python_findings(boundaries.boundary_findings, path, text))


def test_the_catalog_examples() -> None:
    [bad] = VL_5.bad
    [good] = VL_5.good
    assert found(API_MODULE, bad.text) == [1, 3, 4]
    assert found(API_MODULE, good.text) == []


def test_the_api_never_imports_the_kernel_host() -> None:
    assert found(API_MODULE, "import vibesoar_worker\n") == [1]
    assert found(API_MODULE, "from vibesoar_worker.kernels.runtime import build_host\n") == [1]
    assert (
        found(API_MODULE, "from vibesoar_api.kernel.queue import defer_with_procrastinate\n") == []
    )


def test_only_the_kernel_package_starts_a_host() -> None:
    for starter in (
        "from vibesoar_worker.kernels.runtime import build_host\n",
        "from vibesoar_worker.kernels import runtime\n",
        "import vibesoar_worker.kernels.runtime\n",
    ):
        assert found(WORKER_MODULE, starter) == [1], starter
        for allowed in boundaries.KERNEL_HOST_STARTERS:
            assert found(allowed, starter) == [], allowed
    assert found(WORKER_MODULE, "from vibesoar_worker.kernels.limits import LIMITS\n") == []


def test_the_scan_catches_what_it_looks_for() -> None:
    bad = (
        "import subprocess\nfrom knots.sandbox import Mode\nfrom knots import sandbox\n"
        "import os, asyncio\nos.posix_spawn('x', [], {})\n"
        "async def f() -> None:\n    await asyncio.create_subprocess_exec('x')\n"
    )
    assert found(API_MODULE, bad) == [1, 2, 3, 5, 7]
    probe = ROOT / "apps/api/src/vibesoar_api/connector_runtime/kernel_bridge.py"
    path = probe.relative_to(ROOT).as_posix()
    assert found(path, probe.read_text(encoding="utf-8")) == []


def test_every_process_starter_and_forbidden_module_is_named() -> None:
    for module in boundaries.API_FORBIDDEN_MODULES:
        assert found(API_MODULE, f"import {module}\n") == [1], module
    for call in boundaries.API_FORBIDDEN_CALLS:
        assert found(API_MODULE, f"os.{call}('x')\n") == [1], call
    assert found(API_MODULE, "import multiprocessing.pool\nimport concurrent.futures\n") == [1]


def test_apps_read_the_active_policy_cf_012() -> None:
    multi_line = (
        "from vibesoar_policy.four_eyes import (\n    ApprovalStep,\n    REQUEST_REQUIREMENTS,\n)\n"
    )
    assert found(API_MODULE, multi_line) == [1]
    assert found(API_TEST, multi_line) == [1]
    assert found(API_MODULE, "from vibesoar_policy import BASELINE\n") == [1]
    assert found(API_TEST, "from vibesoar_policy import BASELINE, use_policy\n") == []
    reads = (
        "import vibesoar_policy\nfrom vibesoar_policy import engine\n"
        "import vibesoar_policy.baseline as baseline_module\n"
        "a = engine.RULES\nb = vibesoar_policy.roles.ROLE_ORDER\nc = baseline_module.BASELINE\n"
    )
    assert found(API_MODULE, reads) == [4, 5, 6]
    assert found(API_TEST, reads) == []
    good = "from vibesoar_policy import active_policy\nrules = active_policy().rules\n"
    assert found(API_MODULE, good) == []
    unrelated = "engine = make_engine()\nrows = engine.RULES\n"
    assert found(API_MODULE, unrelated) == []


def test_no_mock_imports_a_network_library() -> None:
    bad = (
        "import httpx\nfrom urllib.request import urlopen\nimport asyncio\n"
        "asyncio.open_connection('h', 1)\n"
    )
    assert found(MOCK_MODULE, bad) == [1, 2, 4]
    for module in boundaries.NETWORK_MODULES:
        assert found(MOCK_MODULE, f"import {module}\n") == [1], module
    assert found(MOCK_MODULE, "from vibesoar_connectors_mock.base import MockConnector\n") == []
    assert found(MOCK_MODULE, "from .base import MockConnector\n") == []


def test_the_engine_does_no_io() -> None:
    bad = "import os\nfrom pathlib import Path\nprint('x')\nopen('f')\neval('1')\n"
    assert found(ENGINE_MODULE, bad) == [1, 2, 3, 4, 5]
    good = "import re\nfrom knots.lint._model import Rule\nfrom ._model import Severity\n"
    assert found(ENGINE_MODULE, good) == []
    assert found("packages/knots-sdk/src/knots/lint/cli.py", bad) == []


def test_the_engine_imports_the_standard_library_and_the_sdk_only() -> None:
    assert found(ENGINE_MODULE, "import yaml\nimport pydantic\n") == [1, 2]
    assert found("packages/knots-sdk/src/knots/lint/_yaml.py", "import yaml\n") == []
    assert found("packages/knots-sdk/src/knots/lint/_yaml.py", "import pydantic\n") == [1]


def test_a_boundary_whose_files_are_gone_is_a_finding() -> None:
    present = {sentinel for boundary in boundaries.BOUNDARIES for sentinel in boundary.sentinels}
    assert boundaries.missing_sentinels(present) == []
    gone = boundaries.missing_sentinels(present - {"apps/api/src/vibesoar_api/main.py"})
    assert [finding.path for finding in gone] == ["apps/api/src/vibesoar_api/main.py"]
    assert all((ROOT / sentinel).is_file() for sentinel in present)


def test_the_tables_are_the_makefile_tables_of_cf_010() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    match = MAKEFILE_TABLES.search(makefile)
    assert match is not None
    assert set(match.group(1).replace("\\", " ").split()) == boundaries.POLICY_TABLES


def test_the_repository_keeps_every_boundary() -> None:
    paths = [
        path for path in python_paths(ROOT) if any(b.applies(path) for b in boundaries.BOUNDARIES)
    ]
    assert len(paths) > 1000
    for path in paths:
        tree = ast.parse((ROOT / path).read_bytes())
        assert boundaries.boundary_findings(path, tree) == [], path
    assert boundaries.missing_sentinels(set(paths)) == []
