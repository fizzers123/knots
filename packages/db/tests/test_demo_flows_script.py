"""scripts/demo_flows.py (LV-020): the demo repository carries the scenario tests.

The promotion gate (LV-012, L8) needs every scenario of a version passed for its commit,
so each flow's commit has its ``scenarios/`` and one more commit adds the automation
rules' scenarios (``flows/automations/``). Same input, same commit SHAs.
"""

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[3]


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("demo_flows", ROOT / "scripts" / "demo_flows.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["demo_flows"] = module
    spec.loader.exec_module(module)
    return module


def _tracked(repo: Path) -> list[str]:
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo), "ls-files"],  # noqa: S607 - git from PATH
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.split()


def _log(repo: Path) -> list[str]:
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo), "log", "--format=%H %s"],  # noqa: S607 - git from PATH
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.splitlines()


def test_the_repository_holds_the_flows_scenarios_and_the_automations(tmp_path: Path) -> None:
    demo_flows = _script()
    repo = tmp_path / "flows-repo"
    flows = demo_flows.build_repository(repo, ROOT / "flows")
    files = _tracked(repo)
    assert "defender-xdr" in flows
    assert "flows/defender-xdr/scenarios/credential-stealer.yaml" in files
    assert any(f.startswith("flows/defender-xdr/scenarios/payloads/") for f in files)
    assert any(f.startswith("flows/automations/phishing-purge-reported/scenarios/") for f in files)
    log = _log(repo)
    assert len(log) == len(flows) + 1
    assert log[0].endswith("automations: scenario tests of the automation rules")
    again = tmp_path / "again"
    demo_flows.build_repository(again, ROOT / "flows")
    assert _log(again) == log, "the same flows give the same commits"
