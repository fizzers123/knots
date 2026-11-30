"""The default image carries no lakehouse code (LY-T6, LAYERS L11, LY-040).

CI job ``lakehouse:image-packages`` (``.gitlab-ci.yml``) lists the distributions inside the
default and the ``-lakehouse`` image and runs ``scripts/check_image_packages.py`` on them;
these tests prove the check itself, and that the Dockerfile and the workspace leave
``vibesoar-layers-databricks`` out of the default build. No Docker here."""

import importlib.util
import json
import re
import tomllib
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[4]
PACKAGE = "vibesoar-layers-databricks"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "check_image_packages", ROOT / "scripts" / "check_image_packages.py"
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECK = _script()


def _run(tmp_path: Path, installed: list[str], *args: str, lock: str | None = None) -> int:
    listing = tmp_path / "image.json"
    listing.write_text(json.dumps(installed), encoding="utf-8")
    argv = [str(listing), *args]
    if lock is not None:
        lock_file = tmp_path / "requirements-lock.txt"
        lock_file.write_text(lock, encoding="utf-8")
        argv += ["--lock", str(lock_file)]
    result = CHECK.main(argv)
    assert isinstance(result, int)
    return result


LOCK = "httpx==0.28.1 \\\n    ; python_version >= '3.13'\npydantic==2.12.3\n"


def test_the_default_image_fails_when_the_lakehouse_package_is_installed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Any spelling of the optional package's name counts as a leak."""
    clean = ["httpx==0.28.1", "pydantic==2.12.3", "vibesoar-api==0.1.0"]
    assert _run(tmp_path, clean, "--absent", PACKAGE, lock=LOCK) == 0
    leaked = [*clean, "vibesoar_layers_databricks==0.1.0"]
    assert _run(tmp_path, leaked, "--absent", PACKAGE, lock=LOCK) == 1
    assert f"installed but must be absent: {PACKAGE}" in capsys.readouterr().out


def test_the_lakehouse_image_fails_without_the_package(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert _run(tmp_path, ["pydantic==2.12.3"], "--present", PACKAGE) == 1
    assert f"missing: {PACKAGE}" in capsys.readouterr().out
    assert _run(tmp_path, ["pydantic==2.12.3", f"{PACKAGE}==0.1.0"], "--present", PACKAGE) == 0


def test_every_third_party_distribution_must_be_in_the_audited_lock(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    other_version = ["httpx==0.28.2", "pydantic==2.12.3"]
    assert _run(tmp_path, other_version, lock=LOCK) == 1
    unknown = ["httpx==0.28.1", "pydantic==2.12.3", "databricks-sdk==0.70.0"]
    assert _run(tmp_path, unknown, lock=LOCK) == 1
    out = capsys.readouterr().out
    assert "not in the audited lock export: httpx==0.28.2" in out
    assert "not in the audited lock export: databricks-sdk==0.70.0" in out


def test_the_default_build_leaves_the_package_out() -> None:
    dockerfile = (ROOT / "infra" / "docker" / "backend.Dockerfile").read_text(encoding="utf-8")
    assert "ARG KNOTS_LAKEHOUSE=0" in dockerfile
    default = dockerfile.split("else", 1)[1].split("fi", 1)[0]
    assert f"--no-install-package {PACKAGE}" in default
    assert "--group lakehouse" not in default
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["dependency-groups"]["lakehouse"] == [PACKAGE]
    assert "lakehouse" not in project.get("tool", {}).get("uv", {}).get("default-groups", [])
    for app in ("api", "worker", "mockworld"):
        app_project = (ROOT / "apps" / app / "pyproject.toml").read_text(encoding="utf-8")
        assert not re.search(r"vibesoar-layers-databricks", app_project), app


def test_the_ci_job_runs_both_checks() -> None:
    ci = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
    job = ci.split("lakehouse:image-packages:", 1)[1].split("\n\n", 1)[0]
    assert f"image-default.json --absent {PACKAGE} --lock" in job
    assert f"image-lakehouse.json --present {PACKAGE} --lock" in job
