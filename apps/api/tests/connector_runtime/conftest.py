"""Fixtures of the API loader tests.

``definitions/`` holds ADR 0018 section 4's version 1 of ``defender-xdr`` and
``defender-endpoint``; ``scripted/`` its version 2 of ``defender-endpoint``, whose
``endpoint.isolate`` is a script (the API never runs it, K4). CN-013 ships the baseline.
"""

import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

from vibesoar_api import connector_runtime
from vibesoar_connectors_mock import ensure_dev_secrets

HERE = Path(__file__).parent


@pytest.fixture(autouse=True)
def no_active_loader() -> Iterator[None]:
    connector_runtime.activate(None)
    yield
    connector_runtime.activate(None)


@pytest.fixture
def baseline_dir(tmp_path: Path) -> Path:
    root = tmp_path / "connectors"
    shutil.copytree(HERE / "definitions", root)
    return root


@pytest.fixture
def scripted_dir(tmp_path: Path) -> Path:
    """``defender-endpoint`` version 2: a script and its test in the folder."""
    root = tmp_path / "scripted"
    folder = root / "defender-endpoint"
    (folder / "actions").mkdir(parents=True)
    shutil.copy(HERE / "scripted" / "connector.yaml", folder / "connector.yaml")
    script = (HERE / "scripted" / "endpoint_isolate.py.txt").read_bytes()
    (folder / "actions" / "endpoint_isolate.py").write_bytes(script)
    (folder / "actions" / "test_endpoint_isolate.py").write_bytes(b"def test_x() -> None: ...\n")
    return root


@pytest.fixture
def secrets_file(tmp_path: Path) -> Path:
    path = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(path)
    return path
