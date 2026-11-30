import importlib
from pathlib import Path

import pytest

from vibesoar_api.discovery import discover_routers, discover_setup_hooks

FEATURE = """
from fastapi import APIRouter

router = APIRouter(prefix="/{name}")
"""


def test_mounts_router_of_each_subpackage_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "fakeapp"
    for name in ("beta", "alpha"):
        (root / name).mkdir(parents=True)
        (root / name / "__init__.py").write_text(FEATURE.format(name=name))
    (root / "helpers").mkdir()
    (root / "helpers" / "__init__.py").write_text("VALUE = 1\n")
    (root / "__init__.py").write_text("")
    (root / "plain.py").write_text("router = 'not a router'\n")
    monkeypatch.syspath_prepend(str(tmp_path))

    routers = discover_routers(importlib.import_module("fakeapp"))

    assert [r.prefix for r in routers] == ["/alpha", "/beta"]


def test_finds_setup_hooks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "hookapp"
    (root / "withhook").mkdir(parents=True)
    (root / "withhook" / "__init__.py").write_text("def setup(app):\n    app.state.hooked = True\n")
    (root / "nohook").mkdir()
    (root / "nohook" / "__init__.py").write_text("")
    (root / "__init__.py").write_text("")
    monkeypatch.syspath_prepend(str(tmp_path))

    hooks = discover_setup_hooks(importlib.import_module("hookapp"))

    assert len(hooks) == 1
