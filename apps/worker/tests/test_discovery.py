import importlib
from pathlib import Path

import pytest

from vibesoar_worker.discovery import discover_task_modules


def test_lists_subpackages_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "fakeworker"
    for name in ("zeta", "alpha"):
        (root / name).mkdir(parents=True)
        (root / name / "__init__.py").write_text("")
    (root / "__init__.py").write_text("")
    (root / "settings.py").write_text("")
    monkeypatch.syspath_prepend(str(tmp_path))

    names = discover_task_modules(importlib.import_module("fakeworker"))

    assert names == ["fakeworker.alpha", "fakeworker.zeta"]
