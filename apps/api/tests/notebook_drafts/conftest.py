"""NB-074 test world: NB-015's (``apps/api/tests/notebooks``: a scratch database, a
temporary content repository per test, the people) plus a temporary drafts folder. The
drafts are driven through the API, the versions through NB-015's own sync and deploy
helpers, never rows built by hand.

pytest imports the notebook tests as the package ``notebooks`` (``--import-mode=importlib``,
root ``apps/api/tests``); this conftest registers that package the same way when only
these tests run, so both runs share one module.
"""

import importlib.util
import sys
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI


def _notebooks_package() -> None:
    if "notebooks" in sys.modules:
        return
    folder = Path(__file__).resolve().parents[1] / "notebooks"
    spec = importlib.util.spec_from_file_location(
        "notebooks", folder / "__init__.py", submodule_search_locations=[str(folder)]
    )
    if spec is None or spec.loader is None:  # pragma: no cover - the folder is ours
        msg = "the notebook tests cannot be loaded"
        raise ImportError(msg)
    module = importlib.util.module_from_spec(spec)
    sys.modules["notebooks"] = module
    spec.loader.exec_module(module)


_notebooks_package()

from notebooks.conftest import (  # noqa: E402 after the notebooks package is registered
    app,
    bank_lint_rules,
    baseline_dir,
    caller,
    canaries,
    connector_dir,
    content_settings,
    database_url,
    legacy,
    repo,
    session,
)

from vibesoar_api.notebook_drafts.settings import (  # noqa: E402 after the notebooks package is registered
    NotebookDraftSettings,
    get_draft_settings,
)


@pytest.fixture
def drafts_dir(tmp_path: Path) -> Path:
    path = tmp_path / "drafts"
    path.mkdir()
    return path


@pytest.fixture
async def client(app: FastAPI, drafts_dir: Path) -> AsyncIterator[httpx.AsyncClient]:
    app.dependency_overrides[get_draft_settings] = lambda: NotebookDraftSettings(dir=drafts_dir)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


__all__ = [
    "app",
    "bank_lint_rules",
    "baseline_dir",
    "caller",
    "canaries",
    "client",
    "connector_dir",
    "content_settings",
    "database_url",
    "drafts_dir",
    "legacy",
    "repo",
    "session",
]
