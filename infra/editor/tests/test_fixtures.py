"""The kernel's fixtures backend, in process: the SDK's replay checks, one notebook at a
time, built again when the notebook changes. Pins the private ``knots.testing`` names it
uses (``_MemoryBackend``, ``_default_tick``)."""

import json
import shutil
from collections.abc import Iterator
from pathlib import Path

import knots
import pytest
from knots import _backend
from knots._backend import FlowError, NotebookRefused
from knots_editor import fixtures

EDITOR = Path(__file__).resolve().parents[1]

DETECTION = EDITOR.parents[1] / "capabilities" / "detection"
INTAKE = "bronze/bronze-defender-xdr.ipynb"
"""FT-012: the notebook lies in its kind's folder."""
REQUESTS = "bronze/bronze-defender-endpoint-requests.ipynb"


@pytest.fixture
def folder(tmp_path: Path) -> Iterator[Path]:
    found = tmp_path / "detection"
    (found / "fixtures").mkdir(parents=True)
    shutil.copy(DETECTION / "capability.yaml", found)
    (found / "bronze").mkdir()
    for name in (INTAKE, REQUESTS):
        shutil.copy(DETECTION / name, found / name)
    shutil.copytree(DETECTION / "fixtures" / "defender-xdr", found / "fixtures" / "defender-xdr")
    previous = _backend.install(None)
    try:
        yield found
    finally:
        _backend.install(previous)
        fixtures._installed = None


def test_an_intake_tick_replays_its_fixture(folder: Path) -> None:
    fixtures.install(str(folder))
    fixtures.use(INTAKE)
    assert knots.tick().operation == "events"
    items = knots.fetch("alerts_v2", since=knots.cursor())
    assert items
    assert all(len(i.sha256) == 64 and i.record is not None for i in items)
    with pytest.raises(NotebookRefused, match="request_undeclared"):
        knots.fetch("delete_everything")
    with pytest.raises(NotebookRefused):
        knots.fetch("alerts_v2", since="x", top="'; DROP")
    assert fixtures.result().emitted == []


def test_the_notebook_is_read_again_when_it_changes(folder: Path) -> None:
    fixtures.install(str(folder))
    fixtures.use(INTAKE)
    knots.fetch("alerts_v2")
    path = folder / INTAKE
    notebook = json.loads(path.read_text())
    notebook["metadata"]["knots"]["requests"].pop("alerts_v2")
    path.write_text(json.dumps(notebook))
    with pytest.raises(NotebookRefused, match="request_undeclared"):
        knots.fetch("alerts_v2")


def test_a_query_tick_for_a_requests_notebook(folder: Path) -> None:
    fixtures.install(str(folder))
    fixtures.use(REQUESTS)
    fixtures.query("device", {"deviceId": "LAPTOP-ZH-0412"})
    query = knots.request()
    assert (query.kind, knots.thaw(query.params)) == ("device", {"deviceId": "LAPTOP-ZH-0412"})
    fixtures.reset()
    assert knots.tick().operation == "events"


def test_a_missing_fixture_is_the_replays_error(folder: Path) -> None:
    from knots.connector.testing import ReplayExhausted

    fixtures.install(str(folder))
    fixtures.use(REQUESTS)
    fixtures.query("device")
    with pytest.raises(ReplayExhausted):
        knots.fetch("query")


def test_the_editors_notebook_global_names_the_notebook(
    folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import __main__

    monkeypatch.setattr(__main__, fixtures.NOTEBOOK_GLOBAL, str(folder / INTAKE), raising=False)
    fixtures.install(str(folder))
    assert knots.tick().number == 1


@pytest.mark.parametrize("name", ["/etc/passwd.ipynb", "../other/x.ipynb", "capability.yaml"])
def test_only_notebooks_of_the_folder(folder: Path, name: str) -> None:
    fixtures.install(str(folder))
    fixtures.use(name)
    with pytest.raises(FlowError):
        knots.tick()


def test_without_a_capability_folder_nothing_is_answered(folder: Path) -> None:
    fixtures.install(None)
    fixtures.use(INTAKE)
    with pytest.raises(FlowError, match="capability folder"):
        knots.tick()
    with pytest.raises(NotebookRefused):
        fixtures._editor().action()


def test_without_install_the_helpers_refuse(folder: Path) -> None:
    with pytest.raises(FlowError):
        fixtures.reset()


def test_a_broken_notebook_says_so(folder: Path) -> None:
    (folder / "broken.ipynb").write_text("{}")
    fixtures.install(str(folder))
    fixtures.use("broken.ipynb")
    with pytest.raises(FlowError, match="metadata"):
        knots.tick()
