"""FT-012, risk 1: a version committed before the move keeps loading after it.

The content repository first holds the shipped ``capabilities/`` in the flat layout of
before the move (every notebook at ``capabilities/<capability>/<stem>.ipynb``), then the
move commit (renames only). Every reader of a version's files reads the notebook of each
kind at the commit from before the move, byte for byte, and at the move commit too:

- the worker's notebook jobs, the Gold and Silver catalogs and the kernel shadows
  (``notebooks.folder.notebook_at``): all 91 shipped notebooks, every kind;
- the flow runtime of the flow kinds (``FlowRunner.files``: Silver, Gold, Decide, Enrich);
- the Bronze and Act loader of PROD (``NotebookRuntime._notebook_file``) and the Act
  script reader (``connectors.scripts.act_notebook_script``).
"""

import hashlib
import os
import shutil
import subprocess
from pathlib import Path
from typing import Final

import pytest
from knots.repository import LocalGitRepository
from sqlalchemy.ext.asyncio import async_sessionmaker

from vibesoar_connector_sdk.broker.seal import SealSink
from vibesoar_connector_sdk.content.layout import (
    notebook_test_file,
    notebooks_on_disk,
    path_of,
    repository_tier_moves,
)
from vibesoar_contracts.connector_content import ConnectorVersionOrigin
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import FlowStage, FlowVersionStatus
from vibesoar_contracts.notebooks import (
    CAPABILITIES_FOLDER,
    NotebookKind,
    kind_of_stem,
    legacy_notebook_path,
    notebook_test_path,
)
from vibesoar_db import models as db
from vibesoar_worker.connectors.notebooks import NotebookRuntime
from vibesoar_worker.connectors.scripts import act_notebook_script
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.store import VersionRef
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.notebooks.folder import notebook_at

ROOT: Final = Path(__file__).resolve().parents[4]
SHIPPED: Final = ROOT / CAPABILITIES_FOLDER
FLOW_KINDS: Final = (
    NotebookKind.SILVER,
    NotebookKind.GOLD,
    NotebookKind.DECIDE,
    NotebookKind.ENRICH,
)


def _git(repo: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(repo),
        "GIT_AUTHOR_NAME": "KNOTS",
        "GIT_AUTHOR_EMAIL": "knots@privatbank.example",
        "GIT_COMMITTER_NAME": "KNOTS",
        "GIT_COMMITTER_EMAIL": "knots@privatbank.example",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(repo), *args],  # noqa: S607 - git from PATH, as the developer runs it
        capture_output=True,
        env=env,
        check=True,
    )
    return done.stdout.decode().strip()


@pytest.fixture(scope="module")
def history(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str, str]:
    """``(repository, commit before the move, the move commit)``."""
    repo = tmp_path_factory.mktemp("tiers") / "content"
    target = repo / CAPABILITIES_FOLDER
    shutil.copytree(SHIPPED, target, ignore=shutil.ignore_patterns("__pycache__"))
    for notebook_id, path in notebooks_on_disk(target):
        capability, stem = notebook_id.split("/")
        path.rename(target / capability / f"{stem}.ipynb")
    for folder in target.glob("*/*"):
        if folder.is_dir() and not any(folder.iterdir()):
            folder.rmdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "capabilities: the flat layout of before FT-012")
    before = _git(repo, "rev-parse", "HEAD")
    listed = _git(repo, "ls-tree", "-r", "--name-only", "HEAD", "--", f"{CAPABILITIES_FOLDER}/")
    for old, new in sorted(repository_tier_moves(listed.splitlines()).items()):
        (repo / new).parent.mkdir(parents=True, exist_ok=True)
        _git(repo, "mv", "--", old, new)
    _git(repo, "commit", "-q", "-m", "capabilities: every notebook in its kind's folder")
    return repo, before, _git(repo, "rev-parse", "HEAD")


def _shipped() -> list[tuple[str, Path]]:
    """The shipped notebooks; AN-032 added ``bronze-taxii-cti``, its requests and
    ``silver-taxii-cti``."""
    found = notebooks_on_disk(SHIPPED)
    assert len(found) == 91
    return found


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


async def test_every_notebook_loads_from_its_commit_before_and_after_the_move(
    history: tuple[Path, str, str],
) -> None:
    repo, before, moved = history
    repository = LocalGitRepository(repo, branch="main")
    assert repository.list_paths(before, f"{CAPABILITIES_FOLDER}/detection")
    kinds: set[NotebookKind] = set()
    for notebook_id, path in _shipped():
        data = path.read_bytes()
        capability, stem = notebook_id.split("/")
        test = (SHIPPED / capability / notebook_test_file(stem)).read_bytes()
        for commit in (before, moved):
            found = await notebook_at(
                repository, commit, notebook_id, notebook_sha256=_sha(data), test_sha256=_sha(test)
            )
            assert found.data == data, notebook_id
        kind = kind_of_stem(stem)
        assert kind is not None
        kinds.add(kind)
    assert kinds == set(NotebookKind)


async def test_the_flow_runtime_reads_a_flow_kind_at_its_commit_before_the_move(
    history: tuple[Path, str, str],
) -> None:
    repo, before, moved = history
    runner = FlowRunner(async_sessionmaker(), LocalGitRepository(repo, branch="main"))
    shown: set[NotebookKind] = set()
    for notebook_id, path in _shipped():
        capability_id, stem = notebook_id.split("/")
        kind = kind_of_stem(stem)
        if kind not in FLOW_KINDS:
            continue
        capability = Capability(capability_id)
        test = (SHIPPED / capability_id / notebook_test_file(stem)).read_bytes()
        for commit in (before, moved):
            ref = VersionRef(
                flow_id=f"{capability_id}--{stem}"[:64],
                version=1,
                commit_sha=commit,
                notebook_sha256=_sha(path.read_bytes()),
                test_sha256=_sha(test),
                stage=FlowStage.NORMALISE,
                source_id=None,
                status=FlowVersionStatus.IN_PROD,
                notebook_path=path_of(capability, stem),
                legacy_notebook_path=legacy_notebook_path(capability, stem),
                test_path=notebook_test_path(capability, stem),
            )
            notebook, found_test = await runner.files(ref)
            assert (notebook, found_test) == (path.read_bytes(), test), notebook_id
        assert kind is not None
        shown.add(kind)
    assert shown == set(FLOW_KINDS)


async def _no_host(runtime: NotebookRuntime) -> KernelHost:
    raise AssertionError(runtime.mode)


def _no_sink() -> SealSink:
    raise AssertionError


async def test_prod_bronze_and_act_notebooks_load_from_a_commit_before_the_move(
    history: tuple[Path, str, str],
) -> None:
    repo, before, _ = history
    runtime = NotebookRuntime(
        mode="prod",
        brokers=lambda compiled: compiled.id,
        sink=_no_sink,
        host=_no_host,
        notebooks_dir=SHIPPED,
        repository=repo,
    )
    shown: set[NotebookKind] = set()
    for notebook_id, path in _shipped():
        capability, stem = notebook_id.split("/")
        kind = kind_of_stem(stem)
        if kind not in (NotebookKind.BRONZE_INTAKE, NotebookKind.BRONZE_REQUESTS, NotebookKind.ACT):
            continue
        row = db.ConnectorVersion(origin=ConnectorVersionOrigin.COMMIT, commit_sha=before)
        data = await runtime._notebook_file(row, capability, stem)
        assert data == path.read_bytes(), notebook_id
        if kind is NotebookKind.ACT:
            script = act_notebook_script(path_of(Capability(capability), stem), data)
            assert script.file_name == f"{stem}.ipynb"
            flat = act_notebook_script(legacy_notebook_path(Capability(capability), stem), data)
            assert flat.code_sha256 == script.code_sha256
        assert kind is not None
        shown.add(kind)
    assert shown == {NotebookKind.BRONZE_INTAKE, NotebookKind.BRONZE_REQUESTS, NotebookKind.ACT}
