"""The notebooks of a capability folder as the jobs test them (ND14, NB-011).

A folder is read with NB-011's rules (``read_capability``: the allowed files, sizes, no
links, one home per source) and compiled once (``CapabilityFolder.compile``: the declared
requests of every Bronze, requests and Act notebook with its source's manifest, request
conflicts across the folder). A :class:`NotebookUnderTest` is one notebook that passed,
with what its checks need:

- the notebook and ``tests/test_<stem>.py``, by hash;
- its source's fixtures ``fixtures/<source>/<request>.json``, as the SDK's replays read them
  (``source_fixtures``) and as the connector replay of CN-022 reads them
  (``connector_files``: ``fixtures/<request>.json``);
- its scenarios ``scenarios/<stem>/<id>.yaml`` with ``payloads/``, as a connector scenario
  (``scenarios/<id>.yaml``) or a flow scenario (``flows/<flow id>/scenarios/<id>.yaml``)
  expects them.

Folders come from the working tree (``make notebooks-test``) or from the content
repository at a commit (the jobs). Refusals carry files, schema paths and codes only.
"""

import asyncio
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from knots.notebook import sha256
from knots.repository import ContentRepository, RepositoryError

from vibesoar_connector_sdk.content.capability import (
    CapabilityFolder,
    notebook_test_file,
    read_capability,
    read_capability_directory,
)
from vibesoar_connector_sdk.content.notebooks import (
    ContentRefusal,
    NotebookCompilation,
    NotebookRefusedError,
)
from vibesoar_connector_sdk.plan import CompiledDefinition, ScriptImplementation
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import (
    CAPABILITIES_FOLDER,
    REQUEST_KINDS,
    NotebookKind,
    NotebookMeta,
)

SOURCE_NAMESPACES: Final[Mapping[str, frozenset[str]]] = {
    "active-directory": frozenset({"directory"}),
    "entra-id": frozenset({"entra"}),
    "citrix": frozenset({"citrix"}),
}
"""The action namespaces a source's query kinds resolve in while it has no Act notebook
yet (NB-011: ``user`` and ``sessions`` are ambiguous by name), until NB-050."""
FILES_UNAVAILABLE: Final = "files_unavailable"
HASH_MISMATCH: Final = "hash_mismatch"
REFUSED: Final = "notebook_refused"
NOT_FOUND: Final = "notebook_missing"
_FIXTURE: Final = re.compile(r"^fixtures/([a-z][a-z0-9_-]{1,63})/([a-z][a-z0-9_]{0,63})\.json$")


class NotebookFilesError(Exception):
    """The files cannot be tested: ``code`` says why, ``refusals`` the folder's refusals."""

    def __init__(self, code: str, refusals: tuple[ContentRefusal, ...] = ()) -> None:
        super().__init__(code)
        self.code = code
        self.refusals = refusals


@dataclass(frozen=True)
class NotebookUnderTest:
    """One notebook of a checked, compiled capability folder."""

    folder: CapabilityFolder
    compilation: NotebookCompilation

    @property
    def capability(self) -> Capability:
        return self.folder.capability

    @property
    def stem(self) -> str:
        return self.compilation.notebook.stem

    @property
    def meta(self) -> NotebookMeta:
        return self.compilation.meta

    @property
    def kind(self) -> NotebookKind:
        return self.compilation.kind

    @property
    def notebook_id(self) -> str:
        return self.compilation.notebook_id

    @property
    def file(self) -> str:
        """The notebook's name in the flat copy its test runs in (``<stem>.ipynb``,
        ``layout.flat_test_copy``), wherever the folder holds it (FT-012)."""
        return f"{self.stem}.ipynb"

    @property
    def data(self) -> bytes:
        return self.folder.notebook(self.stem)

    @property
    def sha256(self) -> str:
        return self.compilation.notebook.sha256

    @property
    def test_file(self) -> str:
        return notebook_test_file(self.stem)

    @property
    def test(self) -> bytes | None:
        return self.folder.test(self.stem)

    @property
    def test_sha256(self) -> str | None:
        return None if self.test is None else sha256(self.test)

    @property
    def declares_requests(self) -> bool:
        return self.kind in REQUEST_KINDS

    @property
    def compiled(self) -> CompiledDefinition | None:
        return self.compilation.compiled

    def source_fixtures(self) -> dict[str, bytes]:
        """``fixtures/<source>/<request>.json`` of the notebook's source, as in the folder."""
        source = self.meta.source
        return {
            path: data
            for path, data in self.folder.files.items()
            if (m := _FIXTURE.match(path)) is not None and m.group(1) == source
        }

    def connector_files(self) -> dict[str, bytes]:
        """The files CN-022's replay and checks read, in a connector folder's layout:
        ``fixtures/<request>.json`` and the notebook's ``scenarios/<id>.yaml``."""
        found: dict[str, bytes] = {}
        for path, data in self.source_fixtures().items():
            match = _FIXTURE.match(path)
            if match is not None:
                found[f"fixtures/{match.group(2)}.json"] = data
        for path, data in self.scenario_files().items():
            if "/" not in path:
                found[f"scenarios/{path}"] = data
        found.update(self.act_script_files())
        return found

    def act_script_files(self) -> dict[str, bytes]:
        """An Act notebook in script form (NB-050): the notebook itself under its compiled
        script path (``actions/<action>.py``) and its test as the script's test, so the
        jobs carry it and ``connectors.scripts`` runs it as a notebook (the code hash
        decides). Empty for any other notebook, and for a declarative Act notebook."""
        plan = self.compiled.connector if self.compiled is not None else None
        action = self.meta.action
        if self.kind is not NotebookKind.ACT or plan is None or action is None:
            return {}
        if not isinstance(plan.actions.get(action), ScriptImplementation):
            return {}
        module = action.replace(".", "_")
        found = {f"actions/{module}.py": self.data}
        if self.test is not None:
            found[f"actions/test_{module}.py"] = self.test
        return found

    def scenario_files(self) -> dict[str, bytes]:
        """``scenarios/<stem>/`` of the notebook, by path inside it (``<id>.yaml``,
        ``payloads/<name>.json``)."""
        prefix = f"scenarios/{self.stem}/"
        return {
            path.removeprefix(prefix): data
            for path, data in self.folder.files.items()
            if path.startswith(prefix)
        }


def folder_path(capability: Capability) -> str:
    return f"{CAPABILITIES_FOLDER}/{capability.value}"


def compile_folder(
    folder: CapabilityFolder,
) -> tuple[list[NotebookUnderTest], list[ContentRefusal]]:
    """Every notebook of ``folder`` that compiles, and the refusals of the others."""
    compiled = folder.compile(namespaces=SOURCE_NAMESPACES)
    found = [
        NotebookUnderTest(folder, compiled.notebooks[stem]) for stem in sorted(compiled.notebooks)
    ]
    return found, list(compiled.refused)


def notebook_of(folder: CapabilityFolder, stem: str) -> NotebookUnderTest:
    """The notebook ``stem`` of ``folder``; raises with its refusals when it is refused."""
    notebooks, refusals = compile_folder(folder)
    for notebook in notebooks:
        if notebook.stem == stem:
            return notebook
    mine = tuple(r for r in refusals if r.file.endswith(f"/{stem}.ipynb"))
    raise NotebookFilesError(REFUSED if mine else NOT_FOUND, mine)


def read_directory(directory: Path) -> CapabilityFolder:
    """``capabilities/<capability>/`` of a working tree; raises ``NotebookFilesError``."""
    try:
        return read_capability_directory(directory)
    except NotebookRefusedError as error:
        raise NotebookFilesError(REFUSED, error.refusals) from None
    except OSError:
        raise NotebookFilesError(FILES_UNAVAILABLE) from None


def _read_commit(
    repository: ContentRepository, commit: str, capability: Capability
) -> dict[str, bytes]:
    folder = folder_path(capability)
    prefix = f"{folder}/"
    paths = repository.list_paths(commit, folder)
    return {p.removeprefix(prefix): repository.read_path(commit, p) for p in paths}


async def read_commit(
    repository: ContentRepository, commit: str, capability: Capability
) -> CapabilityFolder:
    """The capability folder at ``commit`` of the content repository (never a working copy):
    the commit of a registered version, read as it is, before or after FT-012's move
    (``history``)."""
    try:
        files = await asyncio.to_thread(_read_commit, repository, commit, capability)
    except (RepositoryError, OSError):
        raise NotebookFilesError(FILES_UNAVAILABLE) from None
    try:
        return read_capability(capability, files, history=True)
    except NotebookRefusedError as error:
        raise NotebookFilesError(REFUSED, error.refusals) from None


async def notebook_at(
    repository: ContentRepository,
    commit: str,
    notebook_id: str,
    *,
    notebook_sha256: str,
    test_sha256: str | None = None,
) -> NotebookUnderTest:
    """The notebook ``<capability>/<stem>`` at ``commit``, both hashes checked against the
    ones registered for the version (fail closed: ``hash_mismatch``)."""
    capability_id, _, stem = notebook_id.partition("/")
    try:
        capability = Capability(capability_id)
    except ValueError:
        raise NotebookFilesError(NOT_FOUND) from None
    found = notebook_of(await read_commit(repository, commit, capability), stem)
    if found.sha256 != notebook_sha256:
        raise NotebookFilesError(HASH_MISMATCH)
    if test_sha256 is not None and found.test_sha256 != test_sha256:
        raise NotebookFilesError(HASH_MISMATCH)
    return found


def working_tree(
    root: Path,
) -> tuple[list[NotebookUnderTest], list[tuple[str, NotebookFilesError]]]:
    """Every notebook under ``root`` (``capabilities/``) and every folder or notebook that
    is refused, by content path. A missing ``root`` has no notebooks."""
    notebooks: list[NotebookUnderTest] = []
    refused: list[tuple[str, NotebookFilesError]] = []
    if not root.is_dir():
        return notebooks, refused
    for directory in sorted(p for p in root.iterdir() if p.is_dir() and not p.is_symlink()):
        label = f"{CAPABILITIES_FOLDER}/{directory.name}"
        try:
            folder = read_directory(directory)
        except NotebookFilesError as error:
            refused.append((label, error))
            continue
        found, refusals = compile_folder(folder)
        notebooks.extend(found)
        for file in sorted({r.file for r in refusals}):
            mine = tuple(r for r in refusals if r.file == file)
            refused.append((file, NotebookFilesError(REFUSED, mine)))
    return notebooks, refused


__all__ = [
    "FILES_UNAVAILABLE",
    "HASH_MISMATCH",
    "SOURCE_NAMESPACES",
    "NotebookFilesError",
    "NotebookUnderTest",
    "compile_folder",
    "folder_path",
    "notebook_at",
    "notebook_of",
    "read_commit",
    "read_directory",
    "working_tree",
]
