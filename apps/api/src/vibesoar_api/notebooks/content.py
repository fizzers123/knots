"""``capabilities/`` at one commit: the folders, read through ``ContentRepository``
(``list_paths``, ``read_path``), checked and compiled with NB-011's folder rules and
compiler, every notebook linted with NB-010's checks, hashed file by file.

What the sync refuses never becomes a version; it is answered as ``NotebookSyncRefused``
(a path and a reason code, never content):

- the folder rules (ND14) and the manifest (``folder_rules``, ``gold_output_outside_contract``);
- a source in two manifests (``source_homed_twice``, NB2): every notebook of the source;
- the file name against the kind (``kind_mismatch``), a Gold output outside the capability's
  contract (``gold_output_outside_contract``), a write in a Bronze notebook
  (``write_in_read_mode``), two declarations of one request name (``request_conflict``);
- the lint of the code (``output_undeclared``, ``input_undeclared``,
  ``request_undeclared``, ``request_name_not_literal``, NB-010);
- a notebook without its test, or whose id does not fit (``folder_rules``).

A compiler refusal (a guardrail, the schema of a declared request) of a notebook that
declares requests is not a sync rule: it is registered as an ``invalid`` version with its
failed checks, as a connector version is (CN-020).
"""

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final

from knots.notebook import Notebook as LintNotebook
from knots.notebook import NotebookError
from knots.repository import ContentRepository, RepositoryError

from vibesoar_api.notebooks.storage import storage_id
from vibesoar_connector_sdk.content.capability import (
    MANIFEST_FILE,
    CapabilityFolder,
    ManifestFile,
    UnreadableFile,
    check_homes,
    notebook_test_file,
    read_capability,
)
from vibesoar_connector_sdk.content.layout import is_tiered
from vibesoar_connector_sdk.content.notebooks import (
    ContentRefusal,
    NotebookCompilation,
    NotebookRefusedError,
)
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import (
    CAPABILITIES_FOLDER,
    MAX_FOLDER_BYTES,
    REQUEST_KINDS,
    SOURCE_KINDS,
    NotebookKind,
    NotebookMeta,
    NotebookRefusal,
    NotebookSyncRefused,
    kind_of_stem,
    notebook_path,
)

NAMESPACES: Final[Mapping[str, frozenset[str]]] = {
    "active-directory": frozenset({"directory"}),
    "entra-id": frozenset({"entra"}),
    "citrix": frozenset({"citrix"}),
}
"""The action namespaces a requests notebook's query kinds need while its source has no
Act notebook yet (NB-011's note; until NB-050). A manifest field would make this data
(recommended contract addition ``SourceManifest.kindNamespaces``)."""

LINT_REFUSALS: Final = frozenset(
    {
        NotebookRefusal.OUTPUT_UNDECLARED,
        NotebookRefusal.INPUT_UNDECLARED,
        NotebookRefusal.REQUEST_UNDECLARED,
        NotebookRefusal.REQUEST_NAME_NOT_LITERAL,
        NotebookRefusal.KIND_MISMATCH,
    }
)
SCENARIOS: Final = "scenarios"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _refused(
    path: str, reason: NotebookRefusal, request_names: tuple[str, ...] = ()
) -> NotebookSyncRefused:
    return NotebookSyncRefused(path=path, reason=reason, request_names=list(request_names))


def as_refused(refusal: ContentRefusal) -> NotebookSyncRefused:
    """A content refusal as the sync answers it: its own reason for a sync rule, else
    ``folder_rules`` at its file (a manifest or notebook the schema refused)."""
    found = refusal.sync_refused()
    if found is not None:
        return found
    file = (
        refusal.file if refusal.file.startswith(f"{CAPABILITIES_FOLDER}/") else CAPABILITIES_FOLDER
    )
    return _refused(file if len(file) <= 200 else CAPABILITIES_FOLDER, NotebookRefusal.FOLDER_RULES)


@dataclass(frozen=True)
class NotebookAt:
    """One notebook of a capability folder at one commit."""

    capability: Capability
    stem: str
    kind: NotebookKind
    data: bytes
    test: bytes | None
    manifest: ManifestFile
    compilation: NotebookCompilation | None
    """``None`` when it was refused or did not compile."""
    refused: tuple[NotebookSyncRefused, ...] = ()
    """Sync rules: the notebook never becomes a version at this commit."""
    invalid: tuple[ContentRefusal, ...] = ()
    """Compiler refusals of a request kind: an ``invalid`` version with its checks."""
    scenarios: Mapping[str, bytes] = field(default_factory=dict)
    """``scenarios/<stem>/`` by path below it (``<id>.yaml``, ``payloads/<name>.json``)."""
    file: str | None = None
    """The file at this commit, in the content repository (FT-012: in its kind's folder,
    or the flat path of a commit from before the move); ``None``: :attr:`path`."""

    @property
    def notebook_id(self) -> str:
        return f"{self.capability.value}/{self.stem}"

    @property
    def path(self) -> str:
        """The notebook's file in its kind's folder (the label of its refusals)."""
        return notebook_path(self.capability, self.stem)

    @property
    def file_path(self) -> str:
        """Where this commit holds it (``flows.repository_path``)."""
        return self.file or self.path

    @property
    def sha256(self) -> str:
        return sha256(self.data)

    @property
    def test_sha256(self) -> str | None:
        return None if self.test is None else sha256(self.test)

    @property
    def meta(self) -> NotebookMeta | None:
        return None if self.compilation is None else self.compilation.meta

    @property
    def source_id(self) -> str | None:
        meta = self.meta
        return None if meta is None else meta.source

    @property
    def requests_sha256(self) -> str | None:
        if self.compilation is None or self.kind not in REQUEST_KINDS:
            return None
        return self.compilation.notebook.requests_sha256

    @property
    def code_sha256(self) -> str | None:
        return None if self.compilation is None else self.compilation.notebook.code_sha256

    @property
    def manifest_sha256(self) -> str:
        """The source's manifest for a request kind (``flow_versions.manifest_sha256``,
        ``NotebookVersion.manifestSha256``), else the folder's ``capability.yaml``."""
        if self.compilation is not None and self.compilation.manifest_sha256 is not None:
            return self.compilation.manifest_sha256
        return self.manifest.sha256

    @property
    def scenario_hashes(self) -> dict[str, str]:
        """Scenario id to the SHA-256 of its file (``scenarios/<stem>/<id>.yaml``)."""
        return {
            name.removesuffix(".yaml"): sha256(data)
            for name, data in sorted(self.scenarios.items())
            if "/" not in name and name.endswith(".yaml")
        }

    @property
    def scenarios_sha256(self) -> str:
        """Of the notebook's scenario files (``scenarios/<stem>/``), path and content."""
        lines = "".join(f"{p}\0{sha256(d)}\n" for p, d in sorted(self.scenarios.items()))
        return sha256(lines.encode())

    @property
    def key(self) -> tuple[str, str | None, str | None, str]:
        """What makes a new version: the notebook, its test, its compiled definition and
        its scenarios (as a connector version's folder hash, CN-011)."""
        compiled = None
        if self.compilation is not None and self.compilation.compilation is not None:
            compiled = self.compilation.compilation.sha256
        return (self.sha256, self.test_sha256, compiled, self.scenarios_sha256)

    @property
    def registrable(self) -> bool:
        return not self.refused


@dataclass(frozen=True)
class Snapshot:
    """``capabilities/`` at one commit."""

    commit: str
    notebooks: Mapping[str, NotebookAt]
    refused: tuple[NotebookSyncRefused, ...]
    """Folder and manifest refusals (no notebook of the folder is registered)."""
    folders: Mapping[Capability, CapabilityFolder]
    tiered: bool = True
    """FT-012: the commit holds notebooks in their kind's folders (the move is done)."""
    unavailable: tuple[UnreadableFile, ...] = ()

    def notebook(self, capability: Capability, stem: str) -> NotebookAt | None:
        return self.notebooks.get(f"{capability.value}/{stem}")

    def all_refused(self) -> list[NotebookSyncRefused]:
        found = list(self.refused)
        for notebook in self.notebooks.values():
            found.extend(notebook.refused)
        return found


def read_files(
    repository: ContentRepository, commit: str
) -> tuple[dict[Capability, dict[str, bytes]], list[NotebookSyncRefused]]:
    """Every file under ``capabilities/<capability>/`` at ``commit``. Files directly in
    ``capabilities/`` (its README and ruff settings, NB-020) are not a folder's. A folder
    that is not a capability, or that cannot be read within its ceiling, is refused."""
    files: dict[Capability, dict[str, bytes]] = {}
    refused: list[NotebookSyncRefused] = []
    broken: set[str] = set()
    sizes: dict[str, int] = {}
    for path in repository.list_paths(commit, CAPABILITIES_FOLDER):
        parts = path.split("/")
        if len(parts) < 3:
            continue
        name = parts[1]
        if name in broken:
            continue
        try:
            capability = Capability(name)
        except ValueError:
            broken.add(name)
            refused.append(_refused(f"{CAPABILITIES_FOLDER}/{name}", NotebookRefusal.FOLDER_RULES))
            continue
        try:
            data = repository.read_path(commit, path)
        except RepositoryError:
            data = None
        sizes[name] = sizes.get(name, 0) + (0 if data is None else len(data))
        if data is None or sizes[name] > MAX_FOLDER_BYTES:
            broken.add(name)
            files.pop(capability, None)
            refused.append(_refused(f"{CAPABILITIES_FOLDER}/{name}", NotebookRefusal.FOLDER_RULES))
            continue
        files.setdefault(capability, {})["/".join(parts[2:])] = data
    return files, refused


def _lint(data: bytes, stem: str) -> list[NotebookRefusal]:
    """NB-010's checks of the code: names its calls use against the declaration."""
    try:
        problems = LintNotebook.parse(data).problems(stem)
    except NotebookError:
        return []
    codes = {r.value: r for r in LINT_REFUSALS}
    return sorted({codes[p.code] for p in problems if p.code in codes})


def snapshot_of(
    commit: str,
    files: Mapping[Capability, Mapping[str, bytes]],
    refused_folders: list[NotebookSyncRefused] | None = None,
    *,
    history: bool = False,
) -> Snapshot:
    """Check, compile and lint the folders (pure, no git). ``history`` reads the commit of a
    version registered before FT-012's move (flat paths read, ``layout``); what the sync
    registers is always read strictly."""
    refused: list[NotebookSyncRefused] = list(refused_folders or [])
    folders: dict[Capability, CapabilityFolder] = {}
    for capability, found in sorted(files.items()):
        try:
            folders[capability] = read_capability(capability, found, history=history)
        except NotebookRefusedError as error:
            refused.extend(
                {as_refused(r).model_dump_json(): as_refused(r) for r in error.refusals}.values()
            )
    twice: set[str] = set()
    for refusal in check_homes(f.manifest for f in folders.values()):
        twice.add(refusal.path.removeprefix("sources."))
        refused.append(as_refused(refusal))
    notebooks: dict[str, NotebookAt] = {}
    for capability, folder in folders.items():
        compiled = folder.compile(namespaces=NAMESPACES)
        by_file: dict[str, list[ContentRefusal]] = {}
        for refusal in compiled.refused:
            by_file.setdefault(refusal.file, []).append(refusal)
        for stem in sorted(folder.stems):
            notebook = _notebook(
                capability, stem, folder, compiled.notebooks.get(stem), by_file, twice
            )
            if notebook is not None:
                notebooks[notebook.notebook_id] = notebook
        known = {notebook_path(capability, s) for s in folder.stems}
        for file, items in by_file.items():
            if file not in known:
                refused.extend(as_refused(r) for r in items)
    return Snapshot(
        commit=commit,
        notebooks=notebooks,
        refused=tuple(refused),
        folders=folders,
        tiered=any(is_tiered(found) for found in files.values()),
    )


def _notebook(
    capability: Capability,
    stem: str,
    folder: CapabilityFolder,
    compilation: NotebookCompilation | None,
    by_file: Mapping[str, list[ContentRefusal]],
    twice: set[str],
) -> NotebookAt | None:
    """``None`` for a stem of no notebook kind: the folder rules exclude it."""
    kind = kind_of_stem(stem)
    if kind is None:
        return None
    path = notebook_path(capability, stem)
    data = folder.notebook(stem)
    test = folder.test(stem)
    refusals = by_file.get(path, [])
    refused: list[NotebookSyncRefused] = []
    invalid: list[ContentRefusal] = []
    for refusal in refusals:
        if isinstance(refusal.reason, NotebookRefusal):
            refused.append(as_refused(refusal))
        elif kind in REQUEST_KINDS:
            invalid.append(refusal)
        else:
            refused.append(_refused(path, NotebookRefusal.FOLDER_RULES))
    if storage_id(capability, stem) is None:
        refused.append(_refused(path, NotebookRefusal.FOLDER_RULES))
    if test is None:
        test_path = f"{CAPABILITIES_FOLDER}/{capability.value}/{notebook_test_file(stem)}"
        refused.append(_refused(test_path, NotebookRefusal.FOLDER_RULES))
    meta = compilation.meta if compilation is not None else None
    if meta is not None and meta.kind in SOURCE_KINDS and meta.source in twice:
        refused.append(_refused(path, NotebookRefusal.SOURCE_HOMED_TWICE))
    if compilation is not None:
        refused.extend(_refused(path, code) for code in _lint(data, stem))
    prefix = f"{SCENARIOS}/{stem}/"
    scenarios = {
        relative.removeprefix(prefix): content
        for relative, content in folder.files.items()
        if relative.startswith(prefix)
    }
    unique = list({r.model_dump_json(): r for r in refused}.values())
    return NotebookAt(
        capability=capability,
        stem=stem,
        kind=kind,
        data=data,
        test=test,
        manifest=folder.manifest,
        compilation=compilation,
        refused=tuple(unique),
        invalid=tuple(invalid),
        scenarios=scenarios,
        file=f"{CAPABILITIES_FOLDER}/{capability.value}/{folder.notebook_files[stem]}",
    )


def read_synced(repository: ContentRepository, commit: str, *, moved: bool) -> Snapshot:
    """A commit the sync registers (FT-012). Until the content has been moved (``moved``:
    an earlier commit of the sync, or this one, holds notebooks in their kind's folders)
    the flat layout reads as before, so an installation keeps syncing until its move; from
    then on every commit is read strictly and a flat notebook is refused (``flat_layout``)."""
    files, refused = read_files(repository, commit)
    strict = moved or any(is_tiered(found) for found in files.values())
    return snapshot_of(commit, files, refused, history=not strict)


def read_snapshot(repository: ContentRepository, commit: str, *, history: bool = False) -> Snapshot:
    """``capabilities/`` at ``commit`` (blocking: call it in a thread). Raises
    ``RepositoryError`` when the repository cannot be listed. ``history`` for the commit of
    a registered version (``snapshot_of``)."""
    files, refused = read_files(repository, commit)
    return snapshot_of(commit, files, refused, history=history)


__all__ = [
    "LINT_REFUSALS",
    "MANIFEST_FILE",
    "NAMESPACES",
    "NotebookAt",
    "Snapshot",
    "as_refused",
    "read_files",
    "read_snapshot",
    "read_synced",
    "sha256",
    "snapshot_of",
]
