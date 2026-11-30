"""A capability folder, ``capabilities/<capability>/`` (ADR 0021 section 2, ND1, ND14,
NB-011): its files, its ``capability.yaml`` and the compile of every notebook in it.

```
capabilities/<capability>/
  capability.yaml                          # at most 256 KiB: owner, datasets, sources.<id>
  <folder>/<stem>.ipynb                    # at most 2 MiB each; the prefix says the kind,
                                           # the kind the folder (FT-012, ``layout``)
  tests/test_<stem with _>.py              # one per notebook (a Python module name)
  scenarios/<stem>/<id>.yaml               # a notebook's scenarios
  scenarios/<stem>/payloads/<name>.json
  fixtures/<source>/<request>.json         # synthetic responses of a home source
  automations/<rule>/scenarios/...         # orchestration only: the automation rules'
```

At most 8 MiB in all. A notebook at the flat path of before FT-012 (``flat_layout``) or in
another kind's folder (``wrong_tier_folder``) is refused as ``folder_rules`` (``layout``;
the commit of a version registered before the move is read with ``history=True``). Any
other file or folder, a symbolic link, a file that is not
UTF-8, a test or scenario of no notebook of the folder and a fixture of no source of the
manifest are refused (``folder_rules``, with the precise reason as ``detail``). A source has
one home across all capabilities (``source_homed_twice``, ``check_homes``), and two
notebooks of one source that declare one request name differently are both refused
(``request_conflict``, ND1).

``read_capability`` checks the files and the manifest and raises; ``CapabilityFolder.
compile`` compiles every notebook and returns the ones that passed with the refusals of
the others, so a sync registers what it can (NB-015).
"""

import contextlib
import dataclasses
import hashlib
import json
import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from vibesoar_connector_sdk.content.compiler import validation_refusals
from vibesoar_connector_sdk.content.folder import folder_sha256
from vibesoar_connector_sdk.content.guardrails import DEFAULT_KINDS, KindRegistry
from vibesoar_connector_sdk.content.layout import NotebookLocation, file_of, locate, notebook_files
from vibesoar_connector_sdk.content.layout import notebook_test_file as notebook_test_file
from vibesoar_connector_sdk.content.notebooks import (
    ContentRefusal,
    Findings,
    NotebookCompilation,
    NotebookFile,
    NotebookRefusedError,
    SourceDeclaration,
    canonical_hash,
    compile_notebook,
    contract_hidden_keys,
    read_notebook,
)
from vibesoar_connector_sdk.content.refusals import (
    ROOT_PATH,
    DefinitionRefusedError,
    RefusalReason,
    schema_path,
)
from vibesoar_connector_sdk.content.safe_yaml import load_yaml
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.connector_content import CODE_CONNECTORS
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.ids import NOTEBOOK_STEM_PATTERN
from vibesoar_contracts.notebooks import (
    CAPABILITIES_FOLDER,
    MAX_FOLDER_BYTES,
    MAX_MANIFEST_BYTES,
    MAX_NOTEBOOK_BYTES,
    SOURCE_KINDS,
    CapabilityManifest,
    NotebookKind,
    NotebookRefusal,
)

MANIFEST_FILE = "capability.yaml"
_ID = r"[a-z0-9][a-z0-9_-]{0,99}"
_SOURCE = r"[a-z][a-z0-9_-]{1,63}"
_TEST = re.compile(r"^tests/test_([a-z][a-z0-9_]{0,99})\.py$")
_SCENARIO = re.compile(rf"^scenarios/({NOTEBOOK_STEM_PATTERN})/({_ID}\.yaml|payloads/{_ID}\.json)$")
_FIXTURE = re.compile(rf"^fixtures/({_SOURCE})/[a-z][a-z0-9_]{{0,63}}\.json$")
_SCENARIO_FOLDER = re.compile(rf"^scenarios/({NOTEBOOK_STEM_PATTERN})$")
_AUTOMATION = re.compile(rf"^automations/{_SOURCE}/scenarios/({_ID}\.yaml|payloads/{_ID}\.json)$")


def _folder(capability: Capability) -> str:
    return f"{CAPABILITIES_FOLDER}/{capability.value}"


def _file_path(relative: str) -> str:
    return schema_path("files", *relative.split("/"))


@dataclass(frozen=True)
class ManifestFile:
    """A checked ``capability.yaml``."""

    capability: Capability
    manifest: CapabilityManifest
    raw: Mapping[str, JsonValue]
    """As written: each source's auth, headers, base paths and limits are compiled from here."""
    sha256: str

    @property
    def path(self) -> str:
        return f"{_folder(self.capability)}/{MANIFEST_FILE}"

    @property
    def sources(self) -> tuple[str, ...]:
        return tuple(self.manifest.sources)

    @property
    def owner_group_id(self) -> str | None:
        """``ownerGroupId``: the owner team this file declares (ADR 0024 O1), ``None`` when it
        declares none. It approves only once a gated activation of the capability reads it
        (O3); whether it is a known team is the gate's question (O2, O4)."""
        return self.manifest.owner_group_id

    def source(self, source_id: str | None) -> SourceDeclaration | None:
        """``sources.<id>``: a home source of this capability, or ``None``."""
        if source_id is None or source_id not in self.manifest.sources:
            return None
        raw_sources = self.raw.get("sources")
        raw = raw_sources.get(source_id) if isinstance(raw_sources, dict) else None
        return SourceDeclaration(
            capability=self.capability,
            source_id=source_id,
            manifest=self.manifest.sources[source_id],
            raw=raw if isinstance(raw, dict) else {},
        )


def read_manifest(capability: Capability, data: str | bytes) -> ManifestFile:
    """``capabilities/<capability>/capability.yaml``: the safe loader (256 KiB), camelCase
    keys only, ``CapabilityManifest``, its folder's capability, and datasets of the
    capability's code contract. Raises ``NotebookRefusedError``.

    ``ownerGroupId`` (ADR 0024) is a group id (a slug, ``ownerGroupId``
    ``invalid_value`` or ``wrong_type`` otherwise). A file without one still reads: the
    owner is needed only where K5 applies, and there the gate fails closed.

    The source manifests are judged further by the compiler when a notebook of the source
    is compiled (CG1 auth, CG3 base paths, CG4 headers, CG5 limits, CG19 code-only
    products), with these ``sources.<id>`` paths."""
    found = Findings(f"{_folder(capability)}/{MANIFEST_FILE}")
    try:
        raw = load_yaml(data, max_bytes=MAX_MANIFEST_BYTES)
    except DefinitionRefusedError as error:
        found.refusals(error.refusals)
        raise NotebookRefusedError(found.items) from None
    for path in contract_hidden_keys(CapabilityManifest, raw):
        found.add(path, RefusalReason.UNKNOWN_KEY)
    found.raise_if_any()
    try:
        manifest = CapabilityManifest.model_validate_json(json.dumps(raw))
    except ValidationError as error:
        found.refusals(validation_refusals(error))
        raise NotebookRefusedError(found.items) from None
    if manifest.capability is not capability:
        found.add("capability", NotebookRefusal.FOLDER_RULES)
    contract = CAPABILITY_CONTRACTS.get(manifest.capability)
    names = {dataset.name for dataset in contract.datasets} if contract else set()
    for index, name in enumerate(manifest.datasets):
        if name not in names:
            found.add(schema_path("datasets", index), NotebookRefusal.GOLD_OUTPUT_OUTSIDE_CONTRACT)
    found.raise_if_any()
    raw_bytes = data.encode("utf-8") if isinstance(data, str) else data
    return ManifestFile(
        capability=capability,
        manifest=manifest,
        raw=raw,
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
    )


def check_homes(manifests: Iterable[ManifestFile]) -> tuple[ContentRefusal, ...]:
    """NB2: a source has one home. A source in two or more manifests is refused in each
    (``source_homed_twice``, at ``sources.<id>``)."""
    homes: dict[str, list[ManifestFile]] = {}
    for manifest in manifests:
        for source_id in manifest.sources:
            homes.setdefault(source_id, []).append(manifest)
    found: list[ContentRefusal] = []
    for source_id, where in sorted(homes.items()):
        if len(where) > 1:
            found += [
                ContentRefusal(
                    m.path, schema_path("sources", source_id), NotebookRefusal.SOURCE_HOMED_TWICE
                )
                for m in where
            ]
    return tuple(found)


@dataclass(frozen=True)
class CapabilityCompilation:
    """Every notebook of a folder: the ones that passed and the refusals of the others."""

    capability: Capability
    notebooks: Mapping[str, NotebookCompilation]
    """By stem: the notebooks that read, compiled and conflict with nothing."""
    refused: tuple[ContentRefusal, ...] = ()

    @property
    def refused_files(self) -> frozenset[str]:
        return frozenset(r.file for r in self.refused)

    def raise_if_refused(self) -> None:
        if self.refused:
            raise NotebookRefusedError(self.refused)


@dataclass(frozen=True)
class CapabilityFolder:
    """The checked files of one capability folder."""

    capability: Capability
    files: Mapping[str, bytes]
    """Path inside the folder (``bronze/bronze-defender-xdr.ipynb``) to its bytes."""
    manifest: ManifestFile
    file_hashes: Mapping[str, str]
    """Content path (``capabilities/detection/capability.yaml``) to its SHA-256."""
    content_sha256: str
    notebook_files: Mapping[str, str]
    """Stem to its file inside the folder (``layout.notebook_files``, FT-012)."""
    unavailable: tuple["UnreadableFile", ...] = ()

    @property
    def stems(self) -> tuple[str, ...]:
        return tuple(self.notebook_files)

    def unreadable(self, stem: str) -> "UnreadableFile | None":
        return next((u for u in self.unavailable if u.concerns(stem)), None)

    def notebook(self, stem: str) -> bytes:
        """The notebook's bytes, wherever ``layout`` found it. Raises ``KeyError``."""
        return self.files[self.notebook_files[stem]]

    def test(self, stem: str) -> bytes | None:
        return self.files.get(notebook_test_file(stem))

    def compile(
        self,
        *,
        namespaces: Mapping[str, frozenset[str]] | None = None,
        kinds: KindRegistry = DEFAULT_KINDS,
    ) -> CapabilityCompilation:
        """Read and compile every notebook. ``namespaces`` adds action namespaces per
        source (``kinds_for``) to those of the source's Act notebooks in this folder: a
        requests notebook answering ``user`` or ``sessions`` needs them while its source
        has no Act notebook yet."""
        refused: list[ContentRefusal] = []
        read: dict[str, NotebookFile] = {}
        for stem in sorted(self.stems):
            try:
                read[stem] = read_notebook(self.capability, stem, self.notebook(stem))
            except NotebookRefusedError as error:
                refused += error.refusals
        for stem, notebook in list(read.items()):
            refusal = self._home(notebook)
            if refusal is not None:
                refused.append(refusal)
                del read[stem]
        spaces: dict[str, set[str]] = {k: set(v) for k, v in (namespaces or {}).items()}
        for notebook in read.values():
            meta = notebook.meta
            if meta.kind is NotebookKind.ACT and meta.source and meta.action:
                spaces.setdefault(meta.source, set()).add(meta.action.split(".", 1)[0])
        compiled: dict[str, NotebookCompilation] = {}
        for stem, notebook in read.items():
            source_id = notebook.meta.source
            try:
                compiled[stem] = compile_notebook(
                    notebook,
                    self.manifest.source(source_id),
                    test=self.test(stem),
                    namespaces=frozenset(spaces.get(source_id or "", set())),
                    kinds=kinds,
                )
            except NotebookRefusedError as error:
                refused += error.refusals
        conflicts = request_conflicts(compiled.values())
        conflicted = {r.file for r in conflicts}
        return CapabilityCompilation(
            capability=self.capability,
            notebooks={s: c for s, c in compiled.items() if c.notebook.path not in conflicted},
            refused=(*refused, *conflicts),
        )

    def _home(self, notebook: NotebookFile) -> ContentRefusal | None:
        """A Bronze, Silver or Act notebook belongs to a source homed here (NB2); the
        portal's Silver has no Bronze (ND14), as the other code-only products."""
        meta = notebook.meta
        if meta.kind not in SOURCE_KINDS or meta.source in self.manifest.manifest.sources:
            return None
        if meta.kind is NotebookKind.SILVER and meta.source in CODE_CONNECTORS:
            return None
        path = schema_path("metadata", "knots", "source")
        return ContentRefusal(notebook.path, path, NotebookRefusal.FOLDER_RULES)


def request_conflicts(notebooks: Iterable[NotebookCompilation]) -> tuple[ContentRefusal, ...]:
    """ND1: notebooks of one source declare each request name the same way (its compiled
    request and its record mapping). Every notebook in a conflict is refused, at
    ``metadata.knots.requests.<name>``."""
    seen: dict[tuple[str, str], dict[str, list[NotebookCompilation]]] = {}
    for compilation in notebooks:
        compiled, source = compilation.compiled, compilation.meta.source
        if compiled is None or source is None:
            continue
        raw = compilation.notebook.requests()
        for name, spec in compiled.requests.items():
            digest = canonical_hash(
                {
                    "spec": spec.model_dump(mode="json", by_alias=True),
                    "record": raw.get(name, {}).get("record"),
                }
            )
            seen.setdefault((source, name), {}).setdefault(digest, []).append(compilation)
    found: list[ContentRefusal] = []
    for (_, name), variants in sorted(seen.items()):
        if len(variants) < 2:
            continue
        for compilation in sorted(
            (c for group in variants.values() for c in group), key=lambda c: c.notebook.stem
        ):
            found.append(
                ContentRefusal(
                    compilation.notebook.path,
                    schema_path("metadata", "knots", "requests", name),
                    NotebookRefusal.REQUEST_CONFLICT,
                    request_names=(name,),
                )
            )
    return tuple(found)


def _allowed(capability: Capability, relative: str) -> bool:
    """Every file but the notebooks, which ``layout`` places."""
    if relative == MANIFEST_FILE:
        return True
    if _AUTOMATION.match(relative):
        return capability is Capability.ORCHESTRATION
    return bool(_TEST.match(relative) or _SCENARIO.match(relative) or _FIXTURE.match(relative))


def _belongs(relative: str, stems: set[str], sources: Iterable[str]) -> bool:
    """A test or scenario of a notebook of the folder, a fixture of a home source."""
    test = _TEST.match(relative)
    if test is not None:
        return any(notebook_test_file(stem) == relative for stem in stems)
    scenario = _SCENARIO.match(relative)
    if scenario is not None:
        return scenario.group(1) in stems
    fixture = _FIXTURE.match(relative)
    if fixture is not None:
        return fixture.group(1) in set(sources)
    return True


def read_capability(
    capability: Capability, files: Mapping[str, bytes], *, history: bool = False
) -> CapabilityFolder:
    """Check a capability folder's files (ND14) and its manifest. ``files`` maps paths
    inside the folder to bytes (from git, ``ContentRepository.read_path``, or a test).
    ``history`` reads the commit of a version registered before FT-012's move: a notebook
    at its flat path is read, not refused (``layout``). Raises ``NotebookRefusedError``."""
    folder = _folder(capability)
    found = Findings(folder)

    def refuse(relative: str, detail: RefusalReason) -> None:
        found.add(
            _file_path(relative),
            NotebookRefusal.FOLDER_RULES,
            file=f"{folder}/{relative}",
            detail=detail,
        )

    total = 0
    located, misplaced = notebook_files(files, history=history)
    notebooks = set(located.values())
    stems = set(located)
    for relative, data in sorted(files.items()):
        total += len(data)
        if relative in misplaced:
            refuse(relative, misplaced[relative])
            continue
        if relative not in notebooks and not _allowed(capability, relative):
            refuse(relative, RefusalReason.FILE_NOT_ALLOWED)
            continue
        limit = MAX_MANIFEST_BYTES if relative == MANIFEST_FILE else None
        if relative in notebooks:
            limit = MAX_NOTEBOOK_BYTES
        if limit is not None and len(data) > limit:
            refuse(relative, RefusalReason.TOO_LARGE)
            continue
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            refuse(relative, RefusalReason.NOT_UTF8)
    if total > MAX_FOLDER_BYTES:
        found.add("files", NotebookRefusal.FOLDER_RULES, detail=RefusalReason.FOLDER_TOO_LARGE)
    if MANIFEST_FILE not in files:
        refuse(MANIFEST_FILE, RefusalReason.FILE_MISSING)
    found.raise_if_any()
    manifest = read_manifest(capability, files[MANIFEST_FILE])
    for relative in sorted(files):
        if not _belongs(relative, stems, manifest.sources):
            refuse(relative, RefusalReason.FILE_NOT_ALLOWED)
    found.raise_if_any()
    hashes = {
        f"{folder}/{relative}": hashlib.sha256(data).hexdigest()
        for relative, data in sorted(files.items())
    }
    return CapabilityFolder(
        capability=capability,
        files=dict(sorted(files.items())),
        manifest=manifest,
        file_hashes=hashes,
        content_sha256=folder_sha256(hashes),
        notebook_files=located,
    )


@dataclass(frozen=True)
class UnreadableFile:
    """AN-087 (NFR-12): a file or folder of a capability folder this process may not read
    (its mode, for example 0600 for another uid), by its path only, never its content.
    ``stem`` is the notebook it belongs to (its notebook file, test or scenarios), ``None``
    for anything else; ``relative`` is empty for the capability folder itself."""

    path: str
    relative: str
    directory: bool
    stem: str | None
    reason: RefusalReason = RefusalReason.CONTENT_UNREADABLE

    def concerns(self, stem: str) -> bool:
        if self.stem == stem or self.relative in (MANIFEST_FILE, ""):
            return True
        if not self.directory:
            return False
        own = [notebook_test_file(stem), f"scenarios/{stem}/"]
        with contextlib.suppress(ValueError):
            own.append(file_of(stem))
        return any(p.startswith(f"{self.relative}/") for p in own)


class FolderUnreadableError(NotebookRefusedError):
    """AN-087: the capability folder or its ``capability.yaml`` cannot be read, so no
    notebook of it can: a ``folder_rules`` refusal (detail ``content_unreadable``) that
    also carries the unreadable entries."""

    def __init__(
        self, refusals: Iterable[ContentRefusal], unavailable: Iterable[UnreadableFile]
    ) -> None:
        super().__init__(tuple(refusals))
        self.unavailable: tuple[UnreadableFile, ...] = tuple(unavailable)


def _readable_directory(path: Path) -> bool:
    return os.access(path, os.R_OK | os.X_OK)


def _stem_of(relative: str) -> str | None:
    located = locate(relative, history=True)
    if isinstance(located, NotebookLocation):
        return located.stem
    test = _TEST.match(relative)
    if test is not None:
        return test.group(1).replace("_", "-")
    scenario = _SCENARIO.match(relative) or _SCENARIO_FOLDER.match(relative)
    return scenario.group(1) if scenario is not None else None


def _degraded(
    capability: Capability,
    folder: str,
    files: dict[str, bytes],
    unread: list[tuple[str, bool]],
    *,
    history: bool,
) -> CapabilityFolder:
    entries = tuple(
        UnreadableFile(f"{folder}/{relative}", relative, directory, _stem_of(relative))
        for relative, directory in unread
    )
    if any(u.relative == MANIFEST_FILE for u in entries):
        found = Findings(folder)
        found.add(
            _file_path(MANIFEST_FILE),
            NotebookRefusal.FOLDER_RULES,
            file=f"{folder}/{MANIFEST_FILE}",
            detail=RefusalReason.CONTENT_UNREADABLE,
        )
        raise FolderUnreadableError(found.items, entries)
    stems = {_stem_of(relative) for relative in files}
    dropped = {s for s in stems if s is not None and any(u.concerns(s) for u in entries)}
    kept = {r: data for r, data in files.items() if _stem_of(r) not in dropped}
    checked = read_capability(capability, kept, history=history)
    return dataclasses.replace(checked, unavailable=entries)


def read_capability_directory(
    directory: Path, *, history: bool = False, report_unreadable: bool = False
) -> CapabilityFolder:
    """Read ``capabilities/<capability>/`` from disk; the folder's name is the capability.
    Only regular files are read; a symbolic link anywhere is refused, and reading stops at
    the folder ceiling.

    ``report_unreadable`` (AN-087): a file or folder the process may not read becomes an
    entry of ``unavailable`` and only the notebooks it concerns are left out, so one
    unreadable file never takes its siblings down; the folder or its manifest raises
    :class:`FolderUnreadableError`. Without it an unreadable file raises ``OSError`` as
    before, so a caller that never reads ``unavailable`` never loses a file unnoticed."""
    capability: Capability | None
    try:
        capability = Capability(directory.name)
    except ValueError:
        capability = None
    folder = _folder(capability) if capability else CAPABILITIES_FOLDER
    found = Findings(folder)
    if capability is None or directory.is_symlink() or not directory.is_dir():
        found.add(ROOT_PATH, NotebookRefusal.FOLDER_RULES, detail=RefusalReason.FILE_MISSING)
        raise NotebookRefusedError(found.items)
    if report_unreadable and not _readable_directory(directory):
        found.add(ROOT_PATH, NotebookRefusal.FOLDER_RULES, detail=RefusalReason.CONTENT_UNREADABLE)
        raise FolderUnreadableError(found.items, (UnreadableFile(folder, "", True, None),))
    files: dict[str, bytes] = {}
    unread: list[tuple[str, bool]] = []
    total = 0
    for entry in sorted(directory.rglob("*")):
        relative = entry.relative_to(directory).as_posix()
        if entry.is_symlink() or not (entry.is_file() or entry.is_dir()):
            found.add(
                _file_path(relative),
                NotebookRefusal.FOLDER_RULES,
                file=f"{folder}/{relative}",
                detail=RefusalReason.FILE_NOT_ALLOWED,
            )
            continue
        if entry.is_dir():
            if report_unreadable and not _readable_directory(entry):
                unread.append((relative, True))
            continue
        total += entry.stat().st_size
        if total > MAX_FOLDER_BYTES:
            found.add("files", NotebookRefusal.FOLDER_RULES, detail=RefusalReason.FOLDER_TOO_LARGE)
            break
        try:
            files[relative] = entry.read_bytes()
        except OSError:
            if not report_unreadable:
                raise
            unread.append((relative, False))
    found.raise_if_any()
    if unread:
        return _degraded(capability, folder, files, unread, history=history)
    return read_capability(capability, files, history=history)
