"""Where a notebook lives in its capability folder (FT-012): the one resolver of paths and
ids. Every place that maps a notebook id to a path, or a path to an id, goes through here.

```
capabilities/<capability>/
  bronze/bronze-<source>.ipynb, bronze/bronze-<source>-requests.ipynb
  silver/silver-<source>.ipynb
  gold/gold.ipynb
  decide/decide-<point>.ipynb
  act/act-<source>-<action>.ipynb
  enrich/enrich-<name>.ipynb
```

The folder follows from the kind (``vibesoar_contracts.notebooks.KIND_FOLDERS``); the id
(``<capability>/<stem>``) and the file name do not change, so flows, canaries, promotions,
approvals, hashes and the history keep working. ``capability.yaml``, ``tests/``,
``fixtures/`` and ``scenarios/`` stay at the folder's root.

Two modes:

- **strict** (the default): what the sync registers. A notebook at the flat path of
  before the move is refused (``flat_layout``), one in another folder too
  (``wrong_tier_folder``); both are answered as ``folder_rules`` at the file;
- **history** (``history=True``): the commit of a version registered before the move
  (PROD, rollback, a shadow, a canary, the reading pages, ``vs-notebooks check``) still
  holds the flat path, and is read as it is. Only that path is accepted besides the right
  folder; a notebook in a wrong folder is refused in both modes.

``tier_moves`` gives the renames of the move (``vs-notebooks move-tiers``) and of an editor
draft opened before it.
"""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from vibesoar_connector_sdk.content.refusals import RefusalReason
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.ids import NOTEBOOK_STEM_PATTERN
from vibesoar_contracts.notebooks import (
    CAPABILITIES_FOLDER,
    KIND_FOLDERS,
    NotebookKind,
    kind_of_stem,
    legacy_notebook_path,
    notebook_file,
    notebook_path,
)

TIER_FOLDERS: Final = frozenset(KIND_FOLDERS.values())
"""``bronze``, ``silver``, ``gold``, ``decide``, ``act``, ``enrich``."""
NOTEBOOK_SUFFIX: Final = ".ipynb"

_FLAT: Final = re.compile(rf"^({NOTEBOOK_STEM_PATTERN})\.ipynb$")
_IN_FOLDER: Final = re.compile(rf"^([a-z][a-z0-9_-]{{0,63}})/({NOTEBOOK_STEM_PATTERN})\.ipynb$")
_REPOSITORY: Final = re.compile(rf"^{CAPABILITIES_FOLDER}/([a-z_]{{1,32}})/(.+)$")


@dataclass(frozen=True)
class NotebookLocation:
    """A notebook file found in a capability folder."""

    stem: str
    kind: NotebookKind
    file: str
    """As found, relative to the capability folder (``bronze/bronze-defender-xdr.ipynb``)."""

    @property
    def legacy(self) -> bool:
        """At the flat path of before the move (history only)."""
        return "/" not in self.file


def file_of(stem: str) -> str:
    """The file of a notebook inside its capability folder (``gold/gold.ipynb``). Raises
    ``ValueError`` for a stem that names no kind."""
    return notebook_file(stem)


def path_of(capability: Capability, stem: str) -> str:
    """The notebook's file in the content repository."""
    return notebook_path(capability, stem)


def label_of(capability: Capability, stem: str) -> str:
    """The path a report names for a notebook: its file, or the flat path for a stem that
    names no kind (the folder rules refuse it anyway)."""
    if kind_of_stem(stem) is None:
        return legacy_notebook_path(capability, stem)
    return notebook_path(capability, stem)


def locate(relative: str, *, history: bool = False) -> NotebookLocation | RefusalReason | None:
    """``relative`` (inside the capability folder) as a notebook, the reason it is refused,
    or ``None`` when it does not name a notebook of a kind (the folder rules decide)."""
    flat = _FLAT.match(relative)
    if flat is not None:
        stem = flat.group(1)
        kind = kind_of_stem(stem)
        if kind is None:
            return None
        if not history:
            return RefusalReason.FLAT_LAYOUT
        return NotebookLocation(stem=stem, kind=kind, file=relative)
    nested = _IN_FOLDER.match(relative)
    if nested is None:
        return None
    folder, stem = nested.group(1), nested.group(2)
    kind = kind_of_stem(stem)
    if kind is None:
        return None
    if folder != KIND_FOLDERS[kind]:
        return RefusalReason.WRONG_TIER_FOLDER
    return NotebookLocation(stem=stem, kind=kind, file=relative)


def notebook_files(
    paths: Iterable[str], *, history: bool = False
) -> tuple[dict[str, str], dict[str, RefusalReason]]:
    """The notebooks among ``paths`` (inside one capability folder): stem to file, and the
    refused files with their reason. In history mode a notebook at both paths (a commit in
    the middle of a move) is read from its folder; the flat copy is refused."""
    found: dict[str, NotebookLocation] = {}
    refused: dict[str, RefusalReason] = {}
    for relative in sorted(paths):
        located = locate(relative, history=history)
        if isinstance(located, RefusalReason):
            refused[relative] = located
        elif located is not None:
            other = found.get(located.stem)
            if other is None:
                found[located.stem] = located
            elif located.legacy:
                refused[relative] = RefusalReason.FLAT_LAYOUT
            else:
                refused[other.file] = RefusalReason.FLAT_LAYOUT
                found[located.stem] = located
    return {stem: at.file for stem, at in sorted(found.items())}, refused


def file_at(paths: Iterable[str], stem: str) -> str | None:
    """The file of ``stem`` among ``paths`` (inside one capability folder, at one commit):
    its folder's, else the flat path of before the move (history), else ``None``."""
    found = set(paths)
    if kind_of_stem(stem) is None:
        return None
    tiered = file_of(stem)
    if tiered in found:
        return tiered
    flat = f"{stem}{NOTEBOOK_SUFFIX}"
    return flat if flat in found else None


def repository_file_at(paths: Iterable[str], capability: Capability, stem: str) -> str | None:
    """As :func:`file_at`, for paths of the content repository (``capabilities/...``)."""
    prefix = f"{CAPABILITIES_FOLDER}/{capability.value}/"
    found = file_at((p.removeprefix(prefix) for p in paths if p.startswith(prefix)), stem)
    return None if found is None else prefix + found


def candidates(capability: Capability, stem: str) -> tuple[str, ...]:
    """The repository paths a version's notebook may have at its commit, in the order a
    reader tries them: its folder's, then the flat path of before the move."""
    if kind_of_stem(stem) is None:
        return ()
    return (notebook_path(capability, stem), legacy_notebook_path(capability, stem))


def parse_repository_path(
    path: str, *, history: bool = False
) -> tuple[Capability, NotebookLocation] | RefusalReason | None:
    """``capabilities/<capability>/<file>`` as a notebook of a capability."""
    match = _REPOSITORY.match(path)
    if match is None:
        return None
    try:
        capability = Capability(match.group(1))
    except ValueError:
        return None
    located = locate(match.group(2), history=history)
    if located is None or isinstance(located, RefusalReason):
        return located
    return capability, located


def is_tiered(paths: Iterable[str]) -> bool:
    """Whether ``paths`` (inside capability folders) hold a notebook in its kind's folder:
    the content has been moved (FT-012). From the first such commit on, the sync reads
    every commit strictly."""
    return any(isinstance(locate(p), NotebookLocation) for p in paths)


def notebooks_on_disk(root: Path) -> list[tuple[str, Path]]:
    """Every notebook below ``root/<capability>/`` (a ``capabilities/`` folder on disk: the
    shipped one, a working tree, a test's) where its kind's folder holds it, as
    ``(<capability>/<stem>, path)`` sorted by id. Other files are not notebooks here; the
    folder rules (``capability.read_capability_directory``) refuse them."""
    found: list[tuple[str, Path]] = []
    if root.is_symlink() or not root.is_dir():
        return found
    for directory in sorted(root.iterdir()):
        try:
            capability = Capability(directory.name)
        except ValueError:
            continue
        if directory.is_symlink() or not directory.is_dir():
            continue
        paths = [p.relative_to(directory).as_posix() for p in directory.glob("*/*.ipynb")]
        stems, _ = notebook_files(paths)
        found += [(f"{capability.value}/{s}", directory / f) for s, f in stems.items()]
    return found


def tier_moves(paths: Iterable[str]) -> dict[str, str]:
    """The renames of the move: each notebook at its flat path (inside one capability
    folder) to its folder's file. A notebook whose file is there already is not moved
    (its flat copy stays refused); nothing else is touched."""
    present = set(paths)
    moves: dict[str, str] = {}
    for relative in sorted(present):
        flat = _FLAT.match(relative)
        if flat is None or kind_of_stem(flat.group(1)) is None:
            continue
        target = file_of(flat.group(1))
        if target not in present:
            moves[relative] = target
    return moves


def repository_tier_moves(paths: Iterable[str]) -> dict[str, str]:
    """:func:`tier_moves` over paths of the content repository, every capability folder."""
    by_folder: dict[str, list[str]] = {}
    for path in paths:
        match = _REPOSITORY.match(path)
        if match is None:
            continue
        try:
            Capability(match.group(1))
        except ValueError:
            continue
        by_folder.setdefault(match.group(1), []).append(match.group(2))
    moves: dict[str, str] = {}
    for name, relatives in sorted(by_folder.items()):
        prefix = f"{CAPABILITIES_FOLDER}/{name}/"
        moves.update({prefix + a: prefix + b for a, b in tier_moves(relatives).items()})
    return moves


def flat_test_copy(
    stem: str, notebook: bytes, test: bytes, fixtures: Mapping[str, bytes]
) -> dict[str, bytes]:
    """The flat copy a notebook's test runs in (FT-012): ``<stem>.ipynb`` next to
    ``tests/test_<stem>.py`` and ``fixtures/<source>/<request>.json``, as every test finds
    its notebook (``Path(__file__).resolve().parents[1] / "<stem>.ipynb"``). Every runner
    (the worker's sandbox, ``make notebooks-test``, the editor's ``make nb-test``) builds
    this copy; a test run directly inside the repository's folder is not supported."""
    files = {f"{stem}{NOTEBOOK_SUFFIX}": notebook, notebook_test_file(stem): test}
    files.update(fixtures)
    return files


def notebook_test_file(stem: str) -> str:
    """ND14: ``tests/test_<stem with dashes as underscores>.py`` inside the folder."""
    return f"tests/test_{stem.replace('-', '_')}.py"


__all__ = [
    "NOTEBOOK_SUFFIX",
    "TIER_FOLDERS",
    "NotebookLocation",
    "candidates",
    "file_at",
    "file_of",
    "flat_test_copy",
    "is_tiered",
    "label_of",
    "locate",
    "notebook_files",
    "notebook_test_file",
    "notebooks_on_disk",
    "parse_repository_path",
    "path_of",
    "repository_file_at",
    "repository_tier_moves",
    "tier_moves",
]
