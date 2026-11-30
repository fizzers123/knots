"""The files of one connector definition at a commit, and their hash (ADR 0018 section 5).

Layout in the content repository (K8): ``connectors/<id>/connector.yaml``, the scripts
``actions/<name>.py`` with their tests, ``fixtures/*.json`` and ``scenarios/*.yaml``. Every
file listed under the folder is handed to CN-011's folder rules (``read_folder``), which
refuse anything else; the hash is the folder's content hash (``<content path> NUL <sha256>
LF`` per file, sorted). It is computed at sync and again before deploy and promote: a
commit whose files no longer hash the same is refused (``hash_mismatch``).

The shipped baseline (version 1, no commit) is read from ``VIBESOAR_CONNECTOR_BASELINE_DIR``.
"""

import asyncio
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from knots.repository import ContentRepository, RepositoryError

from vibesoar_api.connector_content.settings import CONTENT_FOLDER
from vibesoar_contracts.connector_content import (
    MAX_DEFINITION_BYTES,
    OPTIONAL_CONNECTORS,
    ConnectorDocument,
)

SCENARIOS = "scenarios/"


def folder(connector_id: str) -> str:
    return f"{CONTENT_FOLDER}/{connector_id}"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class ConnectorFiles:
    """Every file of one definition folder at one commit, by path inside the folder."""

    connector_id: str
    files: Mapping[str, bytes]

    def __post_init__(self) -> None:
        object.__setattr__(self, "files", MappingProxyType(dict(sorted(self.files.items()))))

    def content_path(self, relative: str) -> str:
        return f"{folder(self.connector_id)}/{relative}"

    @property
    def content_sha256(self) -> str:
        """The folder's content hash, as ``vibesoar_connector_sdk.content.folder_sha256``."""
        manifest = "".join(
            f"{self.content_path(path)}\0{sha256(data)}\n" for path, data in self.files.items()
        )
        return sha256(manifest.encode("utf-8"))

    @property
    def scenarios(self) -> dict[str, str]:
        """Author scenario id (``scenarios/<id>.yaml``) to the file's SHA-256."""
        found: dict[str, str] = {}
        for path, data in self.files.items():
            rest = path.removeprefix(SCENARIOS)
            if rest != path and "/" not in rest and rest.endswith(".yaml"):
                found[rest.removesuffix(".yaml")] = sha256(data)
        return found

    def documents(self) -> list[ConnectorDocument]:
        """The files as committed, for ``getConnectorVersion``. A file that is not UTF-8 or
        larger than a definition may be is listed without its text (the folder rules
        refuse it anyway). A file outside the content paths of a definition is never
        shown."""
        documents: list[ConnectorDocument] = []
        for path, data in self.files.items():
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                text = ""
            if len(text) > MAX_DEFINITION_BYTES:
                text = ""
            try:
                documents.append(
                    ConnectorDocument(path=self.content_path(path), sha256=sha256(data), text=text)
                )
            except ValueError:
                continue
        return documents[:200]


def connector_ids(repository: ContentRepository, commit: str) -> set[str]:
    """The definition folders at ``commit``. Raises ``RepositoryError``."""
    prefix = CONTENT_FOLDER + "/"
    found: set[str] = set()
    for path in repository.list_paths(commit, CONTENT_FOLDER):
        rest = path.removeprefix(prefix)
        if "/" in rest:
            found.add(rest.split("/", 1)[0])
    return found


def read_files(repository: ContentRepository, connector_id: str, commit: str) -> ConnectorFiles:
    """The definition's files at ``commit``. Raises ``RepositoryError``."""
    prefix = folder(connector_id) + "/"
    paths = repository.list_paths(commit, folder(connector_id))
    return ConnectorFiles(
        connector_id,
        {p.removeprefix(prefix): repository.read_path(commit, p) for p in paths},
    )


async def files_at(repository: ContentRepository, connector_id: str, commit: str) -> ConnectorFiles:
    return await asyncio.to_thread(read_files, repository, connector_id, commit)


def baseline_files(root: Path, connector_id: str) -> ConnectorFiles:
    """The shipped baseline folder of ``connector_id``. Raises ``RepositoryError`` when it
    cannot be read (a symbolic link or a missing folder is never followed)."""
    directory = root / connector_id
    if directory.is_symlink() or not directory.is_dir():
        msg = "no shipped baseline"
        raise RepositoryError(msg)
    files: dict[str, bytes] = {}
    try:
        for entry in sorted(directory.rglob("*")):
            if entry.is_symlink():
                msg = "a symbolic link in the baseline"
                raise RepositoryError(msg)
            if entry.is_file():
                files[entry.relative_to(directory).as_posix()] = entry.read_bytes()
    except OSError:
        msg = "baseline unreadable"
        raise RepositoryError(msg) from None
    return ConnectorFiles(connector_id, files)


def baseline_ids(root: Path) -> list[str]:
    """Every shipped baseline definition (a folder with a ``connector.yaml``), without the
    optional ones (``OPTIONAL_CONNECTORS``): those reach PROD through the life cycle only."""
    try:
        return sorted(
            p.name
            for p in root.iterdir()
            if p.is_dir()
            and not p.is_symlink()
            and (p / "connector.yaml").is_file()
            and p.name not in OPTIONAL_CONNECTORS
        )
    except OSError:
        return []


__all__ = [
    "ConnectorFiles",
    "RepositoryError",
    "baseline_files",
    "baseline_ids",
    "connector_ids",
    "files_at",
    "folder",
    "read_files",
    "sha256",
]
