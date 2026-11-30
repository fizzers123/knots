"""The files of one domain at a commit, and their hash (ADR 0017 section 2).

Layout in the content repository (C10): ``config/<domain>/<document>.yaml`` (for ``rbac``:
``roles``, ``approvals``, ``activation``, ``attributes``) and the bank's access suite
``config/<domain>/tests/<suite>.yaml``. Other files (a ``README.md``) are not content.

``content_sha256`` is the SHA-256 of the manifest: one line ``<path> NUL <sha256 of the
file> LF`` per file, sorted by path. It is computed at sync and again before deploy and
promote: a commit whose files no longer hash the same is refused (``hash_mismatch``, the
same check as for flows, CF-T9).
"""

import asyncio
import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from knots.repository import ContentRepository, RepositoryError

from vibesoar_api.config.settings import CONTENT_FOLDER
from vibesoar_contracts.config import ConfigDocument, ConfigDomainId
from vibesoar_policy.config.domains import spec_for

_CONTENT_PATH = re.compile(r"^config/[a-z][a-z0-9_-]{1,31}(/[a-z0-9][a-z0-9_-]{0,63})*\.yaml$")
"""``ContentPath`` of the contract."""
TESTS = "tests"


def folder(domain: ConfigDomainId) -> str:
    return f"{CONTENT_FOLDER}/{domain.value}"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class DomainFiles:
    """Every content file of a domain at one commit, by path."""

    domain: ConfigDomainId
    files: Mapping[str, bytes]

    def __post_init__(self) -> None:
        object.__setattr__(self, "files", MappingProxyType(dict(sorted(self.files.items()))))

    @property
    def content_sha256(self) -> str:
        manifest = b"".join(
            path.encode() + b"\0" + sha256(data).encode() + b"\n"
            for path, data in self.files.items()
        )
        return sha256(manifest)

    def _named(self, prefix: str) -> dict[str, bytes]:
        found: dict[str, bytes] = {}
        for path, data in self.files.items():
            rest = path.removeprefix(prefix)
            if rest != path and "/" not in rest and rest.endswith(".yaml"):
                found[rest.removesuffix(".yaml")] = data
        return found

    @property
    def documents(self) -> dict[str, bytes]:
        """``{"roles": ..., ...}``: the domain's documents, for the compiler."""
        return self._named(folder(self.domain) + "/")

    @property
    def suites(self) -> dict[str, bytes]:
        """``{"soc-firewall-read": ...}``: the access suite files."""
        return self._named(f"{folder(self.domain)}/{TESTS}/")

    @property
    def suite_sha256(self) -> str:
        """SHA-256 of the access suite's manifest (``access_test_runs.suite_sha256``)."""
        prefix = f"{folder(self.domain)}/{TESTS}/"
        return DomainFiles(
            self.domain, {p: d for p, d in self.files.items() if p.startswith(prefix)}
        ).content_sha256

    def contract_documents(self) -> list[ConfigDocument]:
        """The documents as committed, for ``getConfigVersion``. A file that is not UTF-8
        is listed without its text (the compiler refuses it anyway)."""
        documents: list[ConfigDocument] = []
        for path, data in self.files.items():
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                text = ""
            documents.append(ConfigDocument(path=path, sha256=sha256(data), text=text))
        return documents[:100]


def _is_content(domain: ConfigDomainId, path: str) -> bool:
    if not _CONTENT_PATH.match(path) or ".." in path:
        return False
    rest = path.removeprefix(folder(domain) + "/")
    parts = rest.split("/")
    return len(parts) == 1 or (len(parts) == 2 and parts[0] == TESTS)


def read_files(repository: ContentRepository, domain: ConfigDomainId, commit: str) -> DomainFiles:
    """The domain's files at ``commit``. Raises ``RepositoryError``."""
    paths = [p for p in repository.list_paths(commit, folder(domain)) if _is_content(domain, p)]
    return DomainFiles(domain, {p: repository.read_path(commit, p) for p in paths})


async def files_at(
    repository: ContentRepository, domain: ConfigDomainId, commit: str
) -> DomainFiles:
    return await asyncio.to_thread(read_files, repository, domain, commit)


def baseline_files(domain: ConfigDomainId) -> DomainFiles:
    """The shipped baseline as files of the domain (version 1, no commit)."""
    prefix = folder(domain)
    documents = spec_for(domain).baseline_documents()
    return DomainFiles(domain, {f"{prefix}/{name}.yaml": data for name, data in documents.items()})


__all__ = [
    "DomainFiles",
    "RepositoryError",
    "baseline_files",
    "files_at",
    "folder",
    "read_files",
    "sha256",
]
