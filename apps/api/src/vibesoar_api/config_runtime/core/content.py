"""The content repository at a commit: the documents and access suites of a version.

Read only when a version is loaded and by the hourly integrity sweep, never on a request
(ADR 0017 section 2). The local reader runs ``git`` without a shell and with a minimal
environment (``knots.repository.LocalGitRepository``); a GitLab reader can replace it.
"""

import re
from pathlib import Path
from typing import Protocol

from knots.repository import LocalGitRepository, RepositoryError

from vibesoar_contracts.config import MAX_DOCUMENT_BYTES

FOLDER = re.compile(r"^config/[a-z][a-z0-9_-]{1,31}(/[a-z0-9][a-z0-9_-]{0,63})?$")
YAML_FILE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\.yaml$")


class ContentUnavailableError(RuntimeError):
    """The content cannot be read: no repository, an unknown commit, git failed."""


class ContentSource(Protocol):
    def documents(self, commit: str, folder: str) -> dict[str, bytes]:
        """The ``*.yaml`` files directly in ``folder`` at ``commit``, by stem."""
        ...


class NoContent:
    """No content repository is configured in this process: nothing can be read."""

    def documents(self, commit: str, folder: str) -> dict[str, bytes]:
        raise ContentUnavailableError("no content repository is configured")


class GitContent(LocalGitRepository):
    """The local content repository (``VIBESOAR_FLOWS_REPOSITORY``, folder ``config/``)."""

    def __init__(self, root: Path | str) -> None:
        super().__init__(root, subdir="config")

    def documents(self, commit: str, folder: str) -> dict[str, bytes]:
        if not FOLDER.match(folder):
            raise ContentUnavailableError("invalid folder")
        try:
            self._check_commit(commit)
            listing = self._git("ls-tree", "--name-only", commit, "--", f"{folder}/")
            out: dict[str, bytes] = {}
            total = 0
            for line in listing.decode(errors="replace").splitlines():
                name = line.rsplit("/", 1)[-1]
                if line != f"{folder}/{name}" or not YAML_FILE.match(name):
                    continue
                spec = f"{commit}:{folder}/{name}"
                size = self._git("cat-file", "-s", spec).decode().strip()
                if not size.isdigit():
                    raise ContentUnavailableError("unreadable file size")
                total += int(size)
                if total > MAX_DOCUMENT_BYTES:
                    raise ContentUnavailableError("the folder is larger than 256 KiB")
                out[name.removesuffix(".yaml")] = self._git("cat-file", "blob", spec)
            return out
        except RepositoryError as error:
            raise ContentUnavailableError(str(error)) from None


def content_source(root: str | None) -> ContentSource:
    return NoContent() if not root else GitContent(root)
