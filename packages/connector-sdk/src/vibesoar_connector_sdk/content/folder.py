"""A definition folder, ``connectors/<id>/`` (ADR 0018 section 2).

```
connectors/<id>/
  connector.yaml           # at most 256 KiB
  actions/<action>.py      # at most 64 KiB each; one script per action
  actions/test_<action>.py # its test
  fixtures/*.json          # synthetic product responses for the replay tests
  scenarios/*.yaml         # effects against a TEST tenant
```

At most 2 MiB in all. Any other file, a sub-folder, a symbolic link or a file that is not
UTF-8 is refused. ``read_folder`` takes the files as bytes (from git, CN-020's
``ContentRepository.read_path``, or a test); ``read_directory`` reads a directory on disk.
The folder's content hash is the SHA-256 of one line per file, sorted by path:
``<content path>\\0<sha256 of the file>\\n``.
"""

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from vibesoar_connector_sdk.content.compiler import Compilation, compile_definition
from vibesoar_connector_sdk.content.guardrails import DEFAULT_KINDS, KindRegistry
from vibesoar_connector_sdk.content.refusals import (
    DefinitionRefusedError,
    RefusalReason,
    Refusals,
    schema_path,
)
from vibesoar_contracts.connector_content import (
    MAX_DEFINITION_BYTES,
    MAX_FOLDER_BYTES,
    MAX_SCRIPT_BYTES,
)

DEFINITION_FILE = "connector.yaml"
_CONTENT_PATH = re.compile(
    r"^connectors/[a-z][a-z0-9_-]{1,63}/(connector\.yaml"
    r"|actions/(test_)?[a-z][a-z0-9_]{0,63}\.py"
    r"|fixtures/[a-z0-9][a-z0-9_-]{0,63}\.json"
    r"|scenarios/[a-z0-9][a-z0-9_-]{0,63}\.yaml)$"
)
_CONNECTOR_ID = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")


def _file_path(relative: str) -> str:
    return schema_path("files", *relative.split("/"))


@dataclass(frozen=True)
class DefinitionFolder:
    """The checked files of one definition folder."""

    connector_id: str
    files: Mapping[str, bytes]
    """Path inside the folder (``actions/endpoint_isolate.py``) to its bytes."""
    content_sha256: str
    file_hashes: Mapping[str, str]
    """Content path (``connectors/<id>/connector.yaml``) to its SHA-256."""

    @property
    def definition(self) -> bytes:
        return self.files[DEFINITION_FILE]

    @property
    def scripts(self) -> dict[str, bytes]:
        """``actions/*.py``, the scripts and their tests."""
        return {path: data for path, data in self.files.items() if path.startswith("actions/")}

    def compile(self, *, kinds: KindRegistry = DEFAULT_KINDS) -> Compilation:
        return compile_definition(
            self.definition, scripts=self.scripts, expected_id=self.connector_id, kinds=kinds
        )


def folder_sha256(file_hashes: Mapping[str, str]) -> str:
    lines = "".join(f"{path}\0{digest}\n" for path, digest in sorted(file_hashes.items()))
    return hashlib.sha256(lines.encode("utf-8")).hexdigest()


def read_folder(connector_id: str, files: Mapping[str, bytes]) -> DefinitionFolder:
    """Check a folder's files: names, sizes, encoding. Raises ``DefinitionRefusedError``."""
    refusals = Refusals()
    if not _CONNECTOR_ID.match(connector_id):
        refusals.add("id", RefusalReason.INVALID_VALUE)
        refusals.raise_if_any()
    total = 0
    for relative, data in sorted(files.items()):
        path = _file_path(relative)
        total += len(data)
        if not _CONTENT_PATH.match(f"connectors/{connector_id}/{relative}"):
            refusals.add(path, RefusalReason.FILE_NOT_ALLOWED)
            continue
        limit = MAX_DEFINITION_BYTES if relative == DEFINITION_FILE else None
        if relative.endswith(".py"):
            limit = MAX_SCRIPT_BYTES
        if limit is not None and len(data) > limit:
            refusals.add(path, RefusalReason.TOO_LARGE)
            continue
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            refusals.add(path, RefusalReason.NOT_UTF8)
    if total > MAX_FOLDER_BYTES:
        refusals.add("files", RefusalReason.FOLDER_TOO_LARGE)
    if DEFINITION_FILE not in files:
        refusals.add(_file_path(DEFINITION_FILE), RefusalReason.FILE_MISSING)
    refusals.raise_if_any()
    hashes = {
        f"connectors/{connector_id}/{relative}": hashlib.sha256(data).hexdigest()
        for relative, data in sorted(files.items())
    }
    return DefinitionFolder(
        connector_id=connector_id,
        files=dict(sorted(files.items())),
        content_sha256=folder_sha256(hashes),
        file_hashes=hashes,
    )


def read_directory(directory: Path) -> DefinitionFolder:
    """Read ``connectors/<id>/`` from disk; the folder's name is the connector id. Only
    regular files are read; a symbolic link anywhere is refused, and reading stops at the
    folder ceiling."""
    refusals = Refusals()
    files: dict[str, bytes] = {}
    total = 0
    if directory.is_symlink() or not directory.is_dir():
        raise _missing()
    for entry in sorted(directory.rglob("*")):
        relative = entry.relative_to(directory).as_posix()
        if entry.is_symlink() or not (entry.is_file() or entry.is_dir()):
            refusals.add(_file_path(relative), RefusalReason.FILE_NOT_ALLOWED)
            continue
        if entry.is_dir():
            continue
        size = entry.stat().st_size
        total += size
        if total > MAX_FOLDER_BYTES:
            refusals.add("files", RefusalReason.FOLDER_TOO_LARGE)
            break
        files[relative] = entry.read_bytes()
    refusals.raise_if_any()
    return read_folder(directory.name, files)


def _missing() -> DefinitionRefusedError:
    refusals = Refusals()
    refusals.add(_file_path(DEFINITION_FILE), RefusalReason.FILE_MISSING)
    return DefinitionRefusedError(refusals.items())
