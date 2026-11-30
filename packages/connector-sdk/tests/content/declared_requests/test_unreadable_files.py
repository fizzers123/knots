"""AN-087: a capability folder read from disk degrades per file (NFR-12): an unreadable
file or folder is listed with ``content_unreadable`` and only its notebook is left out; an
unreadable ``capability.yaml`` or folder refuses the folder."""

import os
from pathlib import Path

import pytest

from vibesoar_connector_sdk.content.capability import (
    MANIFEST_FILE,
    FolderUnreadableError,
    notebook_test_file,
    read_capability_directory,
)
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_connector_sdk.content.refusals import RefusalReason
from vibesoar_contracts.notebooks import NotebookRefusal

from .conftest import INTAKE, REQUESTS, folder_files

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file whatever its mode")

SILVER = "silver-defender-xdr"


def _write(tmp_path: Path) -> Path:
    directory = tmp_path / "detection"
    for relative, data in folder_files().items():
        target = directory / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return directory


def test_an_unreadable_notebook_leaves_only_itself_out(tmp_path: Path) -> None:
    directory = _write(tmp_path)
    (directory / file_of(SILVER)).chmod(0o200)
    found = read_capability_directory(directory, report_unreadable=True)
    assert SILVER not in found.stems
    assert {INTAKE, REQUESTS} <= set(found.stems)
    assert notebook_test_file(SILVER) not in found.files
    [entry] = found.unavailable
    assert entry.path == f"capabilities/detection/{file_of(SILVER)}"
    assert entry.stem == SILVER
    assert entry.reason is RefusalReason.CONTENT_UNREADABLE
    assert found.unreadable(SILVER) == entry
    assert found.unreadable(INTAKE) is None
    compiled = found.compile()
    assert INTAKE in compiled.notebooks


def test_an_unreadable_test_concerns_its_notebook_only(tmp_path: Path) -> None:
    directory = _write(tmp_path)
    (directory / notebook_test_file(INTAKE)).chmod(0o200)
    found = read_capability_directory(directory, report_unreadable=True)
    assert INTAKE not in found.stems
    assert SILVER in found.stems
    unreadable = found.unreadable(INTAKE)
    assert unreadable is not None
    assert unreadable.path == f"capabilities/detection/{notebook_test_file(INTAKE)}"
    assert found.unreadable(SILVER) is None


def test_an_unreadable_folder_concerns_the_notebooks_in_it(tmp_path: Path) -> None:
    directory = _write(tmp_path)
    (directory / "silver").chmod(0o300)
    try:
        found = read_capability_directory(directory, report_unreadable=True)
    finally:
        (directory / "silver").chmod(0o700)
    assert SILVER not in found.stems
    unreadable = found.unreadable(SILVER)
    assert unreadable is not None
    assert unreadable.directory
    assert unreadable.path == "capabilities/detection/silver"
    assert found.unreadable(INTAKE) is None


def test_an_unreadable_manifest_refuses_the_folder(tmp_path: Path) -> None:
    directory = _write(tmp_path)
    (directory / MANIFEST_FILE).chmod(0o200)
    with pytest.raises(FolderUnreadableError) as caught:
        read_capability_directory(directory, report_unreadable=True)
    assert caught.value.reasons() == {("files.capability.yaml", NotebookRefusal.FOLDER_RULES)}
    assert [u.path for u in caught.value.unavailable] == ["capabilities/detection/capability.yaml"]
    assert caught.value.unavailable[0].concerns(INTAKE)


def test_an_unreadable_capability_folder_is_refused(tmp_path: Path) -> None:
    directory = _write(tmp_path)
    directory.chmod(0o300)
    try:
        with pytest.raises(FolderUnreadableError) as caught:
            read_capability_directory(directory, report_unreadable=True)
    finally:
        directory.chmod(0o700)
    assert [u.path for u in caught.value.unavailable] == ["capabilities/detection"]
    assert caught.value.unavailable[0].concerns(INTAKE)


def test_without_report_unreadable_an_unreadable_file_still_raises(tmp_path: Path) -> None:
    directory = _write(tmp_path)
    (directory / file_of(SILVER)).chmod(0o200)
    with pytest.raises(PermissionError):
        read_capability_directory(directory)


def test_a_readable_folder_has_nothing_unavailable(tmp_path: Path) -> None:
    found = read_capability_directory(_write(tmp_path), report_unreadable=True)
    assert found.unavailable == ()
    assert found.content_sha256 == read_capability_directory(tmp_path / "detection").content_sha256
