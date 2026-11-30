"""A definition folder: allowed files, sizes, the content hash (ADR 0018 section 5)."""

from collections.abc import Callable
from pathlib import Path

import pytest

from vibesoar_connector_sdk.content import (
    DefinitionRefusedError,
    RefusalReason,
    folder_sha256,
    read_directory,
    read_folder,
)

Text = Callable[[str], bytes]


@pytest.fixture
def files(fixture_text: Text, scripts: dict[str, bytes]) -> dict[str, bytes]:
    return {
        "connector.yaml": fixture_text("defender-endpoint-v2"),
        **scripts,
        "fixtures/machines.json": b'{"value": []}',
        "scenarios/isolate-one-laptop.yaml": b"expect: []\n",
    }


def refused(connector_id: str, files: dict[str, bytes]) -> set[tuple[str, RefusalReason]]:
    with pytest.raises(DefinitionRefusedError) as caught:
        read_folder(connector_id, files)
    return caught.value.reasons()


def test_a_folder_compiles_with_its_scripts(files: dict[str, bytes]) -> None:
    folder = read_folder("defender-endpoint", files)
    result = folder.compile()
    assert set(result.script_hashes) <= set(folder.file_hashes)
    assert folder.file_hashes["connectors/defender-endpoint/connector.yaml"]
    assert folder.content_sha256 == folder_sha256(folder.file_hashes)
    assert sorted(folder.scripts) == [
        "actions/endpoint_isolate.py",
        "actions/test_endpoint_isolate.py",
    ]


def test_the_content_hash_changes_with_any_file(files: dict[str, bytes]) -> None:
    before = read_folder("defender-endpoint", files).content_sha256
    files["fixtures/machines.json"] = b'{"value": [{}]}'
    assert read_folder("defender-endpoint", files).content_sha256 != before


@pytest.mark.parametrize(
    "name",
    [
        "README.md",
        "actions/helper.sh",
        "actions/sub/x.py",
        "../flows/x.py",
        "fixtures/Machines.json",
        "secrets.json",
        ".env",
    ],
)
def test_another_file_is_refused(files: dict[str, bytes], name: str) -> None:
    files[name] = b"x"
    assert {reason for _, reason in refused("defender-endpoint", files)} == {
        RefusalReason.FILE_NOT_ALLOWED
    }


def test_a_large_script_is_refused(files: dict[str, bytes]) -> None:
    files["actions/endpoint_isolate.py"] = b"#" * (65 * 1024)
    assert refused("defender-endpoint", files) == {
        ("files.actions.endpoint_isolate.py", RefusalReason.TOO_LARGE)
    }


def test_a_large_definition_is_refused(files: dict[str, bytes]) -> None:
    files["connector.yaml"] = b"#" * (300 * 1024)
    assert refused("defender-endpoint", files) == {
        ("files.connector.yaml", RefusalReason.TOO_LARGE)
    }


def test_a_large_folder_is_refused(files: dict[str, bytes]) -> None:
    for index in range(40):
        files[f"fixtures/page-{index}.json"] = b" " * (60 * 1024)
    assert refused("defender-endpoint", files) == {("files", RefusalReason.FOLDER_TOO_LARGE)}


def test_a_folder_without_its_definition_is_refused(files: dict[str, bytes]) -> None:
    del files["connector.yaml"]
    assert refused("defender-endpoint", files) == {
        ("files.connector.yaml", RefusalReason.FILE_MISSING)
    }


def test_a_script_that_is_not_utf8_is_refused(files: dict[str, bytes]) -> None:
    files["actions/endpoint_isolate.py"] = b"\xff\xfe"
    assert refused("defender-endpoint", files) == {
        ("files.actions.endpoint_isolate.py", RefusalReason.NOT_UTF8)
    }


def test_the_folder_names_the_connector(files: dict[str, bytes]) -> None:
    folder = read_folder("defender-xdr", files)
    with pytest.raises(DefinitionRefusedError) as caught:
        folder.compile()
    assert caught.value.reasons() == {("id", RefusalReason.ID_MISMATCH)}


def test_read_directory_reads_regular_files(tmp_path: Path, files: dict[str, bytes]) -> None:
    root = tmp_path / "defender-endpoint"
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    folder = read_directory(root)
    assert folder.content_sha256 == read_folder("defender-endpoint", files).content_sha256
    assert folder.compile().compiled.id == "defender-endpoint"


def test_read_directory_refuses_a_symlink(tmp_path: Path, files: dict[str, bytes]) -> None:
    root = tmp_path / "defender-endpoint"
    root.mkdir()
    (root / "connector.yaml").write_bytes(files["connector.yaml"])
    outside = tmp_path / "outside.json"
    outside.write_text("{}")
    (root / "fixtures").mkdir()
    (root / "fixtures" / "machines.json").symlink_to(outside)
    with pytest.raises(DefinitionRefusedError) as caught:
        read_directory(root)
    assert caught.value.reasons() == {
        ("files.fixtures.machines.json", RefusalReason.FILE_NOT_ALLOWED)
    }


def test_read_directory_refuses_a_missing_folder(tmp_path: Path) -> None:
    with pytest.raises(DefinitionRefusedError) as caught:
        read_directory(tmp_path / "nothing-here")
    assert caught.value.reasons() == {("files.connector.yaml", RefusalReason.FILE_MISSING)}
