"""FT-012: the one resolver of notebook paths and ids (``content.layout``)."""

from pathlib import Path
from typing import Final

import pytest

from vibesoar_connector_sdk.content import layout
from vibesoar_connector_sdk.content.layout import NotebookLocation
from vibesoar_connector_sdk.content.refusals import RefusalReason
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import NotebookKind

ROOT: Final = Path(__file__).resolve().parents[5]


@pytest.mark.parametrize(
    ("stem", "file"),
    [
        ("bronze-defender-xdr", "bronze/bronze-defender-xdr.ipynb"),
        ("bronze-defender-xdr-requests", "bronze/bronze-defender-xdr-requests.ipynb"),
        ("silver-defender-xdr", "silver/silver-defender-xdr.ipynb"),
        ("gold", "gold/gold.ipynb"),
        ("decide-phishing-triage", "decide/decide-phishing-triage.ipynb"),
        ("act-defender-office-mail-purge", "act/act-defender-office-mail-purge.ipynb"),
        ("enrich-service-context", "enrich/enrich-service-context.ipynb"),
    ],
)
def test_the_id_maps_to_one_file_and_back(stem: str, file: str) -> None:
    assert layout.file_of(stem) == file
    assert layout.path_of(Capability.TICKETING, stem) == f"capabilities/ticketing/{file}"
    found = layout.locate(file)
    assert isinstance(found, NotebookLocation)
    assert (found.stem, found.file, found.legacy) == (stem, file, False)
    parsed = layout.parse_repository_path(f"capabilities/ticketing/{file}")
    assert parsed == (Capability.TICKETING, found)
    assert layout.candidates(Capability.TICKETING, stem) == (
        f"capabilities/ticketing/{file}",
        f"capabilities/ticketing/{stem}.ipynb",
    )


def test_the_flat_path_is_refused_except_for_history() -> None:
    assert layout.locate("gold.ipynb") is RefusalReason.FLAT_LAYOUT
    old = layout.locate("gold.ipynb", history=True)
    assert isinstance(old, NotebookLocation)
    assert (old.kind, old.legacy) == (NotebookKind.GOLD, True)
    assert layout.parse_repository_path("capabilities/detection/gold.ipynb") is (
        RefusalReason.FLAT_LAYOUT
    )


@pytest.mark.parametrize(
    "relative",
    ["silver/gold.ipynb", "bronze/act-x-y.ipynb", "tests/bronze-x.ipynb", "act/gold.ipynb"],
)
def test_a_wrong_folder_is_refused_in_both_modes(relative: str) -> None:
    assert layout.locate(relative) is RefusalReason.WRONG_TIER_FOLDER
    assert layout.locate(relative, history=True) is RefusalReason.WRONG_TIER_FOLDER


@pytest.mark.parametrize(
    "relative",
    [
        "flow.ipynb",
        "bronze/flow.ipynb",
        "capability.yaml",
        "bronze/sub/bronze-x.ipynb",
        "Bronze/bronze-x.ipynb",
        "tests/test_gold.py",
    ],
)
def test_other_files_are_left_to_the_folder_rules(relative: str) -> None:
    assert layout.locate(relative) is None
    assert layout.locate(relative, history=True) is None


@pytest.mark.parametrize(
    "path",
    ["flows/x/flow.ipynb", "capabilities/unknown/gold/gold.ipynb", "capabilities/detection"],
)
def test_a_path_outside_a_capability_folder_is_not_a_notebook(path: str) -> None:
    assert layout.parse_repository_path(path) is None


def test_notebook_files_prefers_the_folder_in_the_middle_of_a_move() -> None:
    paths = ["gold.ipynb", "gold/gold.ipynb", "silver-x.ipynb", "silver/bronze-x.ipynb"]
    assert layout.notebook_files(paths) == (
        {"gold": "gold/gold.ipynb"},
        {
            "gold.ipynb": RefusalReason.FLAT_LAYOUT,
            "silver-x.ipynb": RefusalReason.FLAT_LAYOUT,
            "silver/bronze-x.ipynb": RefusalReason.WRONG_TIER_FOLDER,
        },
    )
    found, refused = layout.notebook_files(paths, history=True)
    assert found == {"gold": "gold/gold.ipynb", "silver-x": "silver-x.ipynb"}
    assert refused == {
        "gold.ipynb": RefusalReason.FLAT_LAYOUT,
        "silver/bronze-x.ipynb": RefusalReason.WRONG_TIER_FOLDER,
    }
    found, refused = layout.notebook_files(["gold/gold.ipynb", "gold.ipynb"], history=True)
    assert (found, refused) == ({"gold": "gold/gold.ipynb"}, {"gold.ipynb": "flat_layout"})


def test_a_version_is_read_where_its_commit_holds_it() -> None:
    assert layout.file_at(["gold/gold.ipynb", "gold.ipynb"], "gold") == "gold/gold.ipynb"
    assert layout.file_at(["gold.ipynb"], "gold") == "gold.ipynb"
    assert layout.file_at(["silver/gold.ipynb"], "gold") is None
    assert layout.file_at(["flow.ipynb"], "flow") is None
    paths = ["capabilities/detection/gold.ipynb", "capabilities/identity/gold/gold.ipynb"]
    assert layout.repository_file_at(paths, Capability.DETECTION, "gold") == (
        "capabilities/detection/gold.ipynb"
    )
    assert layout.repository_file_at(paths, Capability.IDENTITY, "gold") == (
        "capabilities/identity/gold/gold.ipynb"
    )
    assert layout.repository_file_at(paths, Capability.UEBA, "gold") is None
    assert layout.candidates(Capability.DETECTION, "flow") == ()


def test_the_moves_rename_flat_notebooks_only() -> None:
    paths = [
        "capability.yaml",
        "gold.ipynb",
        "bronze-x.ipynb",
        "silver/silver-x.ipynb",
        "silver-x.ipynb",
        "tests/test_gold.py",
        "notes.ipynb",
    ]
    assert layout.tier_moves(paths) == {
        "gold.ipynb": "gold/gold.ipynb",
        "bronze-x.ipynb": "bronze/bronze-x.ipynb",
    }
    assert layout.tier_moves(layout.tier_moves(paths).values()) == {}
    repository = [
        "capabilities/README.md",
        "capabilities/detection/gold.ipynb",
        "capabilities/identity/act/act-entra-id-entra-revoke-sessions.ipynb",
        "capabilities/unknown/gold.ipynb",
        "flows/x/flow.ipynb",
    ]
    assert layout.repository_tier_moves(repository) == {
        "capabilities/detection/gold.ipynb": "capabilities/detection/gold/gold.ipynb"
    }


def test_labels_and_the_flat_test_copy() -> None:
    assert layout.label_of(Capability.DETECTION, "gold") == "capabilities/detection/gold/gold.ipynb"
    assert layout.label_of(Capability.DETECTION, "flow") == "capabilities/detection/flow.ipynb"
    copy = layout.flat_test_copy("gold", b"nb", b"test", {"fixtures/x/a.json": b"{}"})
    assert copy == {
        "gold.ipynb": b"nb",
        "tests/test_gold.py": b"test",
        "fixtures/x/a.json": b"{}",
    }


def test_every_shipped_notebook_is_in_its_folder() -> None:
    """The repository's own ``capabilities/`` after the move (FT-012).

    AN-032 added bronze-taxii-cti, its requests and silver-taxii-cti to the count."""
    shipped = sorted(p for p in (ROOT / "capabilities").glob("*/**/*.ipynb"))
    assert len(shipped) == 91
    for path in shipped:
        relative = path.relative_to(ROOT).as_posix()
        assert isinstance(layout.parse_repository_path(relative), tuple), relative
    assert not list((ROOT / "capabilities").glob("*/*.ipynb"))


def test_every_shipped_test_is_written_for_the_flat_copy() -> None:
    """Each test finds ``<stem>.ipynb`` next to ``tests/``: the flat copy every runner builds
    (``flat_test_copy``), not the repository's folder, which holds the notebook in its
    kind's folder. A direct run inside the repository is not a supported path."""
    for path in sorted((ROOT / "capabilities").glob("*/*/*.ipynb")):
        folder, stem = path.parents[1], path.stem
        test = folder / layout.notebook_test_file(stem)
        assert f'"{stem}.ipynb"' in test.read_text(encoding="utf-8"), test
        assert not (folder / f"{stem}.ipynb").exists()
        copy = layout.flat_test_copy(stem, path.read_bytes(), test.read_bytes(), {})
        assert set(copy) == {f"{stem}.ipynb", layout.notebook_test_file(stem)}
