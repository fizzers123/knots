"""Version 1 of the ``compliance`` domain is today's data, byte for byte (FT-050).

- the compiled baseline equals the golden snapshot, written from today's file loader;
- today's loader of the shipped data gives the same value (every regime, deadline,
  calendar, criterion, framework and control);
- every deadline the clocks compute is the same with both, over a grid of anchors;
- the demo content ``config/compliance/`` is the shipped data, byte for byte.
"""

import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from vibesoar_compliance import (
    DEFAULT_DATA_DIR,
    Anchors,
    SubmissionTime,
    compute_deadlines,
    load_catalog,
)
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.config.compiler import (
    baseline_documents,
    compile_baseline,
    compile_compliance,
    load_compiled,
    matches_baseline,
)

ROOT = Path(__file__).resolve().parents[3]
GOLDEN = Path(__file__).parent / "golden" / "compliance-2026-11.snapshot"
CONTENT = ROOT / "config" / "compliance"


def test_the_compiled_baseline_is_the_golden_snapshot_byte_for_byte() -> None:
    assert compile_baseline().to_json() == GOLDEN.read_text(encoding="utf-8")


def test_todays_file_loader_gives_the_golden_snapshot() -> None:
    today = CompiledCompliance.from_catalog(load_catalog())
    assert today.to_json() == GOLDEN.read_text(encoding="utf-8")
    assert today.sha256() == compile_baseline().sha256()


def test_every_regime_and_control_is_todays() -> None:
    today = load_catalog()
    compiled = compile_baseline().catalog()
    assert sorted(compiled.regimes) == ["ch-isg", "dora", "finma"]
    assert sorted(compiled.frameworks) == ["nis2-art21"]
    for regime_id, doc in today.regimes.items():
        assert compiled.regimes[regime_id] == doc
        assert compiled.regimes[regime_id].regime.deadlines == doc.regime.deadlines
        assert compiled.regimes[regime_id].calendar == doc.calendar
    for framework_id, framework in today.frameworks.items():
        assert compiled.frameworks[framework_id].framework.controls == framework.framework.controls
        assert compiled.frameworks[framework_id] == framework
    assert not any(d.validated for d in compiled.regimes.values()), "validated: false stays"


def _anchor_grid() -> list[Anchors]:
    """Every 7 hours for 70 days from mid-October (summer time ends, weekends, Christmas
    and New Year), unclassified and classified, with and without earlier submissions."""
    grid: list[Anchors] = []
    start = datetime(2026, 10, 15, 0, 0, tzinfo=UTC)
    for step in range(0, 70 * 24, 7):
        at = start + timedelta(hours=step)
        grid.append(Anchors(discovered_at=at))
        grid.append(Anchors(discovered_at=at, classified_at=at + timedelta(hours=3)))
        grid.append(
            Anchors(
                discovered_at=at,
                classified_at=at + timedelta(hours=1),
                submissions=[
                    SubmissionTime("initial", at + timedelta(hours=5)),
                    SubmissionTime("intermediate", at + timedelta(days=3, hours=5)),
                ],
            )
        )
    return grid


def test_every_deadline_is_todays_over_a_grid_of_anchors() -> None:
    today = load_catalog()
    compiled = compile_baseline().catalog()
    grid = _anchor_grid()
    computed = 0
    for regime_id, doc in today.regimes.items():
        for anchors in grid:
            expected = compute_deadlines(doc, anchors)
            assert compute_deadlines(compiled.regimes[regime_id], anchors) == expected
            computed += len(expected)
    assert computed > 2000


def test_the_stored_value_loads_back_to_the_same_value() -> None:
    loaded = load_compiled(GOLDEN.read_text(encoding="utf-8"))
    assert loaded.to_json() == compile_baseline().to_json()


def test_the_baseline_documents_are_the_shipped_data_files() -> None:
    documents = baseline_documents()
    assert sorted(documents) == [
        "framework-nis2-art21",
        "regime-ch-isg",
        "regime-dora",
        "regime-finma",
    ]
    assert documents["regime-finma"] == (DEFAULT_DATA_DIR / "regimes" / "finma.yaml").read_bytes()
    assert (
        documents["framework-nis2-art21"]
        == (DEFAULT_DATA_DIR / "frameworks" / "nis2-art21.yaml").read_bytes()
    )


def test_the_demo_content_is_the_baseline_byte_for_byte() -> None:
    files = {p.stem: p.read_bytes() for p in sorted(CONTENT.glob("*.yaml"))}
    assert files == baseline_documents()
    assert compile_compliance(files).sha256() == compile_baseline().sha256()


def test_the_shipped_directory_matches_the_baseline() -> None:
    assert matches_baseline(None)
    assert matches_baseline(DEFAULT_DATA_DIR)


def test_a_copy_matches_and_an_edited_or_broken_copy_does_not(tmp_path: Path) -> None:
    copy = tmp_path / "data"
    shutil.copytree(DEFAULT_DATA_DIR, copy)
    assert matches_baseline(copy), "the same values in another place decide the same"
    finma = copy / "regimes" / "finma.yaml"
    finma.write_text(
        finma.read_text(encoding="utf-8").replace("amount: 72", "amount: 48"), encoding="utf-8"
    )
    assert not matches_baseline(copy), "an installation's own deadline holds the baseline"
    finma.write_text("regime: [", encoding="utf-8")
    assert not matches_baseline(copy)
    assert not matches_baseline(tmp_path / "missing")


@pytest.mark.parametrize("name", ["regime-finma", "framework-nis2-art21"])
def test_each_baseline_document_compiles_with_the_others(name: str) -> None:
    documents = baseline_documents()
    assert name in documents
    assert compile_compliance(documents).sha256() == compile_baseline().sha256()
