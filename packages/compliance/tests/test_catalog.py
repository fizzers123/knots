"""The shipped data loads and matches the contract; broken data is rejected as a whole."""

import os
import re
from pathlib import Path

import pytest

from vibesoar_compliance import Catalog, CatalogCache, CatalogError, load_catalog
from vibesoar_contracts import fixtures
from vibesoar_contracts.compliance import ControlFramework, ReportingRegime
from vibesoar_contracts.enums import Capability

README = Path(__file__).parents[1] / "README.md"


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert old in text, f"{old!r} not in {path.name}"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")
    _visible_on_coarse_timestamps(path)


def _visible_on_coarse_timestamps(path: Path) -> None:
    """Make sure the change is visible even on file systems with coarse timestamps."""
    stat = path.stat()
    os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))


def test_shipped_data_loads(catalog: Catalog) -> None:
    assert sorted(catalog.regimes) == ["ch-isg", "dora", "finma"]
    assert sorted(catalog.frameworks) == ["nis2-art21"]


def test_shipped_data_is_marked_unvalidated(catalog: Catalog) -> None:
    """Demo data until compliance signs it off; the flag must say so."""
    assert not any(doc.validated for doc in catalog.regimes.values())
    assert not any(doc.validated for doc in catalog.frameworks.values())


def test_regimes_validate_against_the_contract(catalog: Catalog) -> None:
    for doc in catalog.regimes.values():
        dumped = doc.regime.model_dump(mode="json", by_alias=True)
        assert ReportingRegime.model_validate(dumped) == doc.regime
    for framework in catalog.frameworks.values():
        dumped = framework.framework.model_dump(mode="json", by_alias=True)
        assert ControlFramework.model_validate(dumped) == framework.framework


def test_finma_and_dora_deadlines_match_the_contract_examples(catalog: Catalog) -> None:
    finma, dora = catalog.regimes["finma"].regime, catalog.regimes["dora"].regime
    contract_finma = ReportingRegime.model_validate(fixtures.FINMA)
    contract_dora = ReportingRegime.model_validate(fixtures.DORA)
    assert [r.offsets for r in finma.deadlines] == [r.offsets for r in contract_finma.deadlines]
    assert [r.offsets for r in dora.deadlines] == [r.offsets for r in contract_dora.deadlines]
    assert dora.deadlines[2].extend_over_weekends


def test_isg_deadlines(catalog: Catalog) -> None:
    rules = {r.id: r for r in catalog.regimes["ch-isg"].regime.deadlines}
    (initial,) = rules["initial"].offsets
    assert (initial.anchor.value, initial.amount, initial.unit.value) == ("discovered", 24, "hours")
    (completion,) = rules["completion"].offsets
    assert (completion.amount, completion.unit.value, completion.submission_ref) == (
        14,
        "days",
        "initial",
    )


def test_nis2_maps_every_in_scope_control_to_capabilities_and_evidence(catalog: Catalog) -> None:
    doc = catalog.frameworks["nis2-art21"]
    controls = doc.framework.controls
    assert len(controls) == 10
    assert set(doc.references) == {c.id for c in controls}
    in_scope = [c for c in controls if not c.out_of_scope]
    assert {c.id for c in in_scope} >= {"nis2-21-2-b", "nis2-21-2-i"}
    for control in in_scope:
        assert control.capabilities
        assert control.evidence_queries
    incident = next(c for c in controls if c.id == "nis2-21-2-b")
    assert Capability.DETECTION in incident.capabilities


def test_regimes_for_ticket_type(catalog: Catalog) -> None:
    assert [d.id for d in catalog.regimes_for("incident")] == ["ch-isg", "dora", "finma"]
    assert catalog.regimes_for("firewall_request") == []


def test_framework_format_holds_other_frameworks(data_dir: Path) -> None:
    """FINMA operational resilience (or DORA) is just another file in the same format."""
    (data_dir / "frameworks" / "finma-opres.yaml").write_text(
        """
schemaVersion: 1
validated: false
source: "FINMA Circular 2023/1, operational resilience"
references: {finma-opres-1: "Margin no. 98"}
evidenceQueries:
  - {id: incidents-handled-90d, title: Incidents, ticketTypes: [incident]}
framework:
  id: finma-opres
  name: FINMA operational resilience
  version: "2023/1"
  controls:
    - id: finma-opres-1
      title: Critical functions identified and protected
      capabilities: [detection]
      evidenceQueries: [incidents-handled-90d]
""",
        encoding="utf-8",
    )
    assert sorted(load_catalog(data_dir).frameworks) == ["finma-opres", "nis2-art21"]


@pytest.mark.parametrize(
    ("file", "old", "new", "message"),
    [
        ("regimes/finma.yaml", "validated: false", "validated: false\nextra: 1", "extra"),
        ("regimes/finma.yaml", "id: finma\n", "id: finma2\n", "must match the file name"),
        ("regimes/finma.yaml", "successful-attack:\n    anyOf", "unknown:\n    anyOf", "unknown"),
        ("regimes/finma.yaml", "[malware_executed", "[moon_phase", "signals"),
        ("regimes/finma.yaml", "amount: 24", "amount: 0", "greater than 0"),
        ("regimes/finma.yaml", "unit: hours", "unit: weeks", "unit"),
        ("regimes/finma.yaml", "anchor: discovered", "anchor: lunch", "anchor"),
        ("regimes/finma.yaml", "timezone: Europe/Zurich", "timezone: Mars/Olympus", "time zone"),
        ("regimes/finma.yaml", "schemaVersion: 1", "schemaVersion: 2", "schemaVersion"),
        ("regimes/finma.yaml", "ticketTypes: [incident]", "ticketTypes: []", "ticketTypes"),
        ("regimes/dora.yaml", "submissionRef: initial", "submissionRef: nothing", "unknown rule"),
        ("regimes/dora.yaml", 'extendUntil: "12:00"', "extendUntil: 12:00", "extendUntil"),
        ("regimes/dora.yaml", "allOf: [critical-services]", "allOf: [moon]", "unknown criteria"),
        ("regimes/dora.yaml", "count: 1", "count: 9", "can never hold"),
        ("regimes/dora.yaml", "weekendDays: [6, 7]", "weekendDays: [1, 2, 3, 4, 5, 6, 7]", "day"),
        ("regimes/ch-isg.yaml", "  completion: ", "  later: ", "unknown deadline rule"),
        ("regimes/ch-isg.yaml", "regime:\n", "regime: [1, 2]\nignored:\n", ""),
        ("frameworks/nis2-art21.yaml", "[access-requests-90d]", "[nowhere]", "undefined"),
        ("frameworks/nis2-art21.yaml", "      capabilities: [identity]\n", "", "no capability"),
        ("frameworks/nis2-art21.yaml", "nis2-21-2-j: ", "nis2-99: ", "unknown control"),
        ("frameworks/nis2-art21.yaml", "schemaVersion: 1\n", "schemaVersion: 1\n: [\n", "YAML"),
    ],
)
def test_invalid_data_rejects_the_catalog(
    data_dir: Path, file: str, old: str, new: str, message: str
) -> None:
    _edit(data_dir / file, old, new)
    with pytest.raises(CatalogError, match=re.escape(message) if message else None):
        load_catalog(data_dir)


def test_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(CatalogError, match="does not exist"):
        load_catalog(tmp_path / "nowhere")


def test_oversized_file_is_rejected(data_dir: Path) -> None:
    (data_dir / "regimes" / "huge.yaml").write_text("#" * 1_000_001, encoding="utf-8")
    with pytest.raises(CatalogError, match="larger than"):
        load_catalog(data_dir)


def test_non_yaml_files_are_ignored(data_dir: Path) -> None:
    (data_dir / "regimes" / "README.txt").write_text("not data", encoding="utf-8")
    assert sorted(load_catalog(data_dir).regimes) == ["ch-isg", "dora", "finma"]


def test_cache_reloads_on_change_and_never_falls_back(data_dir: Path) -> None:
    cache = CatalogCache(data_dir)
    first = cache.get()
    assert cache.get() is first, "unchanged files are not reloaded"

    _edit(data_dir / "regimes" / "finma.yaml", "Initial report", "Erstmeldung")
    second = cache.get()
    assert second is not first
    assert second.regimes["finma"].regime.deadlines[0].name == "Erstmeldung"

    _edit(data_dir / "regimes" / "finma.yaml", "amount: 24", "amount: -1")
    with pytest.raises(CatalogError):
        cache.get()
    with pytest.raises(CatalogError):
        cache.get()

    _edit(data_dir / "regimes" / "finma.yaml", "amount: -1", "amount: 12")
    assert cache.get().regimes["finma"].regime.deadlines[0].offsets[0].amount == 12


def test_removed_directory_fails_closed(data_dir: Path) -> None:
    cache = CatalogCache(data_dir)
    cache.get()
    for sub in ("regimes", "frameworks"):
        for path in (data_dir / sub).iterdir():
            path.unlink()
        (data_dir / sub).rmdir()
    data_dir.rmdir()
    with pytest.raises(CatalogError):
        cache.get()


def test_readme_says_compliance_must_validate_the_data() -> None:
    text = README.read_text(encoding="utf-8")
    assert "Compliance must validate the regime data before production use" in text
    assert "Decision support, not legal advice" in text
