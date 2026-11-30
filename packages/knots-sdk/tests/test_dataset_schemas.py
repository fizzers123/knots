"""The SDK's copy of the dataset schemas (NB-036): what ``knots.datasets`` validates a
notebook's emits with, inside the sandbox, without the contracts.

- the shipped ``dataset_schemas.json`` is exactly what the contracts generate (regenerate
  with ``uv run python packages/knots-sdk/scripts/dataset_schemas.py``);
- it covers every Silver and Gold dataset;
- on records of every kind of field, the shipped schema accepts and refuses what the
  contract model does in strict JSON mode; the record-level rules (entity kinds, time
  order) are the store's, and a test shows they are left to it;
- validating an emit imports nothing of ``vibesoar_contracts``.
"""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Final

import pytest
from knots._errors import RecordError
from knots.datasets import SCHEMAS_FILE, dataset_refs, validate_dataset_record
from pydantic import JsonValue, ValidationError

from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.datasets import RecordDataset
from vibesoar_contracts.silver import SILVER_DATASETS

SCRIPT: Final = Path(__file__).resolve().parents[1] / "scripts" / "dataset_schemas.py"
Json = dict[str, JsonValue]


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("dataset_schemas", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_shipped_copy_is_what_the_contracts_generate() -> None:
    script = _script()
    assert script.same(script.render(), SCHEMAS_FILE.read_text(encoding="utf-8")), (
        "dataset_schemas.json is stale: run packages/knots-sdk/scripts/dataset_schemas.py"
    )


def test_the_check_mode_finds_drift(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = _script()
    stale = tmp_path / "dataset_schemas.json"
    stale.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(script, "SCHEMAS_FILE", stale)
    assert script.main(["--check"]) == 1
    assert script.main([]) == 0
    assert script.main(["--check"]) == 0


def test_every_dataset_is_shipped() -> None:
    expected = {f"silver.{name}" for name in SILVER_DATASETS} | {
        f"gold.{capability.value}.{d.name}"
        for capability, contract in CAPABILITY_CONTRACTS.items()
        for d in contract.datasets
    }
    assert dataset_refs() == expected


def _dataset(ref: str) -> RecordDataset:
    layer, _, rest = ref.partition(".")
    if layer == "silver":
        return SILVER_DATASETS[rest]
    capability, _, name = rest.partition(".")
    for cap, contract in CAPABILITY_CONTRACTS.items():
        if cap.value == capability:
            return next(d for d in contract.datasets if d.name == name)
    raise KeyError(ref)


def _contract_accepts(ref: str, record: Json) -> bool:
    try:
        _dataset(ref).record.model_validate_json(json.dumps(record), strict=True)
    except ValidationError:
        return False
    return True


def _shipped_accepts(ref: str, record: Json) -> bool:
    try:
        validate_dataset_record(ref, record)
    except RecordError:
        return False
    return True


VALID: Final[dict[str, Json]] = {
    "silver.cmdb_services": {
        "sourceId": "servicenow-cmdb",
        "serviceId": "AA-1107",
        "entityId": "service:aa-1107",
        "name": "Finance File Services",
        "criticality": "tier1",
        "dataClassification": "confidential",
        "ownerId": "rhuber",
        "ownerName": "R. Huber",
        "businessUnit": "Finance",
    },
    "silver.vulnerability_findings": {
        "sourceId": "tenable",
        "deviceId": "device:laptop-zh-0412",
        "vulnerabilityId": "vulnerability:cve-2025-0411",
        "applicationId": "application:7-zip",
        "pluginId": 214185,
        "name": "7-Zip < 24.09",
        "cves": ["CVE-2025-0411"],
        "severity": "high",
        "cvssV3": 7,
        "vpr": 8.4,
        "exploitAvailable": True,
        "firstFound": "2026-02-11T03:20:00Z",
        "lastFound": "2026-10-20T02:14:00+00:00",
    },
    "silver.inventory": {
        "sourceId": "defender-endpoint",
        "entityId": "device:laptop-zh-0412",
        "kind": "device",
        "displayName": "LAPTOP-ZH-0412",
        "attributes": {"nested": {"any": [1, "two", None]}},
        "observedAt": "2026-10-28T09:00:00Z",
    },
    "silver.endpoint_alerts": {
        "sourceId": "defender-endpoint",
        "externalId": "da-ümläut",
        "title": "Credential theft on LAPTOP-ZH-0412",
        "severity": "high",
        "occurredAt": "2026-10-28T08:47:00.123456+02:00",
        "entityIds": ["device:laptop-zh-0412"],
        "category": None,
        "techniques": [f"T{1000 + n}" for n in range(50)],
    },
}

MUTATIONS: Final = [
    pytest.param("silver.cmdb_services", "serviceId", "SVC-1", id="serviceId: pattern"),
    pytest.param("silver.cmdb_services", "serviceId", None, id="serviceId: type"),
    pytest.param("silver.cmdb_services", "criticality", "tier9", id="criticality: enum"),
    pytest.param("silver.cmdb_services", "name", "", id="name: minLength"),
    pytest.param("silver.cmdb_services", "name", "x" * 201, id="name: maxLength"),
    pytest.param("silver.cmdb_services", "unknown", 1, id="unknown: no unknown field"),
    pytest.param("silver.vulnerability_findings", "pluginId", 0, id="pluginId: minimum"),
    pytest.param(
        "silver.vulnerability_findings", "pluginId", True, id="pluginId: a boolean is no integer"
    ),
    pytest.param(
        "silver.vulnerability_findings", "pluginId", 7.0, id="pluginId: a float is no integer"
    ),
    pytest.param("silver.vulnerability_findings", "pluginId", "214185", id="pluginId: no coercion"),
    pytest.param("silver.vulnerability_findings", "vpr", 10.5, id="vpr: maximum"),
    pytest.param("silver.vulnerability_findings", "cves", ["CVE-25"], id="cves: item pattern"),
    pytest.param(
        "silver.vulnerability_findings",
        "firstFound",
        "2026-02-11T03:20:00",
        id="firstFound: no time zone",
    ),
    pytest.param(
        "silver.vulnerability_findings", "lastFound", "yesterday", id="lastFound: no time"
    ),
    pytest.param(
        "silver.vulnerability_findings",
        "exploitAvailable",
        "yes",
        id="exploitAvailable: no coercion",
    ),
    pytest.param(
        "silver.inventory",
        "attributes",
        {f"a{n}": n for n in range(65)},
        id="attributes: maxProperties",
    ),
    pytest.param("silver.inventory", "kind", "planet", id="kind: enum"),
    pytest.param("silver.inventory", "entityId", "device:laptop zh", id="entityId: pattern"),
    pytest.param(
        "silver.endpoint_alerts",
        "techniques",
        [f"T{1000 + n}" for n in range(51)],
        id="techniques: maxItems",
    ),
    pytest.param("silver.endpoint_alerts", "externalId", "da 1", id="externalId: a space"),
    pytest.param("silver.endpoint_alerts", "severity", "High", id="severity: strict enum"),
]


@pytest.mark.parametrize("ref", sorted(VALID))
def test_a_valid_record_passes_both(ref: str) -> None:
    assert _contract_accepts(ref, VALID[ref])
    assert _shipped_accepts(ref, VALID[ref])


@pytest.mark.parametrize(("ref", "field", "value"), MUTATIONS)
def test_both_refuse_the_same_field_errors(ref: str, field: str, value: JsonValue) -> None:
    record = dict(VALID[ref])
    record[field] = value
    assert not _contract_accepts(ref, record)
    assert not _shipped_accepts(ref, record)


@pytest.mark.parametrize("ref", ["silver.cmdb_services", "silver.inventory"])
def test_a_missing_required_field_is_refused_by_both(ref: str) -> None:
    record = dict(VALID[ref])
    del record["sourceId"]
    assert not _contract_accepts(ref, record)
    with pytest.raises(RecordError) as raised:
        validate_dataset_record(ref, record)
    assert raised.value.fields == ("sourceId",)


def test_surrounding_whitespace_is_stripped_as_the_contract_does() -> None:
    record = dict(VALID["silver.inventory"])
    record["entityId"] = " device:laptop-zh-0412\n"
    assert _contract_accepts("silver.inventory", record)
    assert _shipped_accepts("silver.inventory", record)


def test_record_level_rules_are_the_stores() -> None:
    """An entity id of another kind fits the schema; the contract (the store) refuses it."""
    record = dict(VALID["silver.vulnerability_findings"])
    record["deviceId"] = "ip:192.0.2.45"
    assert _shipped_accepts("silver.vulnerability_findings", record)
    assert not _contract_accepts("silver.vulnerability_findings", record)


def test_an_unknown_dataset_and_a_non_json_record_are_refused() -> None:
    with pytest.raises(RecordError, match=r"\(dataset\)"):
        validate_dataset_record("bronze.tenable", {})
    with pytest.raises(RecordError, match=r"\(root\)"):
        validate_dataset_record("silver.inventory", {"x": float("nan")})


def test_errors_name_fields_never_values() -> None:
    record = dict(VALID["silver.cmdb_services"])
    record["ownerName"] = "MARKER-NB036" * 30
    with pytest.raises(RecordError) as raised:
        validate_dataset_record("silver.cmdb_services", record)
    assert "MARKER" not in str(raised.value)
    assert raised.value.fields == ("ownerName",)


def test_validating_an_emit_imports_no_contract() -> None:
    code = (
        "import sys, knots.datasets as d\n"
        "d.validate_dataset_record('silver.inventory', " + repr(VALID["silver.inventory"]) + ")\n"
        "assert not [m for m in sys.modules if m.startswith('vibesoar_contracts')], 'imported'\n"
    )
    done = subprocess.run(  # noqa: S603 - this interpreter, fixed code
        [sys.executable, "-I", "-c", code], capture_output=True, check=False
    )
    assert done.returncode == 0, done.stderr.decode()[-500:]
