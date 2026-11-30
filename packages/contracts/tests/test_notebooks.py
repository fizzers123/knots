"""Data contracts, Silver datasets, notebook kinds and the notebook gate (NB-001)."""

from datetime import timedelta

import pytest
from pydantic import BaseModel, Field, TypeAdapter, ValidationError

from vibesoar_contracts import capability_data, notebooks, silver
from vibesoar_contracts.capability_data import (
    CAPABILITY_CONTRACTS,
    NO_CONTRACT,
    CapabilityContract,
    GoldDataset,
    contract_problems,
)
from vibesoar_contracts.connector_content import ConnectorGateCheckName, ConnectorGateRefusal
from vibesoar_contracts.content_tests import PromotionCheckName, PromotionRefusal
from vibesoar_contracts.datasets import (
    INTERNAL,
    DatasetSchema,
    RecordDataset,
    RecordLayer,
    classified,
    dataset_problems,
    record_fields,
)
from vibesoar_contracts.enums import Capability, EntityKind
from vibesoar_contracts.notebooks import (
    GATE_CHECKS,
    GATE_REFUSALS_INHERITED,
    KIND_FOLDERS,
    KIND_LAYERS,
    KIND_PREFIXES,
    REQUEST_KINDS,
    SHADOW_KINDS,
    DatasetRef,
    NotebookGateCheckName,
    NotebookGateRefusal,
    NotebookKind,
    NotebookRefusal,
    act_stem,
    kind_of_stem,
    legacy_notebook_path,
    notebook_file,
    notebook_path,
    notebook_test_path,
)

ALL_DATASETS: list[RecordDataset] = [
    *(d for c in CAPABILITY_CONTRACTS.values() for d in c.datasets),
    *silver.SILVER_DATASETS.values(),
]


def _ids(dataset: RecordDataset) -> str:
    return f"{dataset.layer.value}.{dataset.name}"


def test_every_capability_but_orchestration_has_a_contract() -> None:
    for capability in Capability:
        assert (capability in CAPABILITY_CONTRACTS) != (capability in NO_CONTRACT), capability
    assert {Capability.ORCHESTRATION} == NO_CONTRACT
    assert contract_problems() == []


def test_a_missing_contract_is_reported() -> None:
    without_sandbox: dict[Capability, CapabilityContract] = {
        c: contract for c, contract in CAPABILITY_CONTRACTS.items() if c is not Capability.SANDBOX
    }
    assert contract_problems(without_sandbox) == ["sandbox has no contract"]
    without_identity: dict[Capability, CapabilityContract] = {
        c: contract for c, contract in CAPABILITY_CONTRACTS.items() if c is not Capability.IDENTITY
    }
    assert set(contract_problems(without_identity)) == {
        "identity has no contract",
        "ueba reads an unhomed source",
        "detection reads an unhomed source",
    }
    with_orchestration: dict[Capability, CapabilityContract] = {
        **CAPABILITY_CONTRACTS,
        Capability.ORCHESTRATION: CAPABILITY_CONTRACTS[Capability.SANDBOX],
    }
    assert "orchestration has a contract but needs none" in contract_problems(with_orchestration)


def test_the_contracts_name_the_datasets_of_adr_0021() -> None:
    names = {c.value: [d.name for d in k.datasets] for c, k in CAPABILITY_CONTRACTS.items()}
    assert names == {
        "detection": ["alerts", "detection_events", "indicators"],
        "identity": ["identities", "memberships", "sessions"],
        "firewall_policy": ["firewall_rules", "zones", "rulebase_reads", "nac_hosts"],
        "ueba": ["user_activity", "peer_baselines", "activity_reads", "external_risk"],
        "sandbox": ["sample_verdicts"],
        "ticketing": ["services", "vulnerabilities"],
    }


@pytest.mark.parametrize("dataset", ALL_DATASETS, ids=_ids)
def test_every_field_is_classified_and_every_kind_is_an_entity_kind(
    dataset: RecordDataset,
) -> None:
    assert dataset_problems(dataset) == []
    assert set(dataset.classifications) == set(record_fields(dataset.record))
    assert dataset.entity_kinds <= {k.value for k in EntityKind}


@pytest.mark.parametrize("dataset", ALL_DATASETS, ids=_ids)
def test_every_dataset_renders_as_a_schema(dataset: RecordDataset) -> None:
    schema = dataset.schema()
    assert DatasetSchema.model_validate(schema.model_dump(mode="json")) == schema
    assert [f.name for f in schema.fields] == list(record_fields(dataset.record))
    assert schema.ceiling is dataset.ceiling()


def test_a_field_without_classification_fails() -> None:
    alerts = capability_data.gold_dataset(Capability.DETECTION, "alerts")
    partial = {k: v for k, v in alerts.classifications.items() if k != "title"}
    with pytest.raises(ValueError, match="fields without a classification: title"):
        GoldDataset(
            name="alerts",
            layer=RecordLayer.GOLD,
            record=alerts.record,
            key=alerts.key,
            classifications=partial,
            entity_kinds=alerts.entity_kinds,
            description=alerts.description,
            capability=Capability.DETECTION,
            freshness=alerts.freshness,
        )


def test_an_entity_kind_outside_entity_kind_fails() -> None:
    indicators = capability_data.gold_dataset(Capability.DETECTION, "indicators")
    with pytest.raises(ValueError, match="entity kinds outside EntityKind: url"):
        GoldDataset(
            name="indicators",
            layer=RecordLayer.GOLD,
            record=indicators.record,
            key=indicators.key,
            classifications=indicators.classifications,
            entity_kinds=frozenset({"ip", "url"}),
            description=indicators.description,
            capability=Capability.DETECTION,
            freshness=indicators.freshness,
        )


def test_a_classification_of_an_unknown_field_fails() -> None:
    zones = capability_data.gold_dataset(Capability.FIREWALL_POLICY, "zones")
    with pytest.raises(ValueError, match="classifications of unknown fields: vlan"):
        RecordDataset(
            name="zones",
            layer=RecordLayer.SILVER,
            record=zones.record,
            key=zones.key,
            classifications={**zones.classifications, "vlan": INTERNAL},
            entity_kinds=zones.entity_kinds,
            description="zones",
        )
    with pytest.raises(ValueError, match="overrides of unknown fields"):
        classified(zones.record, vlan=INTERNAL)


def test_gold_datasets_have_a_positive_freshness_and_their_capability() -> None:
    sandbox = capability_data.gold_dataset(Capability.SANDBOX, "sample_verdicts")
    with pytest.raises(ValueError, match="positive"):
        GoldDataset(
            name=sandbox.name,
            layer=RecordLayer.GOLD,
            record=sandbox.record,
            key=sandbox.key,
            classifications=sandbox.classifications,
            entity_kinds=sandbox.entity_kinds,
            description=sandbox.description,
            capability=Capability.SANDBOX,
            freshness=timedelta(0),
        )
    with pytest.raises(ValueError, match="every dataset is of this capability"):
        CapabilityContract(
            capability=Capability.TICKETING, datasets=(sandbox,), home_sources=("anyrun",)
        )


def test_hr_fields_are_restricted_by_need_to_know() -> None:
    activity = capability_data.gold_dataset(Capability.UEBA, "user_activity")
    restricted = {k for k, v in activity.classifications.items() if v.need_to_know == "hr"}
    assert restricted == {"hrSignal", "effectiveFrom", "effectiveTo"}


def test_gold_refs_and_silver_inputs_resolve() -> None:
    """A Silver input is a dataset a record notebook of its source emits: the generic
    datasets and the source's own (``vibesoar_layers.datasets.source_datasets``)."""
    adapter: TypeAdapter[str] = TypeAdapter(DatasetRef)
    for contract in CAPABILITY_CONTRACTS.values():
        for dataset in contract.datasets:
            assert adapter.validate_python(dataset.ref) == dataset.ref
        for silver_input in contract.silver_inputs:
            own = silver.SOURCE_DATASETS[silver_input.source]
            record_notebook_datasets = [d.name for d in (*silver.GENERIC_DATASETS, *own)]
            assert silver_input.dataset in record_notebook_datasets
    homes = {s for c in CAPABILITY_CONTRACTS.values() for s in c.home_sources}
    assert set(silver.SOURCE_DATASETS) <= homes


def test_the_ten_new_silver_notebooks_have_a_dataset() -> None:
    """The ten of ``docs/history/notebooks/NOTEBOOKS_BACKLOG.md`` section 1.3, then ``exabeam``
    (FT-021: the external UEBA product's alerts) and ``taxii-cti`` (AN-032: STIX 2.1
    indicators and reports of a TAXII collection)."""
    assert sorted(silver.SOURCE_DATASETS) == sorted(
        [
            "defender-endpoint",
            "threat-intel",
            "active-directory",
            "entra-id",
            "citrix",
            "fortigate",
            "fortinac",
            "anyrun",
            "servicenow-cmdb",
            "tenable",
            "exabeam",
            "taxii-cti",
        ]
    )
    assert all(d.layer is RecordLayer.SILVER for d in silver.SILVER_DATASETS.values())


def test_every_kind_has_a_prefix_a_layer_a_shadow_and_checks() -> None:
    for kind in NotebookKind:
        assert kind in KIND_PREFIXES
        assert kind in KIND_LAYERS
        assert kind in SHADOW_KINDS
        assert kind in GATE_CHECKS
        assert kind.layer is KIND_LAYERS[kind]
        assert kind.prefix == KIND_PREFIXES[kind]


@pytest.mark.parametrize(
    ("stem", "kind"),
    [
        ("bronze-defender-endpoint", NotebookKind.BRONZE_INTAKE),
        ("bronze-defender-endpoint-requests", NotebookKind.BRONZE_REQUESTS),
        ("silver-entra-id", NotebookKind.SILVER),
        ("gold", NotebookKind.GOLD),
        ("decide-detection-rules", NotebookKind.DECIDE),
        ("act-defender-endpoint-endpoint-isolate", NotebookKind.ACT),
        ("enrich-service-context", NotebookKind.ENRICH),
        ("golden", None),
        ("bronze-requests", NotebookKind.BRONZE_INTAKE),
        ("flow", None),
        ("silver-", None),
    ],
)
def test_the_file_prefix_says_the_kind(stem: str, kind: NotebookKind | None) -> None:
    assert kind_of_stem(stem) is kind


def test_names_of_nd14_and_nd15() -> None:
    assert act_stem("defender-endpoint", "endpoint.isolate") == (
        "act-defender-endpoint-endpoint-isolate"
    )
    assert act_stem("defender-endpoint", "endpoint.release_isolation") == (
        "act-defender-endpoint-endpoint-release-isolation"
    )
    assert notebook_test_path(Capability.DETECTION, "bronze-defender-xdr") == (
        "capabilities/detection/tests/test_bronze_defender_xdr.py"
    )


@pytest.mark.parametrize(
    ("stem", "path"),
    [
        ("bronze-defender-xdr", "capabilities/detection/bronze/bronze-defender-xdr.ipynb"),
        (
            "bronze-sentinel-requests",
            "capabilities/detection/bronze/bronze-sentinel-requests.ipynb",
        ),
        ("silver-sentinel", "capabilities/detection/silver/silver-sentinel.ipynb"),
        ("gold", "capabilities/detection/gold/gold.ipynb"),
        ("decide-detection-rules", "capabilities/detection/decide/decide-detection-rules.ipynb"),
        (
            "act-defender-office-mail-purge",
            "capabilities/detection/act/act-defender-office-mail-purge.ipynb",
        ),
        ("enrich-service-context", "capabilities/detection/enrich/enrich-service-context.ipynb"),
    ],
)
def test_every_kind_has_its_folder(stem: str, path: str) -> None:
    """FT-012: the id and the file name stay; the folder follows from the kind."""
    assert notebook_path(Capability.DETECTION, stem) == path
    assert legacy_notebook_path(Capability.DETECTION, stem) == (
        f"capabilities/detection/{stem}.ipynb"
    )
    assert {kind.folder for kind in NotebookKind} == set(KIND_FOLDERS.values())


def test_a_stem_without_a_kind_has_no_folder() -> None:
    with pytest.raises(ValueError, match="names no kind"):
        notebook_file("flow")


def test_the_gate_keeps_every_inherited_refusal_unchanged() -> None:
    """The new refusals are NB-001's, the owner team's (NB-093, ADR 0024) and the stale read
    shadow waiver (AN-048, ADR 0018 K7 amendment of 2026-11-20). The lint check's refusals
    (AN-071), and ``own_waiver_request`` with them, are the flow and connector gates' too, so
    they are inherited, never new."""
    values = {r.value for r in NotebookGateRefusal}
    assert values >= GATE_REFUSALS_INHERITED
    for refusal in [*PromotionRefusal, *ConnectorGateRefusal]:
        assert NotebookGateRefusal(refusal.value).name == refusal.name
    new = values - GATE_REFUSALS_INHERITED
    assert new == {
        "equivalence_missing",
        "request_conflict",
        "output_undeclared",
        "cursor_ahead",
        "owner_team_missing",
        "owner_team_unknown",
        "shadow_waiver_stale",
    }
    assert {"lint_blocking", "lint_unavailable", "own_waiver_request"} <= GATE_REFUSALS_INHERITED


def test_every_kind_keeps_its_old_checks() -> None:
    flow_checks = {c.value for c in PromotionCheckName}
    connector_checks = {c.value for c in ConnectorGateCheckName} - {"dependencies"}
    for kind, checks in GATE_CHECKS.items():
        names = {c.value for c in checks}
        assert len(names) == len(checks)
        assert {"unit_test", "four_eyes", "justification"} <= names
        if kind in REQUEST_KINDS:
            assert connector_checks <= names, kind
        else:
            assert flow_checks <= names, kind
    assert NotebookGateCheckName.DEPENDENCIES in GATE_CHECKS[NotebookKind.ACT]
    assert NotebookGateCheckName.EQUIVALENCE in GATE_CHECKS[NotebookKind.GOLD]
    order = list(NotebookGateCheckName)
    for checks in GATE_CHECKS.values():
        assert list(checks) == sorted(checks, key=order.index)


def test_the_life_cycle_refusals_cover_the_runtime_codes() -> None:
    values = {r.value for r in NotebookRefusal}
    assert {
        "request_conflict",
        "cursor_ahead",
        "output_undeclared",
        "input_undeclared",
        "answer_ref_unknown",
        "request_undeclared",
        "request_name_not_literal",
        "source_homed_twice",
        "scenario_removed",
        "seal_failed",
        "kernel_busy",
        "moved_to_notebooks",
        "write_in_read_mode",
        "same_person",
        "equivalence_missing",
    } <= values


def test_audit_events_are_namespaced() -> None:
    for event in notebooks.AUDIT_EVENTS:
        assert event.split(".", 1)[0] in {"notebook", "source", "capability"}


class _Holder(BaseModel):
    ref: DatasetRef = Field()


@pytest.mark.parametrize(
    "ref",
    ["bronze.defender-endpoint", "silver.signals", "gold.detection.alerts"],
)
def test_dataset_refs(ref: str) -> None:
    assert _Holder(ref=ref).ref == ref


@pytest.mark.parametrize("ref", ["gold.alerts", "silver.Signals", "bronze.", "platinum.x"])
def test_bad_dataset_refs(ref: str) -> None:
    with pytest.raises(ValidationError):
        _Holder(ref=ref)
