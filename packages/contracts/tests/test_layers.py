"""Layers (LY-001, ADR 0019): every stage has a derived layer, never an authored one."""

import json

import pytest
from pydantic import ValidationError

from vibesoar_contracts.content_tests import ShadowRunCreate
from vibesoar_contracts.fixtures import FLOW, FLOW_V1, VALID
from vibesoar_contracts.flows import (
    GOLD_STAGES,
    RETIRED_STAGES,
    SILVER_STAGES,
    STAGE_LAYERS,
    Flow,
    FlowLayer,
    FlowStage,
    FlowVersion,
    layer_of,
)
from vibesoar_contracts.layers import (
    AUDIT_EVENTS,
    TRANSPORT_REJECTS,
    BronzeItemMeta,
    ConformanceCase,
    LayerBackendCapability,
)


@pytest.mark.parametrize("stage", list(FlowStage))
def test_every_flow_stage_has_a_layer(stage: FlowStage) -> None:
    assert stage in STAGE_LAYERS, f"{stage} has no layer (ADR 0019 section 1)"
    assert layer_of(stage) is STAGE_LAYERS[stage]


def test_no_stage_writes_bronze_and_the_bands_partition_the_stages() -> None:
    assert FlowLayer.BRONZE not in STAGE_LAYERS.values()
    assert set(FlowStage) == SILVER_STAGES | GOLD_STAGES
    assert not SILVER_STAGES & GOLD_STAGES
    assert {FlowStage.INGEST, FlowStage.NORMALISE} == SILVER_STAGES
    assert FlowStage.ENRICH in GOLD_STAGES


def test_ingest_is_retired_and_shown_as_silver() -> None:
    assert {FlowStage.INGEST} == RETIRED_STAGES
    assert RETIRED_STAGES <= SILVER_STAGES


def test_a_flow_gets_its_layer_from_the_stage_and_so_do_its_versions() -> None:
    flow = Flow.model_validate(FLOW)
    assert flow.layer is FlowLayer.SILVER
    assert all(v.layer is FlowLayer.SILVER for v in flow.versions)
    dumped = flow.model_dump(mode="json")
    assert dumped["layer"] == "silver"
    assert Flow.model_validate_json(json.dumps(dumped)) == flow


def test_versions_built_in_python_get_the_layer_too() -> None:
    """As the API builds a ``Flow`` from rows: versions as objects, no layer named."""
    parsed = Flow.model_validate(FLOW)
    versions = [v.model_copy(update={"layer": None}) for v in parsed.versions]
    assert FlowVersion.model_validate(FLOW_V1).layer is None
    built = Flow(
        id=parsed.id,
        name=parsed.name,
        stage=FlowStage.NORMALISE,
        source_id=parsed.source_id,
        repository_path=parsed.repository_path,
        enabled=parsed.enabled,
        prod_version=parsed.prod_version,
        test_version=parsed.test_version,
        versions=versions,
    )
    assert built.layer is FlowLayer.SILVER
    assert {v.layer for v in built.versions} == {FlowLayer.SILVER}


@pytest.mark.parametrize("claimed", ["gold", "bronze"])
def test_a_flow_cannot_claim_a_layer(claimed: str) -> None:
    with pytest.raises(ValidationError):
        Flow.model_validate({**FLOW, "layer": claimed})


def test_a_decision_flow_is_gold() -> None:
    decision_flows = [f for f in VALID[Flow] if f.get("decisionPoint") is not None]
    assert decision_flows
    for example in decision_flows:
        assert Flow.model_validate(example).layer is FlowLayer.GOLD


def test_a_recorded_window_is_at_most_seven_days_long() -> None:
    ok = {
        "commitSha": "a" * 40,
        "recorded": {"from": "2026-10-27T00:00:00Z", "to": "2026-11-03T00:00:00Z"},
    }
    assert ShadowRunCreate.model_validate(ok).recorded is not None
    long = {**ok, "recorded": {"from": "2026-10-26T23:59:59Z", "to": "2026-11-03T00:00:00Z"}}
    with pytest.raises(ValidationError):
        ShadowRunCreate.model_validate(long)


def test_v1_backends_store_and_never_execute() -> None:
    assert {c.value for c in LayerBackendCapability} == {
        "bronze_copy",
        "bronze_read",
        "silver_history",
    }
    assert len(ConformanceCase) == 10


def test_transport_rejects_are_never_bronze_items() -> None:
    meta = VALID[BronzeItemMeta][0]
    for reason in TRANSPORT_REJECTS:
        with pytest.raises(ValidationError):
            BronzeItemMeta.model_validate({**meta, "outcome": "rejected", "reason": reason})


def test_audit_events_are_namespaced() -> None:
    assert all(e.split(".")[0] in {"bronze", "flow", "layers"} for e in AUDIT_EVENTS)
    assert len(AUDIT_EVENTS) == 19
