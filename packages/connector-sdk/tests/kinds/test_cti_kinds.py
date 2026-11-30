"""The CTI kinds (ADR 0030 CT1, AN-030): ``cti.objects`` and ``cti.publish_objects``, their
floors and ceilings (CG10) and the envelope rules."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from vibesoar_connector_sdk.kinds import (
    ACTION_KINDS,
    QUERY_KINDS,
    KindRefusal,
    KindViolationError,
    action_kind,
    cti,
    query_kind,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import DryRunMode
from vibesoar_contracts.cti import OPENCTI_AMBER_STRICT, TLP_1_IDS, TLP_2_IDS, Tlp
from vibesoar_contracts.enums import ConnectorImplementation, RiskClass

BANK = "identity--0f2a4c6e-8b1d-4f3a-9c5e-7b9d1f3a5c76"
INDICATOR = "indicator--3f1c2b7e-8d4a-4e6b-9a1f-2c5d7e9b0a41"
AMBER = [TLP_2_IDS[Tlp.AMBER], TLP_1_IDS[Tlp.AMBER]]


def sighting(number: int, markings: list[JsonValue] | None = None) -> dict[str, JsonValue]:
    refs: list[JsonValue] = list(AMBER) if markings is None else markings
    return {
        "type": "sighting",
        "spec_version": "2.1",
        "id": f"sighting--4d6f8a0c-2e4b-5d6f-8a0c-{number:012x}",
        "created": "2026-10-28T09:30:00.000Z",
        "modified": "2026-10-28T09:30:00.000Z",
        "sighting_of_ref": INDICATOR,
        "created_by_ref": BANK,
        "where_sighted_refs": [BANK],
        "count": 1,
        "object_marking_refs": refs,
    }


def identity() -> dict[str, JsonValue]:
    return {
        "type": "identity",
        "spec_version": "2.1",
        "id": BANK,
        "name": "Example Privatbank AG",
        "identity_class": "organization",
        "created": "2026-01-01T00:00:00.000Z",
        "modified": "2026-01-01T00:00:00.000Z",
    }


def params(objects: list[dict[str, JsonValue]]) -> cti.PublishObjectsParams:
    return cti.PublishObjectsParams.model_validate(
        {"collectionId": "knots-sightings", "objects": objects}
    )


def test_both_kinds_are_registered() -> None:
    assert action_kind("cti.publish_objects") is cti.PUBLISH_OBJECTS
    assert query_kind("cti", "objects") is cti.OBJECTS
    assert "cti.publish_objects" in ACTION_KINDS
    assert "cti.objects" in QUERY_KINDS


def test_the_publish_kind_floor_and_ceilings() -> None:
    kind = cti.PUBLISH_OBJECTS
    assert kind.risk_floor is RiskClass.MEDIUM
    assert kind.blast_radius_ceiling == 1
    assert kind.dry_run_modes == (DryRunMode.PREVIEW,)
    assert kind.requires_dry_run
    assert not kind.tier0
    spec = kind.spec("taxii-cti")
    assert spec.risk_class is RiskClass.MEDIUM
    assert spec.blast_radius_limit == 1
    assert kind.spec("taxii-cti", risk_class=RiskClass.HIGH).risk_class is RiskClass.HIGH
    declarative = kind.spec("taxii-cti", implementation=ConnectorImplementation.DECLARATIVE)
    assert declarative == spec


def test_a_lower_risk_is_refused() -> None:
    with pytest.raises(KindViolationError) as error:
        cti.PUBLISH_OBJECTS.spec("taxii-cti", risk_class=RiskClass.LOW)
    assert error.value.reason is KindRefusal.RISK_BELOW_FLOOR
    assert error.value.kind_id == "cti.publish_objects"


def test_a_higher_blast_radius_is_refused() -> None:
    with pytest.raises(KindViolationError) as error:
        cti.PUBLISH_OBJECTS.spec("taxii-cti", blast_radius_limit=2)
    assert error.value.reason is KindRefusal.BLAST_RADIUS_ABOVE_CEILING


def test_an_envelope_of_100_objects_is_one_target_and_101_is_refused() -> None:
    hundred = params([sighting(n) for n in range(100)])
    assert hundred.targets() == ["share:taxii.knots-sightings"]
    assert len(hundred.object_ids()) == 100
    with pytest.raises(ValidationError, match="at most 100"):
        params([sighting(n) for n in range(101)])
    with pytest.raises(ValidationError):
        params([])


def test_the_envelope_of_a_sighting() -> None:
    run = params([identity(), sighting(1)])
    assert run.object_types() == ["identity", "sighting"]
    envelope = run.envelope()
    assert list(envelope) == ["objects"]
    assert run.targets() == [cti.collection_entity("knots-sightings")]


@pytest.mark.parametrize(
    ("objects", "reason"),
    [
        ([{**sighting(1), "id": "sighting-1"}], "type and an id"),
        ([{**sighting(1), "type": "indicator"}], "type and an id"),
        ([{**sighting(1), "spec_version": "2.0"}], "STIX 2.1"),
        (
            [
                {
                    "type": "marking-definition",
                    "spec_version": "2.1",
                    "id": TLP_2_IDS[Tlp.AMBER],
                    "created": "2022-10-01T00:00:00.000Z",
                }
            ],
            "marking-definition",
        ),
        ([sighting(1, [OPENCTI_AMBER_STRICT])], "never leaves"),
        ([sighting(1, [TLP_2_IDS[Tlp.AMBER_STRICT]])], "never leaves"),
        ([sighting(1, [TLP_1_IDS[Tlp.RED]])], "never leaves"),
        ([sighting(1, ["not", 3])], "list of ids"),
        ([sighting(1), sighting(1)], "unique"),
        ([{**sighting(1), "description": "x" * (1024 * 1024)}], "object_too_large"),
    ],
)
def test_the_envelope_floors(objects: list[dict[str, JsonValue]], reason: str) -> None:
    with pytest.raises(ValidationError, match=reason):
        params(objects)


def test_the_collection_id_is_one_path_segment() -> None:
    for bad in ("../admin", "a/b", "", "with space"):
        with pytest.raises(ValidationError):
            cti.PublishObjectsParams.model_validate({"collectionId": bad, "objects": [sighting(1)]})


def test_the_objects_query() -> None:
    query = cti.ObjectsQuery.model_validate(
        {
            "collectionId": "365fed99-08fa-fdcd-a1b3-fb247eb41d01",
            "addedAfter": "2026-10-27T08:00:00Z",
            "next": "eyJvZmZzZXQiOjUwMH0=",
            "matchType": ["indicator", "report"],
        }
    )
    assert query.limit == 500
    assert query.added_after == datetime(2026, 10, 27, 8, tzinfo=UTC)
    for bad in (
        {"collectionId": "c", "limit": 501},
        {"collectionId": "c", "limit": 0},
        {"collectionId": "c", "next": "has space"},
        {"collectionId": "c", "matchType": ["indicator", "indicator"]},
        {"collectionId": "c", "matchType": ["Indicator"]},
        {"collectionId": "c", "addedAfter": "2026-10-27T08:00:00"},
    ):
        with pytest.raises(ValidationError):
            cti.ObjectsQuery.model_validate(bad)


def test_an_objects_item_needs_a_type_and_an_id_and_keeps_the_rest() -> None:
    item = cti.StixObjectItem.model_validate(
        {"type": "indicator", "id": INDICATOR, "pattern_type": "stix"}
    )
    assert item.model_extra == {"pattern_type": "stix"}
    with pytest.raises(ValidationError):
        cti.StixObjectItem.model_validate({"id": INDICATOR})
