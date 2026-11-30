"""CTI over STIX 2.1 and TAXII 2.1 (ADR 0030, AN-030): the transport rules of CT1, the TLP
vocabulary and floors of CT4, a platform's rewrites (CT2), the publish answer (CT6)."""

import json

import pytest
from pydantic import ValidationError

from vibesoar_contracts import cti, silver
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import (
    OPENCTI_AMBER_STRICT,
    TLP_1_IDS,
    TLP_2_IDS,
    TLP_MARKINGS,
    TaxiiEnvelope,
    TaxiiStatus,
    Tlp,
    TlpRedRefusedError,
    TlpScheme,
    classification_for_tlp,
    envelope_size_problem,
    error_media_type,
    original_ids,
    other_marking_refs,
    outgoing_marking_refs,
    publish_answer_accepted,
    read_taxii_error,
    served_as,
    taxii_media_type,
    tlp_of,
)
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.fixtures_cti import INDICATOR, INDICATOR_C2, INDICATOR_C2_ORIGINAL


@pytest.mark.parametrize(
    "value",
    [
        "application/taxii+json;version=2.1",
        "application/taxii+json;version=2.1;charset=utf-8",
        "application/taxii+json; charset=utf-8; version=2.1",
        'Application/TAXII+JSON; version="2.1"',
    ],
)
def test_the_taxii_media_type_is_compared_by_type_and_version(value: str) -> None:
    assert taxii_media_type(value)


@pytest.mark.parametrize(
    "value",
    [
        "application/taxii+json;version=2.0",
        "application/taxii+json;version=2.1.1",
        "application/taxii+json",
        "application/json",
        "application/stix+json;version=2.1",
        "text/html",
        "application/taxii+json;version=2.1;version=2.0",
        "",
        None,
    ],
)
def test_another_version_or_type_is_refused(value: str | None) -> None:
    assert not taxii_media_type(value)


def test_errors_are_read_from_taxii_or_plain_json() -> None:
    body = json.dumps(
        {"title": "Collection not found", "error_code": "COLLECTION_NOT_FOUND", "http_status": 403}
    ).encode()
    plain = read_taxii_error("application/json; charset=utf-8", body)
    assert plain is not None
    assert plain.code == "COLLECTION_NOT_FOUND"
    taxii = read_taxii_error(
        "application/taxii+json;version=2.1",
        json.dumps({"title": "Unauthorized", "http_status": "401"}).encode(),
    )
    assert taxii is not None
    assert taxii.code is None
    assert error_media_type("application/json")
    assert read_taxii_error("text/html", body) is None
    assert read_taxii_error("application/json", b"<html>") is None
    assert read_taxii_error("application/json", b'{"detail": "no title"}') is None


def test_an_error_code_with_text_is_not_kept() -> None:
    error = read_taxii_error(
        "application/json",
        json.dumps({"title": "x", "error_code": "bad code 203.0.113.47"}).encode(),
    )
    assert error is not None
    assert error.code is None


def test_the_envelope_keeps_more_next_and_objects() -> None:
    envelope = TaxiiEnvelope.model_validate(
        {"more": True, "next": "eyJwYWdlIjoyfQ==", "objects": [{"type": "indicator"}], "x": 1}
    )
    assert envelope.more
    assert envelope.next == "eyJwYWdlIjoyfQ=="
    assert TaxiiEnvelope.model_validate({}).objects == []
    with pytest.raises(ValidationError):
        TaxiiEnvelope.model_validate({"objects": [{}] * 501})
    with pytest.raises(ValidationError):
        TaxiiEnvelope.model_validate({"next": "has space"})


def test_the_status_resource() -> None:
    status = TaxiiStatus.model_validate(
        {
            "id": "2d086da7-4bdc-4f91-900e-d77486753710",
            "status": "complete",
            "total_count": 2,
            "success_count": 2,
            "successes": [{"id": INDICATOR_C2, "version": "2026-10-27T08:15:00.000Z"}],
        }
    )
    assert status.status is cti.TaxiiStatusKind.COMPLETE
    with pytest.raises(ValidationError):
        TaxiiStatus.model_validate({"id": "s", "status": "done", "total_count": 1})


def test_publish_is_answered_with_200_or_202() -> None:
    assert publish_answer_accepted(200)
    assert publish_answer_accepted(202)
    assert not publish_answer_accepted(201)
    assert not publish_answer_accepted(204)


def test_an_object_or_envelope_over_one_mib_is_refused() -> None:
    small = {"type": "note", "content": "x" * 1000}
    assert envelope_size_problem([small] * 3) is None
    assert envelope_size_problem([{"content": "x" * (1024 * 1024)}]) == "object_too_large"
    assert envelope_size_problem([{"content": "x" * 600_000}] * 2) == "envelope_too_large"


def test_the_vocabulary_holds_tlp_1_tlp_2_and_opencti() -> None:
    assert len(TLP_MARKINGS) == 10
    assert TLP_MARKINGS[OPENCTI_AMBER_STRICT].tlp is Tlp.AMBER_STRICT
    assert OPENCTI_AMBER_STRICT == "marking-definition--826578e1-40ad-459f-bc73-ede076f81f37"
    white = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
    assert TLP_MARKINGS[white].tlp is Tlp.CLEAR
    assert TLP_MARKINGS[white].scheme is TlpScheme.TLP_1
    assert Tlp.AMBER_STRICT not in TLP_1_IDS
    assert set(TLP_2_IDS) == set(Tlp)
    assert all(cti.is_stix_id(i, of_type="marking-definition") for i in TLP_MARKINGS)


def test_two_markings_take_the_stricter() -> None:
    assert tlp_of([TLP_1_IDS[Tlp.GREEN], TLP_2_IDS[Tlp.AMBER]]) is Tlp.AMBER
    assert tlp_of([OPENCTI_AMBER_STRICT, TLP_2_IDS[Tlp.CLEAR]]) is Tlp.AMBER_STRICT
    assert tlp_of([TLP_1_IDS[Tlp.RED], TLP_2_IDS[Tlp.GREEN]]) is Tlp.RED
    assert tlp_of(["marking-definition--1a3c5e7b-9d2f-4a6c-8e0b-3d5f7a9c1e43"]) is None
    assert tlp_of([]) is None
    other = "marking-definition--1a3c5e7b-9d2f-4a6c-8e0b-3d5f7a9c1e43"
    assert other_marking_refs([other, TLP_1_IDS[Tlp.AMBER], other]) == [other]


def test_red_is_refused_whatever_the_mapping_says() -> None:
    with pytest.raises(TlpRedRefusedError) as error:
        classification_for_tlp(
            Tlp.RED, mapped=Classification.CID, default=Classification.CONFIDENTIAL
        )
    assert error.value.code == "tlp_red_refused"


def test_the_mapping_only_raises() -> None:
    internal, confidential = Classification.INTERNAL, Classification.CONFIDENTIAL
    assert classification_for_tlp(Tlp.AMBER, mapped=internal, default=internal) is confidential
    assert classification_for_tlp(Tlp.GREEN, mapped=confidential, default=internal) is confidential
    assert classification_for_tlp(Tlp.CLEAR, mapped=None, default=confidential) is internal
    assert classification_for_tlp(None, mapped=None, default=confidential) is confidential
    assert classification_for_tlp(None, mapped=internal, default=confidential) is confidential
    assert classification_for_tlp(Tlp.AMBER_STRICT, mapped=None, default=internal) is confidential


def test_outgoing_refs_are_tlp_2_with_the_tlp_1_equivalent() -> None:
    assert outgoing_marking_refs(Tlp.AMBER) == (TLP_2_IDS[Tlp.AMBER], TLP_1_IDS[Tlp.AMBER])
    assert outgoing_marking_refs(Tlp.CLEAR) == (
        TLP_2_IDS[Tlp.CLEAR],
        "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    )
    assert outgoing_marking_refs(Tlp.GREEN) == (TLP_2_IDS[Tlp.GREEN], TLP_1_IDS[Tlp.GREEN])
    for tlp in (Tlp.AMBER_STRICT, Tlp.RED):
        with pytest.raises(ValueError, match="never leaves"):
            outgoing_marking_refs(tlp)


SIGHTING = "sighting--4d6f8a0c-2e4b-5d6f-8a0c-2e4b6d8f0a98"
REWRITTEN = "sighting--8a0c2e4b-6d8f-5a0c-9e4b-6d8f0a2c4e17"


def test_original_ids_are_read_from_extensions_and_opencti() -> None:
    served: dict[str, JsonValue] = {
        "type": "indicator",
        "id": INDICATOR_C2,
        "extensions": {
            "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba": {
                "stix_ids": [INDICATOR_C2_ORIGINAL, "not-an-id", INDICATOR_C2]
            }
        },
        "x_opencti_stix_ids": [
            INDICATOR_C2_ORIGINAL,
            "report--5c7e9a1b-3d5f-4b7d-8f1a-2c4e6a8b0d32",
        ],
    }
    assert original_ids(served) == (INDICATOR_C2_ORIGINAL,)
    assert original_ids({"type": "indicator", "id": INDICATOR_C2}) == ()


def test_the_read_back_finds_a_sighting_by_its_knots_id() -> None:
    rewritten: dict[str, JsonValue] = {
        "type": "sighting",
        "id": REWRITTEN,
        "x_opencti_stix_ids": [SIGHTING],
    }
    assert served_as(SIGHTING, [{"type": "sighting", "id": SIGHTING}]) == SIGHTING
    assert served_as(SIGHTING, [{"type": "identity"}, rewritten]) == REWRITTEN
    assert served_as(SIGHTING, [{"type": "sighting", "id": REWRITTEN}]) is None
    assert served_as(SIGHTING, []) is None


def test_an_indicator_is_active_within_its_validity_until_revoked() -> None:
    from datetime import UTC, datetime

    record = silver.CtiIndicatorRecord.model_validate(INDICATOR)
    assert record.active_at(datetime(2026, 10, 28, tzinfo=UTC))
    assert not record.active_at(datetime(2026, 10, 19, tzinfo=UTC))
    assert not record.active_at(datetime(2027, 1, 20, tzinfo=UTC))
    revoked = record.model_copy(update={"revoked": True})
    assert not revoked.active_at(datetime(2026, 10, 28, tzinfo=UTC))
    unrevoked = silver.CtiIndicatorRecord.model_validate({**INDICATOR, "revoked": False})
    assert unrevoked.active_at(datetime(2026, 10, 28, tzinfo=UTC))


def test_red_never_reaches_silver_and_amber_is_at_least_confidential() -> None:
    with pytest.raises(ValidationError, match="tlp_red_refused"):
        silver.CtiIndicatorRecord.model_validate({**INDICATOR, "tlp": "red"})
    with pytest.raises(ValidationError, match="floor"):
        silver.CtiIndicatorRecord.model_validate({**INDICATOR, "classification": "internal"})
    raised = silver.CtiIndicatorRecord.model_validate(
        {**INDICATOR, "tlp": "green", "classification": "confidential"}
    )
    assert raised.classification is Classification.CONFIDENTIAL


def test_the_cti_datasets_are_registered_for_the_taxii_source() -> None:
    """AN-032 registered them with the source's notebooks (``silver-taxii-cti``)."""
    assert [d.name for d in silver.CTI_DATASETS] == ["cti_indicators", "cti_reports"]
    assert all(silver.SILVER_DATASETS[d.name] is d for d in silver.CTI_DATASETS)
    assert silver.SOURCE_DATASETS["taxii-cti"] == silver.CTI_DATASETS
    assert silver.CTI_INDICATORS.classifications["pattern"].classification is (
        Classification.CONFIDENTIAL
    )
    assert silver.Tlp is cti.Tlp
